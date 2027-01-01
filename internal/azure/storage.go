package azure

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/azure/rbac"
	"github.com/Vasant18/Kestrel/internal/datascan"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	storageVersion = "2024-01-01"
	blobVersion    = "2023-11-03" // of the blob service; 2017-11-09 or later takes a token
)

type networkACLs struct {
	DefaultAction string `json:"defaultAction"`
	IPRules       []struct {
		Value            string `json:"value"`
		IPAddressOrRange string `json:"ipAddressOrRange"`
	} `json:"ipRules"`
}

// coversInternet says whether address rules, each an address or a block, take in
// half of the IPv4 addresses or more.
func coversInternet(rules []string) bool {
	var blocks []firewallRule
	for _, text := range rules {
		block, err := netip.ParsePrefix(text)
		if err != nil {
			a, err := netip.ParseAddr(text)
			if err != nil {
				continue
			}
			block = netip.PrefixFrom(a, a.BitLen())
		}
		if !block.Addr().Is4() {
			continue
		}
		block = block.Masked()
		first := block.Addr().As4()
		last := binary.BigEndian.Uint32(first[:]) | uint32(uint64(1)<<(32-block.Bits())-1)
		var r firewallRule
		r.Properties.Start = block.Addr().String()
		r.Properties.End = netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, last))).String()
		// The range of the one zero address means something else to a database.
		if r.Properties.End != "0.0.0.0" {
			blocks = append(blocks, r)
		}
	}
	_, all, _ := ranges(blocks)
	return all
}

func (a *networkACLs) addresses() []string {
	var out []string
	for _, r := range a.IPRules {
		out = append(out, cmp.Or(r.Value, r.IPAddressOrRange))
	}
	return out
}

// anyNetwork reads the pair of settings most services use: whether there is a
// public endpoint, and whether its firewall lets every address in. public is nil
// when the service does not say.
func anyNetwork(publicNetworkAccess string, acls *networkACLs) (endpoint, any *bool) {
	switch {
	case strings.EqualFold(publicNetworkAccess, "Disabled"):
		return ptr(false), ptr(false)
	case publicNetworkAccess != "" && !strings.EqualFold(publicNetworkAccess, "Enabled"):
		return nil, nil // a network security perimeter decides, and it is not read
	}
	return ptr(true), ptr(acls == nil || !strings.EqualFold(acls.DefaultAction, "Deny") || coversInternet(acls.addresses()))
}

// networkProps settles the properties of a data service that a caller signs in to:
// it is reachable or not, and that alone does not expose it.
func networkProps(props map[string]any, publicNetworkAccess string, acls *networkACLs) {
	endpoint, open := anyNetwork(publicNetworkAccess, acls)
	set(props, model.PropPublicEndpoint, endpoint)
	set(props, model.PropAzureAnyNetwork, open)
}

type storageProps struct {
	AllowBlobPublicAccess *bool        `json:"allowBlobPublicAccess"`
	HTTPSOnly             *bool        `json:"supportsHttpsTrafficOnly"`
	MinTLS                string       `json:"minimumTlsVersion"`
	AllowSharedKey        *bool        `json:"allowSharedKeyAccess"`
	PublicNetworkAccess   string       `json:"publicNetworkAccess"`
	ACLs                  *networkACLs `json:"networkAcls"`
	Encryption            *struct {
		KeySource string `json:"keySource"`
	} `json:"encryption"`
}

type blobServiceProps struct {
	Versioning      *bool `json:"isVersioningEnabled"`
	DeleteRetention *struct {
		Enabled *bool `json:"enabled"`
	} `json:"deleteRetentionPolicy"`
}

type containerProps struct {
	PublicAccess string `json:"publicAccess"`
	Deleted      *bool  `json:"deleted"`
}

type storageDetail struct {
	service    *item[blobServiceProps]
	containers []item[containerProps]
	serviceErr error
	listErr    error
}

func (s *scan) storage(ctx context.Context) {
	accounts, _ := listed[storageProps](ctx, s, "Microsoft.Storage/storageAccounts", storageVersion)
	details := each(ctx, accounts, func(ctx context.Context, a item[storageProps]) storageDetail {
		var d storageDetail
		if fileShares(a.head) {
			return d
		}
		var service item[blobServiceProps]
		if err := s.c.get(ctx, "Microsoft.Storage/blobServices/get", a.ID+"/blobServices/default", storageVersion, &service); err != nil {
			d.serviceErr = err
		} else {
			d.service = &service
		}
		d.containers, d.listErr = under[item[containerProps]](ctx, s, "Microsoft.Storage/blobContainers/list",
			a.ID+"/blobServices/default/containers", storageVersion)
		return d
	})
	for i, a := range accounts {
		s.storageAccount(ctx, a, details[i])
	}
}

func tlsVersion(s string) (float64, bool) {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.ToUpper(s), "TLS"), "V")
	v, err := strconv.ParseFloat(strings.ReplaceAll(s, "_", "."), 64)
	return v, err == nil && v >= 1
}

// publicContainer says whether anyone can read a container without signing in.
// An account that does not say whether it allows that is taken to allow it.
func publicContainer(access string, allowed *bool, endpoint *bool) (public, known bool) {
	if !strings.EqualFold(access, "Container") && !strings.EqualFold(access, "Blob") || !or(allowed, true) {
		return false, true
	}
	if endpoint == nil {
		return false, false
	}
	return *endpoint, true
}

// fileShares reports a premium account for file shares, which has no blob
// service.
func fileShares(h head) bool { return strings.EqualFold(h.Kind, "FileStorage") }

func (s *scan) storageAccount(ctx context.Context, a item[storageProps], d storageDetail) {
	p := a.Properties
	props := map[string]any{}
	set(props, model.PropTLSRequired, p.HTTPSOnly)
	if v, ok := tlsVersion(or(&p.MinTLS, "")); ok {
		props[model.PropMinTLS] = v
	} else if p.MinTLS == "" {
		props[model.PropMinTLS] = 1.0
	}
	shared := or(p.AllowSharedKey, true)
	props[model.PropLocalAuth] = shared
	props[model.PropPublicAccessBlock] = !or(p.AllowBlobPublicAccess, true)
	networkProps(props, p.PublicNetworkAccess, p.ACLs)
	// Azure Storage always encrypts what it stores.
	props[model.PropEncrypted] = true
	if p.Encryption != nil && p.Encryption.KeySource != "" {
		props[model.PropCustomerKey] = strings.EqualFold(p.Encryption.KeySource, "Microsoft.Keyvault")
	}
	if a.Kind != "" {
		props[model.PropEngine] = lower(a.Kind)
	}
	if fileShares(a.head) {
		// It holds no blobs, so nothing of it can be read without signing in.
		props[model.PropPublic], props[model.PropExposed] = false, false
	} else if d.service != nil {
		b := d.service.Properties
		props[model.PropVersioned] = or(b.Versioning, false)
		props[model.PropAzureSoftDelete] = b.DeleteRetention != nil && or(b.DeleteRetention.Enabled, false)
	} else {
		s.gap("Microsoft.Storage/blobServices/get", "storage accounts", a.Name, d.serviceErr)
	}
	whole := fileShares(a.head) || s.gap("Microsoft.Storage/blobContainers/list", "storage accounts", a.Name, d.listErr)

	// Anyone gets in only where the network lets any address through.
	_, reach := anyNetwork(p.PublicNetworkAccess, p.ACLs)
	node := s.add(model.NodeBucket, a.head, "Microsoft.Storage/storageAccounts", true, props)
	s.access.resources = append(s.access.resources, rbac.Resource{
		Node: node, ID: strings.ToLower(a.ID), Type: model.NodeBucket, Kind: rbac.StorageAccount,
		Keys: strings.ToLower(a.ID), LocalAuth: &shared,
	})
	anyPublic, unsure := false, !whole
	var containers []string
	for _, c := range d.containers {
		if or(c.Properties.Deleted, false) {
			continue
		}
		h := c.head
		h.Location = a.Location
		cprops := map[string]any{model.PropEncrypted: true, model.PropLocalAuth: shared}
		public, known := publicContainer(c.Properties.PublicAccess, p.AllowBlobPublicAccess, reach)
		if known {
			cprops[model.PropPublic], cprops[model.PropExposed] = public, public
		} else {
			unsure = true
		}
		anyPublic = anyPublic || public
		h.Name = a.Name + "/" + c.Name
		cnode := s.add(model.NodeBucket, h, "Microsoft.Storage/storageAccounts/blobServices/containers", false, cprops)
		if public {
			reason := "the container allows reading without signing in"
			if p.AllowBlobPublicAccess == nil {
				reason += ", and the account does not say that it forbids it"
			}
			s.b.Set(cnode, model.PropExposureReason, reason)
			s.b.Link(model.InternetID, model.EdgeExposes, cnode,
				map[string]any{model.PropPorts: []string{"tcp/443"}, model.PropScope: model.ScopeInternet})
		}
		containers = append(containers, c.Name)
		s.access.resources = append(s.access.resources, rbac.Resource{
			Node: cnode, ID: strings.ToLower(c.ID), Type: model.NodeBucket, Kind: rbac.Container,
			Keys: strings.ToLower(a.ID), LocalAuth: &shared,
		})
	}
	blocked := !or(p.AllowBlobPublicAccess, true) || reach != nil && !*reach
	if anyPublic || blocked || !unsure {
		s.b.Set(node, model.PropPublic, anyPublic)
		s.b.Set(node, model.PropExposed, anyPublic)
	}
	if anyPublic {
		s.b.Set(node, model.PropExposureReason, "holds a container that allows reading without signing in")
		s.b.Link(model.InternetID, model.EdgeExposes, node,
			map[string]any{model.PropPorts: []string{"tcp/443"}, model.PropScope: model.ScopeInternet})
	}
	if s.o.SampleData && !fileShares(a.head) {
		s.sample(ctx, a.Name, node, containers, whole)
	}
}

// sample reads the start of a few blobs of each container. The account holds
// what its containers hold.
func (s *scan) sample(ctx context.Context, account, accountNode string, containers []string, whole bool) {
	total := datascan.Result{}
	for _, name := range containers {
		if ctx.Err() != nil {
			return
		}
		node := s.containerNode(accountNode, name)
		listing, err := s.listBlobs(ctx, account, name)
		if err != nil {
			s.gaps.Add("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read (listing)", "containers", account+"/"+name, err)
			s.b.Set(node, model.PropDataScan, model.CVEScanFailed)
			whole = false
			continue
		}
		var usable []datascan.Object
		skipped := 0
		for _, o := range listing {
			u := url.URL{Path: "/" + name + "/" + o.Name}
			if !pathMatches("/*/**", u.EscapedPath()) {
				skipped++ // a name that can not be put in an address safely
				continue
			}
			usable = append(usable, o)
		}
		r := datascan.Sample(ctx, usable, func(ctx context.Context, blob string, n int) ([]byte, error) {
			return s.readBlob(ctx, account, name, blob, n)
		})
		if r.Err != nil {
			s.gaps.Add("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "containers", account+"/"+name, r.Err)
		}
		r.Add(s.b, node)
		total = merge(total, r)
		total.Skipped += skipped
	}
	if !whole {
		total.Failed++
	}
	total.Add(s.b, accountNode)
}

func merge(into, from datascan.Result) datascan.Result {
	into.Sampled += from.Sampled
	into.Skipped += from.Skipped
	into.Failed += from.Failed
	for _, f := range from.Found {
		i := slices.IndexFunc(into.Found, func(x datascan.Found) bool { return x.Class == f.Class })
		if i < 0 {
			into.Found = append(into.Found, f)
			continue
		}
		into.Found[i].Objects += f.Objects
		into.Found[i].Hits += f.Hits
	}
	return into
}

func (s *scan) containerNode(accountNode, name string) string {
	return accountNode + "/blobservices/default/containers/" + strings.ToLower(name)
}

// blob asks the blob service of one account, with a token for storage.
func (s *scan) blob(ctx context.Context, op, account, path string, query url.Values, header map[string]string) ([]byte, error) {
	u := url.URL{Scheme: "https", Host: account + s.c.cloud.blob, Path: path, RawQuery: query.Encode()}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("the address of the blob can not be built")
	}
	r.Header.Set("x-ms-version", blobVersion)
	r.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	return s.c.send(ctx, op, storageResource, r)
}

func (s *scan) listBlobs(ctx context.Context, account, container string) ([]datascan.Object, error) {
	var out []datascan.Object
	var marker string
	seen := map[string]bool{}
	for {
		query := url.Values{"restype": {"container"}, "comp": {"list"}, "maxresults": {"5000"}}
		if marker != "" {
			query.Set("marker", marker)
		}
		data, err := s.blob(ctx, opSampleBlobs, account, "/"+container, query, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Blobs []struct {
				Name struct {
					Encoded bool   `xml:"Encoded,attr"`
					Value   string `xml:",chardata"`
				} `xml:"Name"`
				Properties struct {
					Length int64  `xml:"Content-Length"`
					Type   string `xml:"Content-Type"`
				} `xml:"Properties"`
			} `xml:"Blobs>Blob"`
			NextMarker string `xml:"NextMarker"`
		}
		if err := xml.Unmarshal(data, &page); err != nil {
			return nil, errors.New("the list of blobs could not be read")
		}
		for _, b := range page.Blobs {
			if len(out) == datascan.MaxListed {
				return out, nil
			}
			if !b.Name.Encoded {
				out = append(out, datascan.Object{Name: b.Name.Value, Size: b.Properties.Length, Type: b.Properties.Type})
			}
		}
		marker = page.NextMarker
		if marker == "" || len(out) == datascan.MaxListed {
			return out, nil
		}
		// A page may be empty and still name a next one, but not the same one.
		if seen[marker] || len(seen) >= 1000 {
			return out, fmt.Errorf("the list of blobs does not end")
		}
		seen[marker] = true
	}
}

func (s *scan) readBlob(ctx context.Context, account, container, blob string, n int) ([]byte, error) {
	n = min(n, datascan.SampleSize)
	return s.blob(ctx, opSampleBlob, account, "/"+container+"/"+blob, nil,
		map[string]string{"x-ms-range": "bytes=0-" + strconv.Itoa(n-1)})
}
