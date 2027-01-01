// Package azure reads one Azure subscription and says what is exposed, who can
// reach what, and what is configured badly. It only reads: every request it can
// send is listed in ops.go.
package azure

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	subscriptionVersion = "2022-12-01"
	maxTags             = 50
	maxName             = 256
)

type Options struct {
	Subscription    string // "": AZURE_SUBSCRIPTION_ID, the CLI's, or the only one there is
	Cloud           string // "": AZURE_CLOUD, or the public cloud
	ManagedIdentity bool
	SampleData      bool

	Getenv   func(string) string // nil: os.Getenv
	Home     string              // "": os.UserHomeDir
	Endpoint string              // for emulators and tests: loopback URL that receives every request
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (o Options) getenv(name string) string {
	if o.Getenv != nil {
		return o.Getenv(name)
	}
	return os.Getenv(name)
}

type Collector struct {
	o      Options
	c      *client
	source model.Source
	signIn signIn
}

// New signs in and finds out which subscription is read.
func New(ctx context.Context, o Options) (*Collector, error) {
	c, s, err := connect(ctx, o)
	if err != nil {
		return nil, err
	}
	id := cmp.Or(o.Subscription, o.getenv("AZURE_SUBSCRIPTION_ID"), s.subscription)
	if id == "" {
		all, err := subscriptions(ctx, c)
		if err != nil {
			return nil, fmt.Errorf("azure: the subscriptions could not be listed: %w", err)
		}
		if len(all) != 1 {
			return nil, fmt.Errorf("azure: %d subscriptions can be seen; name one with --subscription or AZURE_SUBSCRIPTION_ID", len(all))
		}
		id = all[0].ID
	}
	id = strings.ToLower(id)
	if !guid.MatchString(id) {
		return nil, fmt.Errorf("azure: %.60q is not a subscription id", id)
	}
	var sub struct {
		DisplayName string `json:"displayName"`
		TenantID    string `json:"tenantId"`
	}
	if err := c.get(ctx, opSubscription, "/subscriptions/"+id, subscriptionVersion, &sub); err != nil {
		return nil, fmt.Errorf("azure: subscription %s could not be read: %w", id, err)
	}
	s.tenant = cmp.Or(sub.TenantID, s.tenant)
	return &Collector{o: o, c: c, signIn: s,
		source: model.Source{Kind: model.SourceAzure, ID: id, Label: cmp.Or(model.Short(sub.DisplayName, maxName), id)}}, nil
}

// Source is the subscription that Scan reads.
func (c *Collector) Source() model.Source { return c.source }

// Credential says which credential was used, never its value.
func (c *Collector) Credential() string { return c.signIn.credential }

func connect(ctx context.Context, o Options) (*client, signIn, error) {
	cloud, err := chooseCloud(cmp.Or(o.Cloud, o.getenv("AZURE_CLOUD")), o.getenv("AZURE_AUTHORITY_HOST"))
	if err != nil {
		return nil, signIn{}, err
	}
	c := &client{cloud: cloud, tokens: map[string]token{}}
	if o.Endpoint != "" {
		u, err := url.Parse(o.Endpoint)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || !loopbackHost(u.Hostname()) {
			return nil, signIn{}, errors.New("azure: the endpoint has to be an address on this machine")
		}
		c.endpoint = u
	}
	c.http = c.newHTTP("")
	s, err := c.signer(ctx, o)
	return c, s, err
}

// Subscriptions lists every subscription the credential can see that is not
// disabled, to be scanned one by one.
func Subscriptions(ctx context.Context, o Options) ([]model.Source, error) {
	c, _, err := connect(ctx, o)
	if err != nil {
		return nil, err
	}
	all, err := subscriptions(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("azure: the subscriptions could not be listed: %w", err)
	}
	return all, nil
}

func subscriptions(ctx context.Context, c *client) ([]model.Source, error) {
	type sub struct {
		ID    string `json:"subscriptionId"`
		Name  string `json:"displayName"`
		State string `json:"state"`
	}
	all, err := pages[sub](ctx, c, "Microsoft.Resources/subscriptions/list", "/subscriptions", subscriptionVersion, nil)
	if err != nil {
		return nil, err
	}
	var out []model.Source
	for _, s := range all {
		id := strings.ToLower(s.ID)
		if !guid.MatchString(id) || strings.EqualFold(s.State, "Disabled") || strings.EqualFold(s.State, "Deleted") {
			continue
		}
		out = append(out, model.Source{Kind: model.SourceAzure, ID: id, Label: cmp.Or(model.Short(s.Name, maxName), id)})
	}
	slices.SortFunc(out, func(a, b model.Source) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// scan is the state of one run of Scan.
type scan struct {
	*Collector
	b       *model.Builder
	gaps    *fetch.Gaps
	account string // node id
	at      time.Time

	net        network
	identities map[string]*principal // managed identities by object id
	access     access
}

// Scan reads the subscription. What could not be read is a warning in the scan.
func (c *Collector) Scan(ctx context.Context) (*model.Scan, error) {
	at := time.Now()
	s := &scan{Collector: c, b: model.NewBuilder(), gaps: &fetch.Gaps{Prefix: "azure"}, at: at,
		identities: map[string]*principal{}, access: access{hostnames: map[string]string{}}}
	s.account = model.ResourceID(model.NodeAccount, model.SourceAzure, "/subscriptions/"+c.source.ID)
	s.b.Add(model.Node{ID: s.account, Type: model.NodeAccount, Label: c.source.Label, Properties: map[string]any{
		model.PropProvider: model.SourceAzure, model.PropAccount: c.source.ID,
		model.PropNativeType: "Microsoft.Resources/subscriptions",
	}})
	for _, step := range []func(context.Context){
		s.network, s.compute, s.storage, s.databases, s.vaults, s.apps, s.containers,
		s.registriesAndClusters, s.services,
		s.balancers, // after the machines and apps they forward to
		s.managedIdentities, s.logging,
		s.roles, // last: it judges who reaches what was read above
	} {
		step(ctx)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return s.b.Scan(c.source, at, s.gaps.Warnings()), nil
}

// head is what every resource of the resource manager has.
type head struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Type      string            `json:"type"`
	Kind      string            `json:"kind"`
	Location  string            `json:"location"`
	ManagedBy string            `json:"managedBy"`
	Tags      map[string]string `json:"tags"`
	SKU       struct {
		Name string `json:"name"`
	} `json:"sku"`
	Identity *identityBlock `json:"identity"`
}

type item[P any] struct {
	head
	Properties P `json:"properties"`
}

// ref is a link to another resource.
type ref struct {
	ID string `json:"id"`
}

func (r *ref) key() string {
	if r == nil {
		return ""
	}
	return strings.ToLower(r.ID)
}

// listed reads every resource of one type in the subscription. ok is false when
// the list is not whole, and then nothing may be concluded from what is absent.
func listed[P any](ctx context.Context, s *scan, namespaceType, version string) (all []item[P], ok bool) {
	op := namespaceType + "/list"
	all, err := pages[item[P]](ctx, s.c, op, "/subscriptions/"+s.source.ID+"/providers/"+namespaceType, version, nil)
	if err != nil {
		return all, s.gap(op, "subscriptions", s.source.ID, err)
	}
	return all, true
}

// under reads a list below a resource.
func under[T any](ctx context.Context, s *scan, op, path, version string) ([]T, error) {
	return pages[T](ctx, s.c, op, path, version, nil)
}

// gap records a failure. A service that is not registered for the subscription
// has nothing in it, which is an answer: gap reports whether it was that.
func (s *scan) gap(op, things, name string, err error) (nothingThere bool) {
	if err == nil {
		return true
	}
	if fetch.KindOf(err) == fetch.Off {
		return true
	}
	what := operations[op].permission
	s.gaps.Add(what, things, name, err)
	return false
}

// each does a call for every item, a few at a time, and keeps the answers in
// the order of the items.
func each[T, R any](ctx context.Context, items []T, do func(context.Context, T) R) []R {
	out := make([]R, len(items))
	index := make([]int, len(items))
	for i := range index {
		index[i] = i
	}
	fetch.Each(ctx, atOnce, index, func(ctx context.Context, i int) { out[i] = do(ctx, items[i]) })
	return out
}

// nodeID names a resource by its id in lower case.
func nodeID(t model.NodeType, id string) string {
	return model.ResourceID(t, model.SourceAzure, strings.ToLower(id))
}

// add puts a resource in the graph. A top resource is one the subscription
// holds directly.
func (s *scan) add(t model.NodeType, h head, nativeType string, top bool, props map[string]any) string {
	id := nodeID(t, h.ID)
	if props == nil {
		props = map[string]any{}
	}
	props[model.PropProvider] = model.SourceAzure
	props[model.PropAccount] = s.source.ID
	props[model.PropNativeType] = nativeType
	if h.Location != "" {
		props[model.PropRegion] = model.Short(strings.ToLower(h.Location), maxName)
	}
	if tags := tagList(h.Tags); len(tags) > 0 {
		props[model.PropTags] = tags
	}
	_, known := s.b.Node(id)
	s.b.Add(model.Node{ID: id, Type: t, Label: model.Short(h.Name, maxName), Properties: props})
	if top && !known {
		s.b.Link(s.account, model.EdgeContains, id, nil)
	}
	return id
}

func tagList(tags map[string]string) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(tags)) {
		if len(out) == maxTags {
			break
		}
		out = append(out, model.Short(k, maxName)+"="+model.Short(tags[k], maxName))
	}
	return out
}

// set adds a property when the provider answered it.
func set[T any](props map[string]any, name string, v *T) {
	if v != nil {
		props[name] = *v
	}
}

// or returns what the provider said, or what it means when it says nothing.
func or[T any](v *T, unsaid T) T {
	if v == nil {
		return unsaid
	}
	return *v
}

func lower(s string) string { return model.Short(strings.ToLower(s), maxName) }

// enabled reads the "Enabled" and "Disabled" that many settings are written as.
func enabled(s string) *bool {
	switch {
	case strings.EqualFold(s, "Enabled"):
		v := true
		return &v
	case strings.EqualFold(s, "Disabled"):
		v := false
		return &v
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

// setTime sets a time the provider gave, when it can be read.
func setTime(props map[string]any, name, value string) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		props[name] = model.FormatTime(t)
	}
}
