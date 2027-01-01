package gcp

// Networks, firewall rules and instances in the graph.

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/workload"
)

const (
	nativeNetwork  = "compute.googleapis.com/Network"
	nativeSubnet   = "compute.googleapis.com/Subnetwork"
	nativeInstance = "compute.googleapis.com/Instance"
	// GKE runs its nodes with settings of its own, and the benchmark leaves them
	// out of some of what it asks of machines.
	nativeGKENode = "compute.googleapis.com/GKENode"
)

func (s *scan) addNetworks() {
	c := &s.inv.compute
	byPath := map[string]string{}
	for _, n := range c.networks {
		path := computePath(n.SelfLink)
		props := map[string]any{
			model.PropGCPDefaultNetwork: n.Name == "default",
			model.PropGCPLegacyNetwork:  n.IPv4Range != "",
		}
		created(props, n.Created)
		byPath[path] = s.add(model.NodeNetwork, computeName(path), n.Name, nativeNetwork, "", props)
	}
	for _, n := range c.subnets {
		// Subnetworks for proxies and the like hold no instances and have no
		// flow logs.
		if n.Purpose != "" && n.Purpose != "PRIVATE" && n.Purpose != "PRIVATE_RFC_1918" {
			continue
		}
		id := model.ResourceID(model.NodeNetwork, model.SourceGCP, computeName(n.SelfLink))
		s.b.Add(model.Node{ID: id, Type: model.NodeNetwork, Label: model.Short(n.Name, maxName), Properties: map[string]any{
			model.PropProvider: model.SourceGCP, model.PropAccount: s.id, model.PropNativeType: nativeSubnet,
			model.PropRegion: model.Short(last(n.Region), 64), model.PropFlowLogs: n.LogConfig.Enable || n.EnableFlowLogs,
			model.PropGCPPrivateAccess: n.PrivateAccess,
		}})
		if parent := byPath[computePath(n.Network)]; parent != "" {
			s.b.Link(parent, model.EdgeContains, id, nil)
		}
	}
	for _, f := range c.own.firewalls {
		open, judged := ports{}, true
		if !f.Disabled && f.ingress() && len(f.Denied) == 0 {
			one := []firewall{f}
			for _, v6 := range []bool{false, true} {
				// Targets say which instances the rule is for, not who may come.
				found, _, ok := openToAnywhere(one, f.TargetTags, f.TargetServiceAccounts, v6)
				open.add(found)
				judged = judged && ok
			}
		}
		direction := "egress"
		if f.ingress() {
			direction = "ingress"
		}
		cidrs := []string{}
		for _, r := range f.SourceRanges[:min(len(f.SourceRanges), 64)] {
			cidrs = append(cidrs, model.Short(r, 64))
		}
		props := map[string]any{
			model.PropGCPDirection: direction, model.PropGCPPriority: f.priority(), model.PropActive: !f.Disabled,
			model.PropGCPFirewallLogs: f.LogConfig.Enable, model.PropAllowedCIDRs: cidrs,
		}
		if judged {
			props[model.PropOpenPorts] = open.list()
		} else {
			s.gaps.Say("the sources of firewall rule %s are too many to work out", model.Short(f.Name, 100))
		}
		created(props, f.Created)
		id := s.add(model.NodeFirewall, computeName("projects/"+s.id+"/global/firewalls/"+f.Name), f.Name, "compute.googleapis.com/Firewall", "", props)
		if parent := byPath[computePath(f.Network)]; parent != "" {
			s.b.Link(parent, model.EdgeContains, id, nil)
		}
	}
}

const (
	scopeAll  = "https://www.googleapis.com/auth/cloud-platform"
	scopeBase = "https://www.googleapis.com/auth/"
)

var defaultComputeAccount = regexp.MustCompile(`^\d+-compute@developer\.gserviceaccount\.com$`)

// computeFacts is what later parts of the graph need to know of the instances.
type computeFacts struct {
	ids      map[string]string   // instance path to node id
	groups   map[string][]string // managed instance group path to instance ids
	clusters map[string][]string // "<location>/<cluster>" to instance ids
	allowed  map[string]*ports   // by instance id: what the firewall lets in, nil when not known
	limited  []limitedAccount
}

// limitedAccount is a service account as a machine with narrow access scopes
// can use it.
type limitedAccount struct {
	node, email, label string
	scopes             []string
	machines           []string
}

func (s *scan) addInstances() {
	s.facts = computeFacts{ids: map[string]string{}, groups: map[string][]string{}, clusters: map[string][]string{}, allowed: map[string]*ports{}}
	for i := range s.inv.compute.instances {
		s.addInstance(&s.inv.compute.instances[i])
	}
}

func (s *scan) addInstance(i *instance) {
	zone := last(i.Zone)
	region := regionOf(zone)
	path := "projects/" + s.id + "/zones/" + zone + "/instances/" + i.Name
	props := map[string]any{
		model.PropInstanceID:         "gcp:" + s.id + "/" + zone + "/" + i.Name,
		model.PropTags:               tags(i.Labels),
		model.PropDeletionProtection: i.DeletionProtection,
		model.PropGCPIPForward:       i.CanIPForward,
		model.PropGCPSecureBoot:      i.Shielded.SecureBoot,
		model.PropGCPVTPM:            i.Shielded.VTPM,
		model.PropGCPIntegrity:       i.Shielded.Integrity,
	}
	if i.Status != "" {
		props[model.PropStatus] = strings.ToLower(model.Short(i.Status, 40))
		props[model.PropRunning] = i.Status == "RUNNING"
	}
	created(props, i.Created)
	s.judgeMetadata(i, props)
	native := nativeInstance
	if _, labelled := i.Labels["goog-gke-node"]; labelled && strings.HasPrefix(i.Name, "gke-") {
		native = nativeGKENode
	}
	id := s.add(model.NodeMachine, computeName(path), i.Name, native, region, props)
	s.facts.ids[path] = id
	workload.AddSecrets(s.b, id, id, metadataVariables(i.Metadata))

	values := valuesOf(i.Metadata)
	if group := scoped(values["created-by"]); strings.Contains(group, "/instanceGroupManagers/") {
		s.facts.groups[group] = append(s.facts.groups[group], id)
	}
	if name := values["cluster-name"]; name != "" {
		key := values["cluster-location"] + "/" + name
		s.facts.clusters[key] = append(s.facts.clusters[key], id)
	}
	s.exposeInstance(i, id)
	s.runsAs(i, id)
}

func valuesOf(m metadata) map[string]string {
	out := map[string]string{}
	for _, item := range m.Items {
		out[item.Key] = item.Value
	}
	return out
}

// isTrue reads a boolean metadata value. Compute Engine takes these, in any
// case.
func isTrue(v string) bool {
	return slices.ContainsFunc([]string{"true", "y", "yes", "1"}, func(t string) bool { return strings.EqualFold(v, t) })
}

// judgeMetadata reads the settings an instance takes from its own metadata, and
// else from the project's.
func (s *scan) judgeMetadata(i *instance, props map[string]any) {
	own := valuesOf(i.Metadata)
	project := valuesOf(s.inv.compute.metadata)
	for key, property := range map[string]string{"enable-oslogin": model.PropGCPOSLogin, "serial-port-enable": model.PropGCPSerialPort} {
		if v, ok := own[key]; ok {
			props[property] = isTrue(v)
		} else if s.inv.compute.metadataOK {
			props[property] = isTrue(project[key])
		}
	}
	props[model.PropGCPBlockSSHKeys] = isTrue(own["block-project-ssh-keys"])
}

func (s *scan) judgeProjectMetadata(props map[string]any) {
	if !s.inv.compute.metadataOK {
		return
	}
	values := valuesOf(s.inv.compute.metadata)
	props[model.PropGCPOSLogin] = isTrue(values["enable-oslogin"])
	props[model.PropGCPProjectSSHKeys] = values["ssh-keys"] != "" || values["sshKeys"] != ""
}

// Metadata that is a script or a cloud-init file.
var scriptKey = regexp.MustCompile(`^(windows-)?(startup|shutdown)-script(-ps1|-cmd|-bat)?$|^user-data$`)

var assignment = regexp.MustCompile(`^\s*(?:export\s+|set\s+|\$env:)?([A-Za-z_][A-Za-z0-9_]{0,127})=(.*)$`)

// metadataVariables gives "NAME=value" for the metadata items and for what the
// scripts among them assign. The values go to the classifier and nowhere else.
func metadataVariables(m metadata) []string {
	var out []string
	for _, item := range m.Items {
		switch {
		case item.Key == "ssh-keys" || item.Key == "sshKeys" || item.Key == "windows-keys":
			// Public keys.
		case scriptKey.MatchString(item.Key):
			for _, line := range strings.SplitN(item.Value, "\n", 5000) {
				found := assignment.FindStringSubmatch(strings.TrimRight(line, "\r"))
				if found == nil || len(out) >= 1000 {
					continue
				}
				value := strings.Trim(strings.TrimSpace(found[2]), `"'`)
				// A value that is read from somewhere else is not the secret.
				if value != "" && !strings.HasPrefix(value, "$") && !strings.HasPrefix(value, "`") {
					out = append(out, found[1]+"="+value)
				}
			}
		default:
			out = append(out, item.Key+"="+item.Value)
		}
	}
	return out
}

func (n *nic) external() (v4, v6 []string) {
	for _, a := range n.AccessConfigs {
		if a.NatIP != "" {
			v4 = append(v4, a.NatIP)
		}
	}
	for _, a := range n.IPv6AccessConfigs {
		if a.ExternalIPv6 != "" {
			v6 = append(v6, a.ExternalIPv6)
		}
	}
	return v4, v6
}

func (s *scan) rulesOf(networkPath string) *networkRules {
	project := after(networkPath, "projects")
	if project == s.id || project == "" {
		return &s.inv.compute.own
	}
	return s.inv.compute.hosts[project]
}

// routesOut reports whether a network has a route from the instance to the
// internet.
func routesOut(routes []route, networkPath string, tags []string, v6 bool) bool {
	want := "0.0.0.0/0"
	if v6 {
		want = "::/0"
	}
	return slices.ContainsFunc(routes, func(r route) bool {
		return computePath(r.Network) == networkPath && r.DestRange == want && last(r.NextHopGateway) == "default-internet-gateway" &&
			(len(r.Tags) == 0 || slices.ContainsFunc(r.Tags, func(t string) bool { return slices.Contains(tags, t) }))
	})
}

// exposeInstance works out whether any address can reach the instance: it needs
// a public address, a route and a firewall rule that lets it in.
func (s *scan) exposeInstance(i *instance, id string) {
	var accounts []string
	for _, a := range i.ServiceAccounts {
		accounts = append(accounts, a.Email)
	}
	open, allowed := ports{}, ports{}
	var by, addresses []string
	unknown, allowedKnown, judged := false, true, false
	private := ""
	for k := range i.Interfaces {
		n := &i.Interfaces[k]
		private = cmp.Or(private, n.NetworkIP)
		path := computePath(n.Network)
		v4, v6 := n.external()
		addresses = append(append(addresses, v4...), v6...)
		rules := s.rulesOf(path)
		region := regionOf(last(i.Zone))
		if rules == nil || !rules.ok || rules.unread[region] {
			allowedKnown = false
			unknown = unknown || len(v4)+len(v6) > 0
			continue
		}
		var inNetwork []firewall
		for _, f := range rules.firewalls {
			if computePath(f.Network) == path {
				inNetwork = append(inNetwork, f)
			}
		}
		policy := rules.judged[path] || rules.regional[region][path]
		for _, family := range []struct {
			v6      bool
			address []string
		}{{false, v4}, {true, v6}} {
			found, names, ok := openToAnywhere(inNetwork, i.Tags.Items, accounts, family.v6)
			if !ok {
				s.gaps.Say("the firewall rules of network %s are too many to work out", model.Short(last(path), 100))
				allowedKnown = false
				unknown = unknown || len(family.address) > 0
				continue
			}
			allowed.add(found)
			if len(family.address) == 0 {
				continue
			}
			if len(found) == 0 || !routesOut(rules.routes, path, i.Tags.Items, family.v6) {
				unknown = unknown || policy
				continue
			}
			open.add(found)
			by = append(by, names...)
			judged = judged || policy
		}
		allowedKnown = allowedKnown && !policy
	}
	if allowedKnown {
		s.facts.allowed[id] = &allowed
	}
	if private != "" {
		s.b.Set(id, model.PropPrivateIP, model.Short(private, 64))
	}
	if len(addresses) > 0 {
		s.b.Set(id, model.PropPublicIP, model.Short(addresses[0], 64))
	}
	s.b.Set(id, model.PropPublicEndpoint, len(addresses) > 0)
	switch {
	case i.Status == "TERMINATED" || i.Status == "SUSPENDED":
		s.notExposed(id, "the instance is not running")
	case len(addresses) == 0:
		s.notExposed(id, "it has no public address")
		s.b.Set(id, model.PropOpenPorts, []string{})
	case len(open) > 0:
		list := open.list()
		slices.Sort(by)
		by = slices.Compact(by)
		reason := "public address " + addresses[0] + ", and firewall rules " + strings.Join(by[:min(len(by), 5)], ", ") + " let any address in"
		cond := ""
		if judged {
			cond = "a network firewall policy, which was not judged, may refuse it"
		}
		s.b.Set(id, model.PropOpenPorts, list)
		s.expose(id, list, reason, cond)
	case unknown:
	default:
		s.notExposed(id, "it has a public address, but no firewall rule and route let any address in")
		s.b.Set(id, model.PropOpenPorts, []string{})
	}
}

// What a token with an access scope can do, as the start or the whole of the
// permissions it can use. Scopes that are not here give nothing that matters.
var scopePermissions = map[string][]string{
	"devstorage.read_only":    {"storage.objects.get", "storage.objects.list"},
	"devstorage.read_write":   {"storage.objects."},
	"devstorage.full_control": {"storage."},
	"bigquery":                {"bigquery."},
	"bigquery.insertdata":     {"bigquery.tables.updateData"},
	"pubsub":                  {"pubsub."},
	"sqlservice.admin":        {"cloudsql."},
	"datastore":               {"datastore."},
	"spanner.data":            {"spanner.databases."},
	"spanner.admin":           {"spanner."},
	"compute":                 {"compute."},
	"cloudkms":                {"cloudkms."},
	"iam":                     {"iam."},
}

// scopeAllows reports whether a token with the scopes can use a permission.
func scopeAllows(scopes []string, permission string) bool {
	for _, scope := range scopes {
		if scope == "cloud-platform.read-only" {
			for _, end := range []string{".get", ".list", ".getData", ".select"} {
				if strings.HasSuffix(permission, end) {
					return true
				}
			}
		}
		for _, p := range scopePermissions[scope] {
			if permission == p || strings.HasSuffix(p, ".") && strings.HasPrefix(permission, p) {
				return true
			}
		}
	}
	return false
}

// runsAs links an instance to the identity its token is for. With narrow access
// scopes that is not the whole service account.
func (s *scan) runsAs(i *instance, id string) {
	if len(i.ServiceAccounts) == 0 {
		s.b.Set(id, model.PropGCPDefaultSA, false)
		s.b.Set(id, model.PropGCPFullScope, false)
		return
	}
	account := i.ServiceAccounts[0]
	email := strings.ToLower(account.Email)
	if !emailAddress.MatchString(email) {
		return
	}
	full := slices.Contains(account.Scopes, scopeAll)
	var short []string
	for _, scope := range account.Scopes[:min(len(account.Scopes), 64)] {
		short = append(short, model.Short(strings.TrimPrefix(scope, scopeBase), 100))
	}
	slices.Sort(short)
	s.b.Set(id, model.PropGCPServiceAccount, email)
	s.b.Set(id, model.PropGCPDefaultSA, defaultComputeAccount.MatchString(email))
	s.b.Set(id, model.PropGCPFullScope, full)
	s.b.Set(id, model.PropGCPScopes, short)

	node := s.serviceAccountStub(email)
	if full {
		s.b.Link(id, model.EdgeRunsAs, node, nil)
		return
	}
	useful := slices.DeleteFunc(slices.Clone(short), func(scope string) bool {
		return scopePermissions[scope] == nil && scope != "cloud-platform.read-only"
	})
	if len(useful) == 0 {
		return
	}
	limited := model.ResourceID(model.NodeIdentity, model.SourceGCP, strings.TrimPrefix(node, "identity:gcp:")+"#scopes="+strings.Join(useful, ","))
	k := slices.IndexFunc(s.facts.limited, func(l limitedAccount) bool { return l.node == limited })
	if k < 0 {
		k = len(s.facts.limited)
		s.facts.limited = append(s.facts.limited, limitedAccount{node: limited, email: email, scopes: useful,
			label: email + " through the access scopes " + strings.Join(useful, ", ")})
	}
	s.facts.limited[k].machines = append(s.facts.limited[k].machines, id)
}

// serviceAccountStub names a service account that may or may not be listed by
// the project, and returns its node id.
func (s *scan) serviceAccountStub(email string) string {
	id := serviceAccountNode(email)
	s.b.Add(model.Node{ID: id, Type: model.NodeIdentity, Label: email, Properties: map[string]any{
		model.PropStub: true, model.PropProvider: model.SourceGCP, model.PropIdentityKind: model.IdentityServiceAccount,
		model.PropConsoleAccess:    false,
		model.PropGCPPrincipalType: typeAccount, model.PropSignInName: email,
	}})
	return id
}
