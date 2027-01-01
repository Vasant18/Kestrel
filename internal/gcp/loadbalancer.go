package gcp

// Load balancers: a forwarding rule, the proxies and maps behind it, and the
// backends they end at.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/Kestrel/internal/model"
)

// A rule whose proxy ends TLS is told apart, so that only those are judged on
// the versions they accept.
const (
	nativeForwarding    = "compute.googleapis.com/ForwardingRule"
	nativeTLSForwarding = "compute.googleapis.com/TlsForwardingRule"
)

type forwardingRule struct {
	Name           string   `json:"name"`
	SelfLink       string   `json:"selfLink"`
	Region         string   `json:"region"`
	IPAddress      string   `json:"IPAddress"`
	Protocol       string   `json:"IPProtocol"`
	PortRange      string   `json:"portRange"`
	Ports          []string `json:"ports"`
	AllPorts       bool     `json:"allPorts"`
	Scheme         string   `json:"loadBalancingScheme"`
	Target         string   `json:"target"`
	BackendService string   `json:"backendService"`
	Created        string   `json:"creationTimestamp"`
}

// proxy is a target HTTP, HTTPS, TCP or SSL proxy.
type proxy struct {
	SelfLink  string `json:"selfLink"`
	URLMap    string `json:"urlMap"`
	Service   string `json:"service"`
	SSLPolicy string `json:"sslPolicy"`
}

type backendService struct {
	SelfLink string `json:"selfLink"`
	Backends []struct {
		Group string `json:"group"`
	} `json:"backends"`
	SecurityPolicy string `json:"securityPolicy"`
	IAP            struct {
		Enabled bool `json:"enabled"`
	} `json:"iap"`
}

type backendBucket struct {
	SelfLink   string `json:"selfLink"`
	BucketName string `json:"bucketName"`
}

type targetPool struct {
	SelfLink  string   `json:"selfLink"`
	Instances []string `json:"instances"`
}

type targetInstance struct {
	SelfLink string `json:"selfLink"`
	Instance string `json:"instance"`
}

type groupManager struct {
	SelfLink      string `json:"selfLink"`
	InstanceGroup string `json:"instanceGroup"`
}

type endpointGroup struct {
	SelfLink string `json:"selfLink"`
	Region   string `json:"region"`
	CloudRun *struct {
		Service string `json:"service"`
	} `json:"cloudRun"`
	CloudFunction *struct {
		Function string `json:"function"`
	} `json:"cloudFunction"`
}

type sslPolicy struct {
	SelfLink   string `json:"selfLink"`
	MinVersion string `json:"minTlsVersion"`
}

type lbInventory struct {
	rules     []forwardingRule
	http      []proxy
	https     []proxy
	tcp       []proxy
	ssl       []proxy
	maps      []json.RawMessage
	services  []backendService
	buckets   []backendBucket
	pools     []targetPool
	instances []targetInstance
	managers  []groupManager
	groups    []endpointGroup
	policies  []sslPolicy
}

func readInto[T any](ctx context.Context, s *scan, wg *sync.WaitGroup, out *[]T, what, field string, global bool, path string) {
	wg.Go(func() {
		var found []T
		var err error
		if global {
			found, err = list[T](ctx, s.c, what, computeHost, computeBase(s.id)+path, nil, "items")
		} else {
			found, err = aggregated[T](ctx, s, what, s.id, path, field)
		}
		s.miss(what, "projects", s.id, err)
		*out = found
	})
}

func (s *scan) readLoadBalancers(ctx context.Context) {
	l := &s.inv.lb
	var wg sync.WaitGroup
	var global []forwardingRule
	readInto(ctx, s, &wg, &l.rules, "compute.forwardingRules.list", "forwardingRules", false, "/aggregated/forwardingRules")
	readInto(ctx, s, &wg, &global, "compute.globalForwardingRules.list", "", true, "/global/forwardingRules")
	readInto(ctx, s, &wg, &l.http, "compute.targetHttpProxies.list", "targetHttpProxies", false, "/aggregated/targetHttpProxies")
	readInto(ctx, s, &wg, &l.https, "compute.targetHttpsProxies.list", "targetHttpsProxies", false, "/aggregated/targetHttpsProxies")
	readInto(ctx, s, &wg, &l.tcp, "compute.targetTcpProxies.list", "targetTcpProxies", false, "/aggregated/targetTcpProxies")
	readInto(ctx, s, &wg, &l.ssl, "compute.targetSslProxies.list", "", true, "/global/targetSslProxies")
	readInto(ctx, s, &wg, &l.maps, "compute.urlMaps.list", "urlMaps", false, "/aggregated/urlMaps")
	readInto(ctx, s, &wg, &l.services, "compute.backendServices.list", "backendServices", false, "/aggregated/backendServices")
	readInto(ctx, s, &wg, &l.buckets, "compute.backendBuckets.list", "", true, "/global/backendBuckets")
	readInto(ctx, s, &wg, &l.pools, "compute.targetPools.list", "targetPools", false, "/aggregated/targetPools")
	readInto(ctx, s, &wg, &l.instances, "compute.targetInstances.list", "targetInstances", false, "/aggregated/targetInstances")
	readInto(ctx, s, &wg, &l.managers, "compute.instanceGroupManagers.list", "instanceGroupManagers", false, "/aggregated/instanceGroupManagers")
	readInto(ctx, s, &wg, &l.groups, "compute.networkEndpointGroups.list", "networkEndpointGroups", false, "/aggregated/networkEndpointGroups")
	readInto(ctx, s, &wg, &l.policies, "compute.sslPolicies.list", "sslPolicies", false, "/aggregated/sslPolicies")
	wg.Wait()
	l.rules = append(l.rules, global...)
}

// scoped drops the project from a resource path, which Google writes now with
// the id and now with the number.
func scoped(link string) string {
	path := computePath(link)
	if rest, ok := strings.CutPrefix(path, "projects/"); ok {
		_, path, _ = strings.Cut(rest, "/")
	}
	return path
}

func byPath[T any](items []T, link func(*T) string) map[string]*T {
	out := map[string]*T{}
	for i := range items {
		out[computePath(link(&items[i]))] = &items[i]
	}
	return out
}

// links collects the backend services and buckets a URL map names.
func links(v any, depth int, out *[]string) {
	if depth > 16 {
		return
	}
	switch v := v.(type) {
	case string:
		if (strings.Contains(v, "/backendServices/") || strings.Contains(v, "/backendBuckets/")) && !slices.Contains(*out, computePath(v)) {
			*out = append(*out, computePath(v))
		}
	case []any:
		for _, e := range v {
			links(e, depth+1, out)
		}
	case map[string]any:
		for key, e := range v {
			if key != "selfLink" {
				links(e, depth+1, out)
			}
		}
	}
}

// rulePorts writes the ports of a forwarding rule in the form of open_ports.
func rulePorts(r *forwardingRule) []string {
	protocol := strings.ToLower(r.Protocol)
	if protocol == "l3_default" || r.AllPorts {
		return []string{"all"}
	}
	if !slices.Contains(portProtocols, protocol) {
		return []string{"other/0"}
	}
	var numbers []string
	if len(r.Ports) > 0 {
		numbers = r.Ports
	} else if r.PortRange != "" {
		numbers = []string{r.PortRange}
	}
	spans, ok := spansOf(numbers)
	if !ok || len(numbers) == 0 {
		return []string{"all"}
	}
	return ports{protocol: merge(spans)}.list()
}

// balancers is what is needed to follow forwarding rules to their ends.
type balancers struct {
	proxies   map[string]*proxy
	secure    map[string]bool // proxies that speak TLS
	maps      map[string][]string
	services  map[string]*backendService
	buckets   map[string]*backendBucket
	pools     map[string]*targetPool
	instances map[string]*targetInstance
	groups    map[string]string // instance group to its manager
	endpoints map[string]*endpointGroup
	policies  map[string]*sslPolicy
}

func (l *lbInventory) index() balancers {
	b := balancers{
		proxies: map[string]*proxy{}, secure: map[string]bool{}, maps: map[string][]string{}, groups: map[string]string{},
		services:  byPath(l.services, func(x *backendService) string { return x.SelfLink }),
		buckets:   byPath(l.buckets, func(x *backendBucket) string { return x.SelfLink }),
		pools:     byPath(l.pools, func(x *targetPool) string { return x.SelfLink }),
		instances: byPath(l.instances, func(x *targetInstance) string { return x.SelfLink }),
		endpoints: byPath(l.groups, func(x *endpointGroup) string { return x.SelfLink }),
		policies:  byPath(l.policies, func(x *sslPolicy) string { return x.SelfLink }),
	}
	for k, list := range [][]proxy{l.http, l.tcp, l.https, l.ssl} {
		for i := range list {
			path := computePath(list[i].SelfLink)
			b.proxies[path] = &list[i]
			b.secure[path] = k >= 2
		}
	}
	for _, raw := range l.maps {
		var v map[string]any
		if json.Unmarshal(raw, &v) != nil {
			continue
		}
		self, _ := v["selfLink"].(string)
		var found []string
		links(v, 0, &found)
		slices.Sort(found)
		b.maps[computePath(self)] = found
	}
	for _, m := range l.managers {
		b.groups[computePath(m.InstanceGroup)] = scoped(m.SelfLink)
	}
	return b
}

var tlsVersions = map[string]float64{"TLS_1_0": 1.0, "TLS_1_1": 1.1, "TLS_1_2": 1.2, "TLS_1_3": 1.3}

func (s *scan) addLoadBalancers() {
	index := s.inv.lb.index()
	seen := map[string]bool{}
	for i := range s.inv.lb.rules {
		r := &s.inv.lb.rules[i]
		path := computePath(r.SelfLink)
		if seen[path] || strings.Contains(r.Target, "/targetVpnGateways/") || strings.Contains(r.Target, "/vpnGateways/") ||
			strings.Contains(r.Target, "/serviceAttachments/") || r.Target != "" && !strings.Contains(r.Target, "/") {
			continue
		}
		seen[path] = true
		external := r.Scheme == "EXTERNAL" || r.Scheme == "EXTERNAL_MANAGED"
		open := rulePorts(r)
		props := map[string]any{model.PropPublicEndpoint: external, model.PropOpenPorts: []string{}}
		created(props, r.Created)
		address := model.PropPrivateIP
		if external {
			address = model.PropPublicIP
			props[model.PropOpenPorts] = open
		}
		if r.IPAddress != "" {
			props[address] = model.Short(r.IPAddress, 64)
		}
		if px := index.proxies[computePath(r.Target)]; px != nil {
			secure := index.secure[computePath(r.Target)]
			props[model.PropTLSRequired] = secure
			if secure {
				// Without a policy of its own a proxy accepts TLS 1.0.
				if px.SSLPolicy == "" {
					props[model.PropMinTLS] = 1.0
				} else if p := index.policies[computePath(px.SSLPolicy)]; p != nil {
					if v, ok := tlsVersions[p.MinVersion]; ok {
						props[model.PropMinTLS] = v
					}
				}
			}
		}
		native := nativeForwarding
		if props[model.PropTLSRequired] == true {
			native = nativeTLSForwarding
		}
		id := s.add(model.NodeLoadBalancer, computeName(path), r.Name, native, last(r.Region), props)
		if external {
			s.expose(id, open, "an external load balancer at "+model.Short(r.IPAddress, 64), "")
		} else {
			s.notExposed(id, "an internal load balancer")
		}
		s.route(id, r, open, &index)
	}
}

// route follows a forwarding rule to what answers behind it.
func (s *scan) route(from string, r *forwardingRule, open []string, x *balancers) {
	done := map[string]bool{}
	edge := func(to, cond string) {
		if done[to] {
			return
		}
		done[to] = true
		props := map[string]any{model.PropPorts: open}
		conditionalOn(props, cond)
		s.b.Link(from, model.EdgeRoutesTo, to, props)
	}
	// Without a proxy in between, the client's address reaches the machine and
	// its firewall has to let it in.
	passthrough := r.Scheme != "EXTERNAL_MANAGED" && r.Scheme != "INTERNAL_MANAGED" && x.proxies[computePath(r.Target)] == nil
	machine := func(id string) {
		if !passthrough {
			edge(id, "")
			return
		}
		allowed := s.facts.allowed[id]
		switch {
		case allowed == nil:
			edge(id, "the firewall of the machine could not be judged")
		case overlaps(*allowed, open):
			edge(id, "")
		}
	}
	instance := func(link string) {
		if id := s.facts.ids[computePath(link)]; id != "" {
			machine(id)
		}
	}
	backend := func(path string) {
		if b := x.buckets[path]; b != nil {
			if bucketName.MatchString(b.BucketName) {
				edge(s.bucketStub(b.BucketName), "")
			}
			return
		}
		svc := x.services[path]
		if svc == nil {
			// It may be in another project, or its list may not have been read.
			s.gaps.Say("%s behind a load balancer was not read", model.Short(path, 200))
			return
		}
		cond := ""
		if svc.SecurityPolicy != "" {
			cond = "Cloud Armor policy " + model.Short(last(svc.SecurityPolicy), 100) + " may refuse the request"
		}
		if svc.IAP.Enabled {
			cond = "Identity-Aware Proxy asks for a sign-in"
		}
		for _, b := range svc.Backends {
			group := computePath(b.Group)
			if neg := x.endpoints[group]; neg != nil {
				if id := s.serverless(neg); id != "" {
					edge(id, cond)
				} else {
					s.gaps.Say("what is behind network endpoint group %s of a load balancer was not read", model.Short(last(group), 100))
				}
				continue
			}
			manager, ok := x.groups[group]
			if !ok {
				s.gaps.Say("the members of instance group %s behind a load balancer were not read: only managed groups can be", model.Short(last(group), 100))
				continue
			}
			for _, id := range s.facts.groups[manager] {
				if cond == "" {
					machine(id)
				} else {
					edge(id, cond)
				}
			}
		}
	}
	if r.BackendService != "" {
		backend(computePath(r.BackendService))
	}
	target := computePath(r.Target)
	if px := x.proxies[target]; px != nil {
		if px.Service != "" {
			backend(computePath(px.Service))
		}
		for _, path := range x.maps[computePath(px.URLMap)] {
			backend(path)
		}
	}
	if pool := x.pools[target]; pool != nil {
		for _, link := range pool.Instances {
			instance(link)
		}
	}
	if t := x.instances[target]; t != nil {
		instance(t.Instance)
	}
}

// overlaps reports whether the firewall lets in one of the ports of a rule.
func overlaps(allowed ports, open []string) bool {
	for _, entry := range open {
		if entry == "all" {
			return len(allowed) > 0
		}
		protocol, numbers, _ := strings.Cut(entry, "/")
		spans, _ := spansOf([]string{numbers})
		for _, want := range spans {
			for _, have := range allowed[protocol] {
				if want.from <= have.to && have.from <= want.to {
					return true
				}
			}
		}
	}
	return false
}
