package gcp

// Reading networks, firewall rules and instances.

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/Kestrel/internal/fetch"
)

type instance struct {
	Name               string            `json:"name"`
	Zone               string            `json:"zone"`
	Status             string            `json:"status"`
	Created            string            `json:"creationTimestamp"`
	CanIPForward       bool              `json:"canIpForward"`
	DeletionProtection bool              `json:"deletionProtection"`
	Labels             map[string]string `json:"labels"`
	Tags               struct {
		Items []string `json:"items"`
	} `json:"tags"`
	Interfaces      []nic `json:"networkInterfaces"`
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
	Metadata metadata `json:"metadata"`
	Shielded struct {
		SecureBoot bool `json:"enableSecureBoot"`
		VTPM       bool `json:"enableVtpm"`
		Integrity  bool `json:"enableIntegrityMonitoring"`
	} `json:"shieldedInstanceConfig"`
}

type nic struct {
	Network       string `json:"network"`
	Subnetwork    string `json:"subnetwork"`
	NetworkIP     string `json:"networkIP"`
	AccessConfigs []struct {
		NatIP string `json:"natIP"`
	} `json:"accessConfigs"`
	IPv6AccessConfigs []struct {
		ExternalIPv6 string `json:"externalIpv6"`
	} `json:"ipv6AccessConfigs"`
}

// metadata holds values that may be secrets. They are looked at and dropped;
// none of them goes into the graph.
type metadata struct {
	Items []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"items"`
}

type network struct {
	Name      string `json:"name"`
	SelfLink  string `json:"selfLink"`
	IPv4Range string `json:"IPv4Range"` // only a legacy network has one
	Created   string `json:"creationTimestamp"`
}

type subnetwork struct {
	Name           string `json:"name"`
	SelfLink       string `json:"selfLink"`
	Network        string `json:"network"`
	Region         string `json:"region"`
	Purpose        string `json:"purpose"`
	PrivateAccess  bool   `json:"privateIpGoogleAccess"`
	EnableFlowLogs bool   `json:"enableFlowLogs"`
	LogConfig      struct {
		Enable bool `json:"enable"`
	} `json:"logConfig"`
}

type route struct {
	Network        string   `json:"network"`
	DestRange      string   `json:"destRange"`
	NextHopGateway string   `json:"nextHopGateway"`
	Tags           []string `json:"tags"`
}

type firewallPolicy struct {
	Name         string `json:"name"`
	Associations []struct {
		Target string `json:"attachmentTarget"`
	} `json:"associations"`
}

// networkRules is what one project says about its networks. ok is false when
// it could not be read, and nothing is then concluded from it.
type networkRules struct {
	firewalls []firewall
	routes    []route
	judged    map[string]bool // networks a firewall policy is attached to
	ok        bool
	// The same for the policies of one region, and the regions whose policies
	// could not be listed. Both are keyed by region.
	regional map[string]map[string]bool
	unread   map[string]bool
}

type computeInventory struct {
	metadata   metadata
	metadataOK bool
	instances  []instance
	listedOK   bool
	networks   []network
	subnets    []subnetwork
	own        networkRules
	hosts      map[string]*networkRules // of other projects whose networks are used
}

func (s *scan) readCompute(ctx context.Context) {
	c := &s.inv.compute
	var wg sync.WaitGroup
	wg.Go(func() {
		var p struct {
			Metadata metadata `json:"commonInstanceMetadata"`
		}
		err := s.c.getJSON(ctx, "compute.projects.get", computeHost, computeBase(s.id), nil, &p)
		s.miss("compute.projects.get", "projects", s.id, err)
		c.metadata, c.metadataOK = p.Metadata, err == nil
	})
	wg.Go(func() {
		found, err := aggregated[instance](ctx, s, "compute.instances.list", s.id, "/aggregated/instances", "instances")
		s.miss("compute.instances.list", "projects", s.id, err)
		c.instances, c.listedOK = found, err == nil
	})
	wg.Go(func() {
		found, err := list[network](ctx, s.c, "compute.networks.list", computeHost, computeBase(s.id)+"/global/networks", nil, "items")
		s.miss("compute.networks.list", "projects", s.id, err)
		c.networks = found
	})
	wg.Go(func() {
		found, err := aggregated[subnetwork](ctx, s, "compute.subnetworks.list", s.id, "/aggregated/subnetworks", "subnetworks")
		s.miss("compute.subnetworks.list", "projects", s.id, err)
		c.subnets = found
	})
	c.own = s.readNetworkRules(ctx, s.id)
	wg.Wait()
}

// readNetworkRules reads the firewall rules, routes and firewall policies of a
// project.
func (s *scan) readNetworkRules(ctx context.Context, project string) networkRules {
	n := networkRules{judged: map[string]bool{}, regional: map[string]map[string]bool{}, unread: map[string]bool{}}
	base := computeBase(project)
	var err error
	n.firewalls, err = list[firewall](ctx, s.c, "compute.firewalls.list", computeHost, base+"/global/firewalls", nil, "items")
	if fetch.KindOf(err) == fetch.Off {
		return n
	}
	s.miss("compute.firewalls.list", "projects", project, err)
	ok := err == nil
	n.routes, err = list[route](ctx, s.c, "compute.routes.list", computeHost, base+"/global/routes", nil, "items")
	s.miss("compute.routes.list", "projects", project, err)
	ok = ok && err == nil
	attached, err := list[firewallPolicy](ctx, s.c, "compute.firewallPolicies.list", computeHost, base+"/global/firewallPolicies", nil, "items")
	s.miss("compute.firewallPolicies.list", "projects", project, err)
	n.ok = ok && err == nil
	for _, p := range attached {
		for _, a := range p.Associations {
			n.judged[computePath(a.Target)] = true
		}
	}
	if len(n.judged) > 0 {
		s.gaps.Say("project %s has network firewall policies, which are not judged; whether a port behind them is closed is not known", project)
	}
	return n
}

// readHostNetworks reads the rules of networks that instances of this project
// use in other projects, and the policies of the regions that have instances.
func (s *scan) readHostNetworks(ctx context.Context) {
	c := &s.inv.compute
	c.hosts = map[string]*networkRules{}
	used := map[string][]string{} // project of a network to the regions it is used in
	for _, i := range c.instances {
		region := regionOf(last(i.Zone))
		for _, n := range i.Interfaces {
			p := after(computePath(n.Network), "projects")
			if p == "" || !projectName.MatchString(p) {
				continue
			}
			if !slices.Contains(used[p], region) && regionName.MatchString(region) {
				used[p] = append(used[p], region)
			}
		}
	}
	var others []string
	for p := range used {
		if p != s.id {
			others = append(others, p)
		}
	}
	slices.Sort(others)
	for _, p := range others[:min(len(others), 20)] {
		n := s.readNetworkRules(ctx, p)
		c.hosts[p] = &n
		s.readRegionalPolicies(ctx, p, &n, used[p])
	}
	if len(others) > 20 {
		s.gaps.Say("instances use networks of more than 20 other projects (%s); the rest were not read", strings.Join(others[20:min(len(others), 25)], ", "))
	}
	s.readRegionalPolicies(ctx, s.id, &c.own, used[s.id])
}

// readRegionalPolicies notes which networks a policy of a region is attached to.
func (s *scan) readRegionalPolicies(ctx context.Context, project string, n *networkRules, regions []string) {
	if !n.ok {
		return
	}
	slices.Sort(regions)
	for _, region := range regions[:min(len(regions), 100)] {
		found, err := list[firewallPolicy](ctx, s.c, "compute.regionFirewallPolicies.list", computeHost,
			computeBase(project)+"/regions/"+region+"/firewallPolicies", nil, "items")
		if !answered(err) {
			s.miss("compute.regionFirewallPolicies.list", "regions", project+" "+region, err)
			n.unread[region] = true
		}
		for _, p := range found {
			for _, a := range p.Associations {
				if n.regional[region] == nil {
					n.regional[region] = map[string]bool{}
				}
				n.regional[region][computePath(a.Target)] = true
			}
		}
		if len(n.regional[region]) > 0 {
			s.gaps.Say("project %s has network firewall policies in %s, which are not judged; whether a port behind them is closed is not known", project, region)
		}
	}
}

// regionOf takes the zone letter off a zone's name.
func regionOf(zone string) string {
	if n := strings.LastIndexByte(zone, '-'); n > 0 {
		return zone[:n]
	}
	return zone
}
