package azure

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

type balancerProps struct {
	Frontends []struct {
		ID         string `json:"id"`
		Properties struct {
			PublicIPAddress *ref `json:"publicIPAddress"`
		} `json:"properties"`
	} `json:"frontendIPConfigurations"`
	Pools []backendPool `json:"backendAddressPools"`
	Rules []forwarding  `json:"loadBalancingRules"`
	NAT   []forwarding  `json:"inboundNatRules"`
}

// backendPool names its members by their interfaces, or by address in a
// network.
type backendPool struct {
	ID         string `json:"id"`
	Properties struct {
		Members   []ref `json:"backendIPConfigurations"`
		Network   *ref  `json:"virtualNetwork"`
		Addresses []struct {
			Properties struct {
				IPAddress string `json:"ipAddress"`
				Network   *ref   `json:"virtualNetwork"`
				Subnet    *ref   `json:"subnet"`
				Interface *ref   `json:"networkInterfaceIPConfiguration"`
			} `json:"properties"`
		} `json:"loadBalancerBackendAddresses"`
	} `json:"properties"`
}

type forwarding struct {
	Properties struct {
		Protocol     string `json:"protocol"` // Tcp, Udp or All
		FrontendPort int    `json:"frontendPort"`
		BackendPort  int    `json:"backendPort"`
		Frontend     *ref   `json:"frontendIPConfiguration"`
		Pool         *ref   `json:"backendAddressPool"`
		Member       *ref   `json:"backendIPConfiguration"`
		FloatingIP   *bool  `json:"enableFloatingIP"`
	} `json:"properties"`
}

type gatewayProps struct {
	Frontends []struct {
		ID         string `json:"id"`
		Properties struct {
			PublicIPAddress *ref `json:"publicIPAddress"`
		} `json:"properties"`
	} `json:"frontendIPConfigurations"`
	Ports []struct {
		ID         string `json:"id"`
		Properties struct {
			Port int `json:"port"`
		} `json:"properties"`
	} `json:"frontendPorts"`
	Listeners []struct {
		ID         string `json:"id"`
		Properties struct {
			Frontend *ref `json:"frontendIPConfiguration"`
			Port     *ref `json:"frontendPort"`
		} `json:"properties"`
	} `json:"httpListeners"`
	Pools []struct {
		ID         string `json:"id"`
		Properties struct {
			Members   []ref `json:"backendIPConfigurations"`
			Addresses []struct {
				IPAddress string `json:"ipAddress"`
				FQDN      string `json:"fqdn"`
			} `json:"backendAddresses"`
		} `json:"properties"`
	} `json:"backendAddressPools"`
	Routes []struct {
		Properties struct {
			Listener *ref `json:"httpListener"`
			Pool     *ref `json:"backendAddressPool"`
		} `json:"properties"`
	} `json:"requestRoutingRules"`
	Gateway []struct {
		Properties struct {
			Subnet *ref `json:"subnet"`
		} `json:"properties"`
	} `json:"gatewayIPConfigurations"`
}

// machine is what exposure needs to know about a virtual machine or scale set.
type machine struct {
	node, id, name string
	faces          []iface
	pools          []string // backend pools a scale set's model names
	// known is false when part of what guards the machine was not read.
	known bool

	open    open
	reasons []string
}

// holds reports whether an ip configuration is one of the machine's.
func (m *machine) holds(config string) bool {
	if strings.HasPrefix(config, m.id+"/virtualmachines/") {
		return true
	}
	return slices.ContainsFunc(m.faces, func(f iface) bool { return f.config != "" && f.config == config })
}

// direct looks at the public addresses of the machine itself.
func (s *scan) direct(m *machine) {
	for _, f := range m.faces {
		if f.publicIP == "" {
			continue
		}
		if f.unread {
			m.known = false
			continue
		}
		basic := false
		if f.publicIP != instancePublicIP {
			pip, ok := s.net.pips[f.publicIP]
			if !ok && len(f.nsgs) == 0 {
				m.known = false // the kind of the address decides, and it was not read
				continue
			}
			basic = basicSKU(pip.SKU.Name)
		}
		let, known := s.letIn(f.nsgs, f.to, basic)
		if !known {
			m.known = false
			continue
		}
		if !let.empty() {
			m.open = m.open.or(let)
			reason := "has a public address and its network security groups let the internet in"
			if len(f.nsgs) == 0 {
				reason = "has a Basic public address and no network security group"
			}
			m.reasons = append(m.reasons, reason)
		}
	}
}

// balancers reads load balancers and application gateways, settles what each
// machine is reachable on, and adds the edges from the internet.
func (s *scan) balancers(ctx context.Context) {
	machines := s.access.machines
	for _, m := range machines {
		s.direct(m)
	}
	lbs, haveLBs := listed[balancerProps](ctx, s, "Microsoft.Network/loadBalancers", networkVersion)
	for _, lb := range lbs {
		s.loadBalancer(lb, machines)
	}
	for _, m := range machines {
		s.expose(m, haveLBs)
	}
	gateways, _ := listed[gatewayProps](ctx, s, "Microsoft.Network/applicationGateways", networkVersion)
	for _, g := range gateways {
		s.gateway(g, machines)
	}
}

// expose writes what was found about one machine. It is exposed when any way in
// was found, and known not to be only when every way was read.
func (s *scan) expose(m *machine, haveLBs bool) {
	var publicIPs, privateIPs []string
	for _, f := range m.faces {
		if p, ok := s.net.pips[f.publicIP]; ok && p.Properties.IPAddress != "" {
			publicIPs = append(publicIPs, model.Short(p.Properties.IPAddress, 64))
		}
		if f.private != "" {
			privateIPs = append(privateIPs, model.Short(f.private, 64))
		}
	}
	if len(publicIPs) > 0 {
		s.b.Set(m.node, model.PropPublicIP, publicIPs[0])
	}
	if len(privateIPs) > 0 {
		s.b.Set(m.node, model.PropPrivateIP, privateIPs[0])
	}
	if slices.ContainsFunc(m.faces, func(f iface) bool { return f.publicIP != "" }) {
		s.b.Set(m.node, model.PropPublicEndpoint, true)
	} else if m.known && len(m.faces) > 0 {
		s.b.Set(m.node, model.PropPublicEndpoint, false)
	}
	switch {
	case !m.open.empty():
		ports := m.open.list()
		slices.Sort(m.reasons)
		s.b.Set(m.node, model.PropExposed, true)
		s.b.Set(m.node, model.PropOpenPorts, ports)
		s.b.Set(m.node, model.PropExposureReason, model.Short(strings.Join(slices.Compact(m.reasons), "; "), 500))
		if slices.ContainsFunc(m.faces, func(f iface) bool { return f.publicIP != "" }) {
			s.b.Link(model.InternetID, model.EdgeExposes, m.node,
				map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet})
		}
	case m.known && haveLBs && len(m.faces) > 0:
		s.b.Set(m.node, model.PropExposed, false)
		s.b.Set(m.node, model.PropOpenPorts, []string{})
	}
}

func onePort(protocol string, port int) open {
	p := spans{{port, port}}
	if port == 0 {
		p = allPorts // a rule for all ports
	}
	switch {
	case strings.EqualFold(protocol, "Tcp"):
		return open{tcp: p}
	case strings.EqualFold(protocol, "Udp"):
		return open{udp: p}
	}
	return open{p, p}
}

// members is who is in a backend pool: interfaces, the machines found by
// address, and the addresses that are no machine that was read.
type members struct {
	interfaces []string
	byAddress  []*machine
	unmatched  []netip.Addr
	networks   []string // of the unmatched addresses
}

// poolMembers finds the machines behind a pool. A member given by address is
// the machine with that address in that network.
func poolMembers(pool backendPool, machines []*machine) members {
	var out members
	for _, member := range pool.Properties.Members {
		out.interfaces = append(out.interfaces, strings.ToLower(member.ID))
	}
	for _, a := range pool.Properties.Addresses {
		p := a.Properties
		address, err := netip.ParseAddr(p.IPAddress)
		if err != nil || p.Interface != nil {
			continue // an interface, which is among the members above
		}
		network := cmp.Or(p.Network.key(), pool.Properties.Network.key())
		if subnet, _, ok := strings.Cut(p.Subnet.key(), "/subnets/"); ok && network == "" {
			network = subnet
		}
		found := false
		for _, m := range machines {
			if network != "" && slices.ContainsFunc(m.faces, func(f iface) bool {
				return f.private == p.IPAddress && strings.HasPrefix(f.subnet, network+"/subnets/")
			}) {
				out.byAddress, found = append(out.byAddress, m), true
			}
		}
		if !found {
			out.unmatched, out.networks = append(out.unmatched, address), append(out.networks, network)
		}
	}
	return out
}

// mayHold marks the scale sets that an unmatched address may be an instance of:
// their instances' addresses are not listed.
func (p members) mayHold(machines []*machine) {
	for i, address := range p.unmatched {
		for _, m := range machines {
			if slices.ContainsFunc(m.faces, func(f iface) bool {
				return f.private == "" && strings.HasPrefix(f.subnet, p.networks[i]+"/subnets/") &&
					slices.ContainsFunc(f.to.addresses, func(n netip.Prefix) bool { return n.Contains(address) })
			}) {
				m.known = false
			}
		}
	}
}

// destination is what the security groups see as the destination of a forwarded
// packet: the machine's own address, or, with a floating address, the
// balancer's. ok is false when that one is not known.
func (s *scan) destination(f iface, floating bool, publicIP string) (to target, ok bool) {
	if !floating {
		return f.to, true
	}
	address, err := netip.ParseAddr(s.net.pips[publicIP].Properties.IPAddress)
	if err != nil {
		return target{}, len(f.nsgs) == 0
	}
	return target{addresses: []netip.Prefix{netip.PrefixFrom(address, address.BitLen())}, outside: true}, true
}

func (s *scan) loadBalancer(lb item[balancerProps], machines []*machine) {
	p := lb.Properties
	public := map[string]string{} // frontend id to the id of its public address
	for _, f := range p.Frontends {
		if f.Properties.PublicIPAddress != nil {
			public[strings.ToLower(f.ID)] = f.Properties.PublicIPAddress.key()
		}
	}
	pools := map[string]members{}
	for _, pool := range p.Pools {
		pools[strings.ToLower(pool.ID)] = poolMembers(pool, machines)
	}
	node := s.add(model.NodeLoadBalancer, lb.head, "Microsoft.Network/loadBalancers", true,
		map[string]any{model.PropPublicEndpoint: len(public) > 0})
	routes := map[string]bool{}
	unmatched := map[netip.Addr]bool{}
	var entry open
	// unsure is set when something behind the balancer was not read, so that
	// finding no way in does not say there is none.
	unsure := !s.net.haveNICs || !s.net.haveNSGs || !s.net.haveSubnets || s.access.partialMachines
	for _, rule := range slices.Concat(p.Rules, p.NAT) {
		r := rule.Properties
		pool, member := r.Pool.key(), r.Member.key()
		publicIP, fromOutside := public[r.Frontend.key()]
		if !fromOutside && len(public) > 0 {
			continue
		}
		if fromOutside {
			pools[pool].mayHold(machines)
			for _, address := range pools[pool].unmatched {
				unmatched[address], unsure = true, true
			}
		}
		for _, m := range machines {
			behind := member != "" && m.holds(member) || pool != "" && (contains(m.pools, pool) ||
				slices.ContainsFunc(pools[pool].interfaces, m.holds) || slices.Contains(pools[pool].byAddress, m))
			if !behind {
				continue
			}
			if !fromOutside {
				routes[m.node] = true
				continue
			}
			// The balancer keeps the caller's address, so the machine's groups
			// see the internet and the port it is sent to.
			for _, f := range m.faces {
				to, ok := s.destination(f, or(r.FloatingIP, false), publicIP)
				let, known := s.letIn(f.nsgs, to, basicSKU(lb.SKU.Name))
				if !ok || !known || f.unread {
					m.known, unsure = false, true
					continue
				}
				let = let.and(onePort(r.Protocol, r.BackendPort))
				if let.empty() {
					continue
				}
				routes[m.node] = true
				entry = entry.or(onePort(r.Protocol, r.FrontendPort))
				m.open = m.open.or(let)
				m.reasons = append(m.reasons, "the public load balancer "+model.Short(lb.Name, maxName)+" forwards to it and its groups let the internet in")
			}
		}
	}
	if len(unmatched) > 0 {
		s.gaps.Say("azure: load balancer %s forwards to %d addresses that are no machine that was read",
			model.Short(lb.Name, maxName), len(unmatched))
	}
	for to := range routes {
		s.b.Link(node, model.EdgeRoutesTo, to, nil)
	}
	switch {
	case !entry.empty():
		ports := entry.list()
		s.b.Set(node, model.PropExposed, true)
		s.b.Set(node, model.PropOpenPorts, ports)
		s.b.Set(node, model.PropExposureReason, "has a public address and forwards to machines that let the internet in")
		s.b.Link(model.InternetID, model.EdgeExposes, node, map[string]any{model.PropPorts: ports, model.PropScope: model.ScopeInternet})
	case len(public) == 0 || !unsure:
		s.b.Set(node, model.PropExposed, false)
	}
}

// gateway reads an application gateway. It ends the caller's connection and
// makes its own to the backend, so a machine behind it is reached through it and
// is not itself open.
func (s *scan) gateway(g item[gatewayProps], machines []*machine) {
	p := g.Properties
	public := map[string]bool{}
	for _, f := range p.Frontends {
		if f.Properties.PublicIPAddress != nil {
			public[strings.ToLower(f.ID)] = true
		}
	}
	ports := map[string]int{}
	for _, port := range p.Ports {
		ports[strings.ToLower(port.ID)] = port.Properties.Port
	}
	var listening spans
	listened := map[string]bool{} // listeners on a public address
	for _, l := range p.Listeners {
		if port := ports[l.Properties.Port.key()]; public[l.Properties.Frontend.key()] && port > 0 {
			listening = union(listening, spans{{port, port}})
			listened[strings.ToLower(l.ID)] = true
		}
	}
	// The security group of the gateway's subnet still applies. Its rules name
	// the subnet or the gateway's public address as the destination.
	var addresses []netip.Prefix
	allAddresses := true
	for _, f := range p.Frontends {
		if f.Properties.PublicIPAddress == nil {
			continue
		}
		a, err := netip.ParseAddr(s.net.pips[f.Properties.PublicIPAddress.key()].Properties.IPAddress)
		if err != nil {
			allAddresses = false
			continue
		}
		addresses = append(addresses, netip.PrefixFrom(a, a.BitLen()))
	}
	entry, known, guarded := open{tcp: listening}, true, false
	for _, c := range p.Gateway {
		sub, ok := s.net.subnets[c.Properties.Subnet.key()]
		if !ok {
			known = false
			continue
		}
		if sub.nsg != "" {
			let, ok := s.letIn([]string{sub.nsg}, target{addresses: slices.Concat(sub.prefixes, addresses)}, false)
			known, guarded = known && ok, true
			entry = entry.and(let)
		}
	}
	node := s.add(model.NodeLoadBalancer, g.head, "Microsoft.Network/applicationGateways", true,
		map[string]any{model.PropPublicEndpoint: len(public) > 0})
	switch {
	case !known || entry.empty() && guarded && !allAddresses:
		return
	case entry.empty():
		s.b.Set(node, model.PropExposed, false)
	default:
		list := entry.list()
		s.b.Set(node, model.PropExposed, true)
		s.b.Set(node, model.PropOpenPorts, list)
		s.b.Set(node, model.PropExposureReason, "listens on a public address")
		s.b.Link(model.InternetID, model.EdgeExposes, node, map[string]any{model.PropPorts: list, model.PropScope: model.ScopeInternet})
	}

	// Which pools the internet is sent to. A rule without a pool chooses by
	// path, so then any pool may be the one.
	used, anyPool := map[string]bool{}, false
	for _, r := range p.Routes {
		if len(public) > 0 && !listened[r.Properties.Listener.key()] {
			continue
		}
		if r.Properties.Pool == nil {
			anyPool = true
		}
		used[r.Properties.Pool.key()] = true
	}
	routes := map[string]bool{}
	for _, pool := range p.Pools {
		if !anyPool && !used[strings.ToLower(pool.ID)] {
			continue
		}
		for _, member := range pool.Properties.Members {
			for _, m := range machines {
				if m.holds(strings.ToLower(member.ID)) {
					routes[m.node] = true
				}
			}
		}
		for _, a := range pool.Properties.Addresses {
			if to := s.access.hostnames[strings.ToLower(a.FQDN)]; to != "" {
				routes[to] = true
			}
			for _, m := range machines {
				if a.IPAddress != "" && slices.ContainsFunc(m.faces, func(f iface) bool { return f.private == a.IPAddress }) {
					routes[m.node] = true
				}
			}
		}
	}
	for to := range routes {
		s.b.Link(node, model.EdgeRoutesTo, to, nil)
	}
}
