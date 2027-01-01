package azure

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const networkVersion = "2024-05-01"

type nsgProps struct {
	SecurityRules        []securityRule `json:"securityRules"`
	DefaultSecurityRules []securityRule `json:"defaultSecurityRules"`
	NetworkInterfaces    []ref          `json:"networkInterfaces"`
	Subnets              []ref          `json:"subnets"`
}

func (n nsgProps) rules() []securityRule {
	return slices.Concat(n.SecurityRules, n.DefaultSecurityRules)
}

type nicProps struct {
	NetworkSecurityGroup *ref `json:"networkSecurityGroup"`
	IPConfigurations     []struct {
		ID         string `json:"id"`
		Properties struct {
			PrivateIPAddress string `json:"privateIPAddress"`
			Subnet           *ref   `json:"subnet"`
			PublicIPAddress  *ref   `json:"publicIPAddress"`
			Groups           []ref  `json:"applicationSecurityGroups"`
		} `json:"properties"`
	} `json:"ipConfigurations"`
}

type publicIPProps struct {
	IPAddress string `json:"ipAddress"`
}

type vnetProps struct {
	Subnets []struct {
		ID         string `json:"id"`
		Properties struct {
			AddressPrefix        string   `json:"addressPrefix"`
			AddressPrefixes      []string `json:"addressPrefixes"`
			NetworkSecurityGroup *ref     `json:"networkSecurityGroup"`
		} `json:"properties"`
	} `json:"subnets"`
}

type flowLogProps struct {
	TargetResourceID string `json:"targetResourceId"`
	Enabled          *bool  `json:"enabled"`
	RetentionPolicy  *struct {
		Days    int  `json:"days"`
		Enabled bool `json:"enabled"`
	} `json:"retentionPolicy"`
}

type subnet struct {
	nsg      string // id of its security group, or ""
	prefixes []netip.Prefix
}

// network is what was read about the networks. The have flags say whether a
// list is whole, so that absence means something.
type network struct {
	nsgs    map[string]nsgProps
	nics    map[string]item[nicProps]
	pips    map[string]item[publicIPProps]
	subnets map[string]subnet

	haveNSGs, haveNICs, havePIPs, haveSubnets bool
}

func (s *scan) network(ctx context.Context) {
	n := &s.net
	n.nsgs, n.nics, n.pips, n.subnets = map[string]nsgProps{}, map[string]item[nicProps]{}, map[string]item[publicIPProps]{}, map[string]subnet{}

	groups, ok := listed[nsgProps](ctx, s, "Microsoft.Network/networkSecurityGroups", networkVersion)
	n.haveNSGs = ok
	for _, g := range groups {
		n.nsgs[strings.ToLower(g.ID)] = g.Properties
		// What the group itself lets in, wherever it is attached.
		let := open{}
		if len(g.Properties.NetworkInterfaces)+len(g.Properties.Subnets) > 0 {
			let = inbound(g.Properties.rules(), target{any: true})
		}
		s.add(model.NodeFirewall, g.head, "Microsoft.Network/networkSecurityGroups", true,
			map[string]any{model.PropOpenPorts: let.list()})
	}

	nics, ok := listed[nicProps](ctx, s, "Microsoft.Network/networkInterfaces", networkVersion)
	n.haveNICs = ok
	for _, nic := range nics {
		n.nics[strings.ToLower(nic.ID)] = nic
	}
	pips, ok := listed[publicIPProps](ctx, s, "Microsoft.Network/publicIPAddresses", networkVersion)
	n.havePIPs = ok
	for _, p := range pips {
		n.pips[strings.ToLower(p.ID)] = p
	}

	vnets, ok := listed[vnetProps](ctx, s, "Microsoft.Network/virtualNetworks", networkVersion)
	n.haveSubnets = ok
	for _, v := range vnets {
		for _, sub := range v.Properties.Subnets {
			entry := subnet{nsg: sub.Properties.NetworkSecurityGroup.key()}
			for _, p := range values(sub.Properties.AddressPrefix, sub.Properties.AddressPrefixes) {
				if prefix, err := netip.ParsePrefix(p); err == nil {
					entry.prefixes = append(entry.prefixes, prefix)
				}
			}
			n.subnets[strings.ToLower(sub.ID)] = entry
		}
	}
	s.virtualNetworks(ctx, vnets)
}

// flowLogs reads the flow logs of every network watcher, by what they log.
func (s *scan) flowLogs(ctx context.Context) (map[string]flowLogProps, bool) {
	watchers, whole := listed[struct{}](ctx, s, "Microsoft.Network/networkWatchers", networkVersion)
	const op = "Microsoft.Network/networkWatchers/flowLogs/list"
	type answer struct {
		logs []item[flowLogProps]
		err  error
	}
	answers := each(ctx, watchers, func(ctx context.Context, w item[struct{}]) answer {
		logs, err := under[item[flowLogProps]](ctx, s, op, w.ID+"/flowLogs", networkVersion)
		return answer{logs, err}
	})
	out := map[string]flowLogProps{}
	for i, a := range answers {
		if !s.gap(op, "network watchers", watchers[i].Name, a.err) {
			whole = false
		}
		for _, l := range a.logs {
			if or(l.Properties.Enabled, false) {
				out[strings.ToLower(l.Properties.TargetResourceID)] = l.Properties
			}
		}
	}
	return out, whole
}

func (s *scan) virtualNetworks(ctx context.Context, vnets []item[vnetProps]) {
	logs, whole := s.flowLogs(ctx)
	for _, v := range vnets {
		props := map[string]any{}
		covering := []flowLogProps{}
		covered := false
		if l, ok := logs[strings.ToLower(v.ID)]; ok {
			covered, covering = true, append(covering, l)
		} else if len(v.Properties.Subnets) > 0 {
			// Each subnet has to be logged, by itself or through its group.
			covered = true
			for _, sub := range v.Properties.Subnets {
				l, ok := logs[strings.ToLower(sub.ID)]
				if !ok {
					l, ok = logs[sub.Properties.NetworkSecurityGroup.key()]
				}
				covered = covered && ok
				if ok {
					covering = append(covering, l)
				}
			}
		}
		if covered || whole {
			props[model.PropFlowLogs] = covered
		}
		if days, ok := retention(covering); covered && ok {
			props[model.PropAzureFlowLogDays] = days
		}
		s.add(model.NodeNetwork, v.head, "Microsoft.Network/virtualNetworks", true, props)
	}
}

// retention is the shortest time any of the logs is kept, 0 for ever.
func retention(logs []flowLogProps) (days int, ok bool) {
	for _, l := range logs {
		r := l.RetentionPolicy
		if r == nil {
			return 0, false
		}
		if r.Enabled && r.Days > 0 && (days == 0 || r.Days < days) {
			days = r.Days
		}
	}
	return days, len(logs) > 0
}

// iface is one address of a machine with the groups that guard it.
type iface struct {
	nsgs     []string // the subnet's group, then the interface's; "" entries are left out
	to       target
	publicIP string // id of a public address of its own
	config   string // id of the ip configuration
	private  string
	subnet   string // id of its subnet
	// unread is set when the subnet was not read, and with it the subnet's
	// security group, so what gets through is not known.
	unread bool
}

// ifaces turns a network interface into its addresses. known is false when a
// group or a subnet it names was not read.
func (s *scan) ifaces(nic item[nicProps]) (out []iface, known bool) {
	known = true
	own := nic.Properties.NetworkSecurityGroup.key()
	for _, c := range nic.Properties.IPConfigurations {
		p := c.Properties
		f := iface{config: strings.ToLower(c.ID), publicIP: p.PublicIPAddress.key(), private: p.PrivateIPAddress,
			subnet: p.Subnet.key()}
		for _, g := range p.Groups {
			f.to.groups = append(f.to.groups, strings.ToLower(g.ID))
		}
		if a, err := netip.ParseAddr(p.PrivateIPAddress); err == nil {
			f.to.addresses = []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
		}
		sub, ok := s.net.subnets[f.subnet]
		if !ok {
			known, f.unread = false, true
		}
		for _, id := range []string{sub.nsg, own} {
			if id != "" {
				f.nsgs = append(f.nsgs, id)
			}
		}
		out = append(out, f)
	}
	return out, known
}

// letIn is what every group on the way lets in. Without any group a public
// address of the Standard kind blocks, and a Basic one lets everything in.
func (s *scan) letIn(nsgs []string, to target, basic bool) (let open, known bool) {
	if len(nsgs) == 0 {
		if basic {
			return everything, true
		}
		return open{}, true
	}
	let = everything
	for _, id := range nsgs {
		g, ok := s.net.nsgs[id]
		if !ok {
			return open{}, false
		}
		let = let.and(inbound(g.rules(), to))
	}
	return let, true
}
