package azure

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// This file judges network security groups. It holds no requests: rules in,
// the ports that any address on the internet can reach out.

type securityRule struct {
	Name       string `json:"name"`
	Properties struct {
		Access                     string   `json:"access"`
		Direction                  string   `json:"direction"`
		Protocol                   string   `json:"protocol"`
		Priority                   int      `json:"priority"`
		SourceAddressPrefix        string   `json:"sourceAddressPrefix"`
		SourceAddressPrefixes      []string `json:"sourceAddressPrefixes"`
		SourcePortRange            string   `json:"sourcePortRange"`
		SourcePortRanges           []string `json:"sourcePortRanges"`
		DestinationAddressPrefix   string   `json:"destinationAddressPrefix"`
		DestinationAddressPrefixes []string `json:"destinationAddressPrefixes"`
		DestinationPortRange       string   `json:"destinationPortRange"`
		DestinationPortRanges      []string `json:"destinationPortRanges"`
		SourceGroups               []ref    `json:"sourceApplicationSecurityGroups"`
		DestinationGroups          []ref    `json:"destinationApplicationSecurityGroups"`
	} `json:"properties"`
}

// span is a range of ports, both ends included.
type span struct{ low, high int }

// spans is sorted and its ranges do not touch.
type spans []span

var allPorts = spans{{0, 65535}}

func union(a, b spans) spans {
	all := slices.Concat(a, b)
	slices.SortFunc(all, func(x, y span) int { return cmp.Compare(x.low, y.low) })
	var out spans
	for _, s := range all {
		if n := len(out); n > 0 && s.low <= out[n-1].high+1 {
			out[n-1].high = max(out[n-1].high, s.high)
			continue
		}
		out = append(out, s)
	}
	return out
}

func intersect(a, b spans) spans {
	var out spans
	for _, x := range a {
		for _, y := range b {
			if low, high := max(x.low, y.low), min(x.high, y.high); low <= high {
				out = append(out, span{low, high})
			}
		}
	}
	return union(out, nil)
}

func subtract(a, b spans) spans {
	out := slices.Clone(a)
	for _, cut := range b {
		var next spans
		for _, s := range out {
			if cut.high < s.low || cut.low > s.high {
				next = append(next, s)
				continue
			}
			if s.low < cut.low {
				next = append(next, span{s.low, cut.low - 1})
			}
			if s.high > cut.high {
				next = append(next, span{cut.high + 1, s.high})
			}
		}
		out = next
	}
	return out
}

func (s spans) has(port int) bool {
	return slices.ContainsFunc(s, func(x span) bool { return x.low <= port && port <= x.high })
}

// open is the ports that are let in, by protocol.
type open struct{ tcp, udp spans }

var everything = open{allPorts, allPorts}

func (o open) and(p open) open { return open{intersect(o.tcp, p.tcp), intersect(o.udp, p.udp)} }
func (o open) or(p open) open  { return open{union(o.tcp, p.tcp), union(o.udp, p.udp)} }
func (o open) empty() bool     { return len(o.tcp) == 0 && len(o.udp) == 0 }

const maxPortEntries = 64

// list writes the ports the way the open_ports property holds them.
func (o open) list() []string {
	full := func(s spans) bool { return len(s) == 1 && s[0].low <= 1 && s[0].high == 65535 }
	if full(o.tcp) && full(o.udp) {
		return []string{"all"}
	}
	out := []string{}
	for _, p := range []struct {
		name string
		s    spans
	}{{"tcp", o.tcp}, {"udp", o.udp}} {
		for _, s := range p.s {
			if s.low == s.high {
				out = append(out, p.name+"/"+strconv.Itoa(s.low))
			} else {
				out = append(out, fmt.Sprintf("%s/%d-%d", p.name, s.low, s.high))
			}
		}
	}
	if len(out) > maxPortEntries {
		// Too many to tell apart: say all, which no rule takes for less than it is.
		return []string{"all"}
	}
	return out
}

// parsePorts reads "22", "1000-2000" and "*".
func parsePorts(text []string) (out spans, ok bool) {
	ok = true
	for _, t := range text {
		switch t = strings.TrimSpace(t); t {
		case "":
			continue
		case "*":
			out = union(out, allPorts)
			continue
		}
		low, high, isRange := strings.Cut(t, "-")
		if !isRange {
			high = low
		}
		a, err1 := strconv.Atoi(low)
		b, err2 := strconv.Atoi(high)
		if err1 != nil || err2 != nil || a < 0 || b > 65535 || a > b {
			ok = false
			continue
		}
		out = union(out, spans{{a, b}})
	}
	return out, ok
}

// target is where the traffic goes: the address of an interface, or the subnet
// the instances of a scale set get theirs from.
type target struct {
	addresses []netip.Prefix
	groups    []string // application security groups, lower case ids
	any       bool     // whatever a rule names: used to judge a group by itself
	outside   bool     // the address is not one of the virtual network
}

// values joins the single and the plural form of a field.
func values(one string, many []string) []string {
	if one == "" {
		return many
	}
	return append([]string{one}, many...)
}

// fromInternet reports whether a source covers the internet of one address
// family. An allow needs any address of it, and half of them count; a deny has
// to cover all of them to close a port.
func fromInternet(prefixes []string, six, deny bool) bool {
	var halves [2]bool
	for _, p := range prefixes {
		if p == "*" || strings.EqualFold(p, "Internet") {
			return true
		}
		n, err := netip.ParsePrefix(p)
		if err != nil || n.Addr().Is6() != six {
			continue
		}
		switch n.Bits() {
		case 0:
			return true
		case 1:
			if !deny {
				return true
			}
			halves[n.Masked().Addr().AsSlice()[0]>>7] = true
		}
	}
	return halves[0] && halves[1]
}

// hits says whether a rule's destination is the target. An allow needs to reach
// some of it; a deny has to cover all of it to close a port.
func (t target) hits(r *securityRule, deny bool) bool {
	p := &r.Properties
	if t.any && !deny {
		return true
	}
	for _, g := range p.DestinationGroups {
		if slices.Contains(t.groups, strings.ToLower(g.ID)) {
			return true
		}
	}
	for _, d := range values(p.DestinationAddressPrefix, p.DestinationAddressPrefixes) {
		if d == "*" {
			return true
		}
		if t.any {
			continue
		}
		if strings.EqualFold(d, "VirtualNetwork") {
			if t.outside {
				continue
			}
			return true
		}
		n, err := netip.ParsePrefix(d)
		if err != nil {
			a, err := netip.ParseAddr(d)
			if err != nil {
				continue // a service tag of addresses that are not the target's
			}
			n = netip.PrefixFrom(a, a.BitLen())
		}
		if len(t.addresses) == 0 {
			if !deny {
				return true
			}
			continue
		}
		covered := 0
		for _, a := range t.addresses {
			if n.Overlaps(a) && !deny {
				return true
			}
			if n.Bits() <= a.Bits() && n.Contains(a.Addr()) {
				covered++
			}
		}
		if deny && covered == len(t.addresses) {
			return true
		}
	}
	return false
}

// inbound works out what one group lets in from any address on the internet to
// the target, over either address family. IPv4 and IPv6 are judged apart: a
// rule for one says nothing about the other.
func inbound(rules []securityRule, t target) open {
	sorted := slices.Clone(rules)
	slices.SortStableFunc(sorted, func(a, b securityRule) int {
		return cmp.Compare(a.Properties.Priority, b.Properties.Priority)
	})
	var result open
	for _, six := range []bool{false, true} {
		of := t
		of.addresses = nil
		for _, a := range t.addresses {
			if a.Addr().Is6() == six {
				of.addresses = append(of.addresses, a)
			}
		}
		// A target whose addresses are all of the other family is not reached
		// over this one.
		if len(of.addresses) == 0 && len(t.addresses) > 0 {
			continue
		}
		result = result.or(decide(sorted, of, six))
	}
	return result
}

// decide walks the rules, sorted by priority, for one family. The first rule
// that matches a port decides it, and a port that no rule matches is closed.
func decide(sorted []securityRule, t target, six bool) open {
	var result open
	undecided := everything
	for i := range sorted {
		r := &sorted[i]
		p := &r.Properties
		deny := !strings.EqualFold(p.Access, "Allow")
		if !strings.EqualFold(p.Direction, "Inbound") || !fromInternet(values(p.SourceAddressPrefix, p.SourceAddressPrefixes), six, deny) {
			continue
		}
		if !t.hits(r, deny) {
			continue
		}
		from, _ := parsePorts(values(p.SourcePortRange, p.SourcePortRanges))
		if deny && !(len(from) == 1 && from[0] == allPorts[0]) {
			continue // it closes the port only to some callers
		}
		ports, ok := parsePorts(values(p.DestinationPortRange, p.DestinationPortRanges))
		if !ok && !deny {
			ports = allPorts // a rule that can not be read counts as open
		}
		claim := open{}
		switch strings.ToLower(p.Protocol) {
		case "tcp":
			claim.tcp = ports
		case "udp":
			claim.udp = ports
		case "*":
			claim = open{ports, ports}
		default:
			continue // ICMP, ESP and AH have no ports
		}
		claim = claim.and(undecided)
		if !deny {
			result = result.or(claim)
		}
		undecided = open{subtract(undecided.tcp, claim.tcp), subtract(undecided.udp, claim.udp)}
	}
	return result
}
