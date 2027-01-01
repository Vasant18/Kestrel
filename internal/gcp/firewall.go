package gcp

// This file works out what the firewall rules of a network let in from any
// address. It reads nothing.

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

type firewall struct {
	Name                  string          `json:"name"`
	Network               string          `json:"network"`
	Direction             string          `json:"direction"`
	Priority              *int            `json:"priority"`
	Disabled              bool            `json:"disabled"`
	SourceRanges          []string        `json:"sourceRanges"`
	SourceTags            []string        `json:"sourceTags"`
	SourceServiceAccounts []string        `json:"sourceServiceAccounts"`
	TargetTags            []string        `json:"targetTags"`
	TargetServiceAccounts []string        `json:"targetServiceAccounts"`
	Allowed               []firewallMatch `json:"allowed"`
	Denied                []firewallMatch `json:"denied"`
	LogConfig             struct {
		Enable bool `json:"enable"`
	} `json:"logConfig"`
	Created string `json:"creationTimestamp"`
}

type firewallMatch struct {
	Protocol string   `json:"IPProtocol"`
	Ports    []string `json:"ports"`
}

func (f *firewall) ingress() bool {
	return f.Direction == "" || strings.EqualFold(f.Direction, "INGRESS")
}

func (f *firewall) priority() int {
	if f.Priority == nil {
		return 1000
	}
	return *f.Priority
}

// sources are the addresses of one family the rule is about. A rule that names
// no source at all means every IPv4 address.
func (f *firewall) sources(v6 bool) addrSet {
	ranges := f.SourceRanges
	if len(ranges) == 0 && len(f.SourceTags) == 0 && len(f.SourceServiceAccounts) == 0 {
		ranges = []string{"0.0.0.0/0"}
	}
	return parseRanges(ranges, v6)
}

// appliesTo reports whether the rule is for an instance with these network tags
// and service accounts.
func (f *firewall) appliesTo(tags, accounts []string) bool {
	if len(f.TargetTags) == 0 && len(f.TargetServiceAccounts) == 0 {
		return true
	}
	shares := func(a, b []string) bool {
		return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
	}
	return shares(f.TargetTags, tags) || shares(f.TargetServiceAccounts, accounts)
}

// The protocols that carry ports, and the others a rule may name. ICMP alone
// is not a way in and does not count as exposure.
var (
	portProtocols  = []string{"tcp", "udp", "sctp"}
	otherProtocols = []string{"esp", "ah", "other"}
)

var protocolNumbers = map[string]string{"6": "tcp", "17": "udp", "132": "sctp", "50": "esp", "51": "ah", "1": "icmp", "58": "icmp"}

// span is a range of ports, both ends included.
type span struct{ from, to int }

var everyPort = span{0, 65535}

func merge(spans []span) []span {
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.from, b.from) })
	var out []span
	for _, s := range spans {
		if n := len(out); n > 0 && s.from <= out[n-1].to+1 {
			out[n-1].to = max(out[n-1].to, s.to)
			continue
		}
		out = append(out, s)
	}
	return out
}

// spansOf reads the ports of a match. ok is false when one can not be read, and
// the match then counts as every port.
func spansOf(ports []string) (out []span, ok bool) {
	if len(ports) == 0 {
		return []span{everyPort}, true
	}
	for _, p := range ports {
		low, high, isRange := strings.Cut(p, "-")
		if !isRange {
			high = low
		}
		from, err1 := strconv.Atoi(low)
		to, err2 := strconv.Atoi(high)
		if err1 != nil || err2 != nil || from < 0 || to > 65535 || from > to {
			return []span{everyPort}, false
		}
		out = append(out, span{from, to})
	}
	return out, true
}

// protocols says which of the protocols a match is about.
func protocols(name string) []string {
	p := strings.ToLower(name)
	if n, ok := protocolNumbers[p]; ok {
		p = n
	}
	switch {
	case p == "all":
		return slices.Concat(portProtocols, otherProtocols)
	case slices.Contains(portProtocols, p), p == "esp", p == "ah":
		return []string{p}
	case p == "icmp":
		return nil
	}
	return []string{"other"}
}

// ports is what is open, by protocol.
type ports map[string][]span

func (p ports) add(o ports) {
	for protocol, spans := range o {
		p[protocol] = merge(append(p[protocol], spans...))
	}
}

// list writes the ports in the form of open_ports.
func (p ports) list() []string {
	all := len(p) > 0
	for _, protocol := range portProtocols {
		s := p[protocol]
		all = all && len(s) == 1 && s[0].from <= 1 && s[0].to == 65535
	}
	if all {
		return []string{"all"}
	}
	out := []string{}
	for _, protocol := range slices.Concat(portProtocols, otherProtocols) {
		for _, s := range p[protocol] {
			switch {
			case slices.Contains(otherProtocols, protocol):
				out = append(out, protocol+"/0")
			case s.from == s.to:
				out = append(out, fmt.Sprintf("%s/%d", protocol, s.from))
			default:
				out = append(out, fmt.Sprintf("%s/%d-%d", protocol, s.from, s.to))
			}
		}
	}
	return slices.Compact(out)
}

// maxWork bounds what working out the open ports of one machine may take.
var maxWork = 20_000_000

// matched is a rule as one protocol sees it.
type matched struct {
	name    string
	deny    bool
	sources addrSet
	spans   []span
}

// openToAnywhere works out what the ingress rules let in from every address of
// one family. Rules are taken by priority, and at the same priority a deny goes
// first. The sources of several rules add up. A deny closes a port once the
// denies cover every address; a deny for only some leaves the port open to the
// rest. With no rule, nothing comes in.
//
// names are the rules that opened something. ok is false when the rules are
// more than can be worked out, and nothing is then known.
func openToAnywhere(rules []firewall, tags, accounts []string, v6 bool) (open ports, names []string, ok bool) {
	var apply []*firewall
	for i := range rules {
		f := &rules[i]
		if !f.Disabled && f.ingress() && f.appliesTo(tags, accounts) {
			apply = append(apply, f)
		}
	}
	slices.SortStableFunc(apply, func(a, b *firewall) int {
		return cmp.Or(cmp.Compare(a.priority(), b.priority()), cmp.Compare(len(b.Denied), len(a.Denied)), cmp.Compare(a.Name, b.Name))
	})

	byProtocol := map[string][]matched{}
	var allowed []addrRange
	work := 0
	for _, f := range apply {
		sources := f.sources(v6)
		if len(sources) == 0 {
			continue
		}
		deny := len(f.Denied) > 0
		matches := f.Allowed
		if deny {
			matches = f.Denied
		}
		spans := map[string][]span{}
		for _, m := range matches {
			found, readable := spansOf(m.Ports)
			// A deny that can not be read denies nothing.
			if !readable && deny {
				continue
			}
			for _, protocol := range protocols(m.Protocol) {
				spans[protocol] = append(spans[protocol], found...)
			}
		}
		for protocol, found := range spans {
			byProtocol[protocol] = append(byProtocol[protocol], matched{f.Name, deny, sources, merge(found)})
		}
		if !deny {
			allowed = append(allowed, sources...)
		}
	}
	open = ports{}
	// Most networks let no rule together reach every address.
	slices.SortFunc(allowed, func(a, b addrRange) int { return a.from.Compare(b.from) })
	var together addrSet
	for _, r := range allowed {
		together = together.append(r)
	}
	if !together.everything() {
		return open, nil, true
	}

	used := map[string]bool{}
	for protocol, list := range byProtocol {
		// The ports are cut where some rule begins or ends, so that every
		// rule covers a piece wholly or not at all.
		var cuts []int
		for _, m := range list {
			for _, s := range m.spans {
				cuts = append(cuts, s.from, s.to+1)
			}
		}
		slices.Sort(cuts)
		cuts = slices.Compact(cuts)
		for i := 0; i+1 < len(cuts); i++ {
			piece := span{cuts[i], cuts[i+1] - 1}
			var let, refused addrSet
			var by []string
			for _, m := range list {
				if work++; work > maxWork {
					return ports{}, nil, false
				}
				k, _ := slices.BinarySearchFunc(m.spans, piece.from, func(s span, port int) int { return cmp.Compare(s.to, port) })
				if k == len(m.spans) || m.spans[k].from > piece.from {
					continue
				}
				if m.deny {
					work += len(refused) + len(m.sources)
					if refused = refused.union(m.sources); refused.everything() {
						break
					}
					continue
				}
				work += len(let) + len(m.sources)
				by = append(by, m.name)
				if let = let.union(m.sources); let.everything() {
					break
				}
			}
			if let.everything() {
				open[protocol] = append(open[protocol], piece)
				for _, name := range by {
					used[name] = true
				}
			}
		}
		if len(open[protocol]) > 0 {
			open[protocol] = merge(open[protocol])
		}
	}
	return open, slices.Sorted(maps.Keys(used)), true
}
