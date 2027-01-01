package aws

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// span is a range of port numbers, both ends included.
type span struct{ from, to int }

var allPorts = []span{{0, 65535}}

// joined sorts spans and merges those that touch.
func joined(list []span) []span {
	slices.SortFunc(list, func(a, b span) int { return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(a.to, b.to)) })
	var out []span
	for _, s := range list {
		if n := len(out); n > 0 && s.from <= out[n-1].to+1 {
			out[n-1].to = max(out[n-1].to, s.to)
			continue
		}
		out = append(out, s)
	}
	return out
}

func both(a, b []span) []span {
	var out []span
	for _, x := range a {
		for _, y := range b {
			if from, to := max(x.from, y.from), min(x.to, y.to); from <= to {
				out = append(out, span{from, to})
			}
		}
	}
	return joined(out)
}

func without(a, b []span) []span {
	out := slices.Clone(a)
	for _, cut := range b {
		var next []span
		for _, s := range out {
			if cut.to < s.from || cut.from > s.to {
				next = append(next, s)
				continue
			}
			if s.from < cut.from {
				next = append(next, span{s.from, cut.from - 1})
			}
			if s.to > cut.to {
				next = append(next, span{cut.to + 1, s.to})
			}
		}
		out = next
	}
	return out
}

// portSet is a set of TCP and UDP ports.
type portSet struct{ tcp, udp []span }

var everyPort = portSet{tcp: allPorts, udp: allPorts}

func (p portSet) empty() bool { return len(p.tcp) == 0 && len(p.udp) == 0 }

func (p portSet) union(q portSet) portSet {
	return portSet{joined(slices.Concat(p.tcp, q.tcp)), joined(slices.Concat(p.udp, q.udp))}
}

func (p portSet) intersect(q portSet) portSet { return portSet{both(p.tcp, q.tcp), both(p.udp, q.udp)} }

// minus is what is in p and not in q.
func (p portSet) minus(q portSet) portSet {
	return portSet{without(p.tcp, q.tcp), without(p.udp, q.udp)}
}

// ports makes a set from the protocol and range of a firewall rule. Protocols
// without ports, such as ICMP, give nothing.
func ports(protocol string, from, to *int) portSet {
	switch strings.ToLower(protocol) {
	case "-1", "all":
		return everyPort
	}
	s := span{0, 65535}
	if from != nil && to != nil && *from >= 0 && *to >= *from && *to <= 65535 {
		s = span{*from, *to}
	}
	switch strings.ToLower(protocol) {
	case "tcp", "6":
		return portSet{tcp: []span{s}}
	case "udp", "17":
		return portSet{udp: []span{s}}
	}
	return portSet{}
}

// list writes the set as "tcp/443", "tcp/8000-9000" or "all".
func (p portSet) list() []string {
	if slices.Equal(p.tcp, allPorts) && slices.Equal(p.udp, allPorts) {
		return []string{"all"}
	}
	out := []string{}
	write := func(protocol string, spans []span) {
		for _, s := range spans {
			text := protocol + "/" + strconv.Itoa(s.from)
			if s.to != s.from {
				text += "-" + strconv.Itoa(s.to)
			}
			out = append(out, text)
		}
	}
	write("tcp", p.tcp)
	write("udp", p.udp)
	return out
}
