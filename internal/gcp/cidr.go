package gcp

// Sets of addresses, to tell when the ranges of a setting add up to every
// address: 0.0.0.0/1 with 128.0.0.0/1 is the whole internet.

import (
	"net/netip"
	"slices"
)

// maxRanges is the most ranges of one setting that are looked at. Google takes
// far fewer.
const maxRanges = 20_000

// addrRange is a run of addresses, both ends included.
type addrRange struct{ from, to netip.Addr }

// addrSet is runs of one family in order, none touching the next.
type addrSet []addrRange

// parseRanges reads the ranges of one family. Text that is no range stands for
// no address.
func parseRanges(list []string, v6 bool) addrSet {
	var all []addrRange
	for _, text := range list[:min(len(list), maxRanges)] {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			a, err := netip.ParseAddr(text)
			if err != nil || a.Zone() != "" {
				continue
			}
			prefix = netip.PrefixFrom(a, a.BitLen())
		}
		if prefix.Addr().Is4() == v6 {
			continue
		}
		prefix = prefix.Masked()
		end := prefix.Addr().AsSlice()
		for i := prefix.Bits(); i < len(end)*8; i++ {
			end[i/8] |= 0x80 >> (i % 8)
		}
		to, _ := netip.AddrFromSlice(end)
		all = append(all, addrRange{prefix.Addr(), to})
	}
	slices.SortFunc(all, func(a, b addrRange) int { return a.from.Compare(b.from) })
	var out addrSet
	for _, r := range all {
		out = out.append(r)
	}
	return out
}

// append adds a run that starts no earlier than the last one.
func (s addrSet) append(r addrRange) addrSet {
	n := len(s)
	if n == 0 || r.from.Compare(s[n-1].to) > 0 && s[n-1].to.Next() != r.from {
		return append(s, r)
	}
	if r.to.Compare(s[n-1].to) > 0 {
		s[n-1].to = r.to
	}
	return s
}

func (s addrSet) union(o addrSet) addrSet {
	if len(s) == 0 {
		return slices.Clone(o)
	}
	out := make(addrSet, 0, len(s)+len(o))
	for len(s) > 0 || len(o) > 0 {
		if len(o) == 0 || len(s) > 0 && s[0].from.Compare(o[0].from) <= 0 {
			out, s = out.append(s[0]), s[1:]
		} else {
			out, o = out.append(o[0]), o[1:]
		}
	}
	return out
}

// everything reports whether the set is every address of its family.
func (s addrSet) everything() bool {
	// Only the last address of a family has none after it.
	return len(s) == 1 && !s[0].from.Prev().IsValid() && !s[0].to.Next().IsValid()
}

// coversAll reports whether the ranges hold every address of IPv4 or of IPv6.
func coversAll(list []string) bool {
	return parseRanges(list, false).everything() || parseRanges(list, true).everything()
}
