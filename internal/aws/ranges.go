package aws

import "net/netip"

// block is a range of addresses and the ports a rule allows or denies to it.
type block struct {
	prefix netip.Prefix
	ports  portSet
}

// blockOf reads a range. A text that is none gives a block that covers nothing.
func blockOf(cidr string, p portSet) block {
	prefix, _ := netip.ParsePrefix(cidr)
	return block{prefix.Masked(), p}
}

// openToEvery returns the ports that the blocks together give to every address
// of a family, named by its whole range. Halves, quarters or any other set of
// blocks that leaves no address out count the same as the whole range.
func openToEvery(family string, blocks []block) portSet {
	whole := netip.MustParsePrefix(family)
	var ofFamily []block
	for _, b := range blocks {
		if b.prefix.IsValid() && b.prefix.Addr().Is4() == whole.Addr().Is4() {
			ofFamily = append(ofFamily, b)
		}
	}
	return covering(whole, ofFamily)
}

// covering walks down the two halves of a range, as far as there are blocks that
// are smaller than it. The depth is at most the number of bits of an address.
func covering(within netip.Prefix, blocks []block) portSet {
	var here portSet // from blocks that hold the whole range
	var smaller []block
	for _, b := range blocks {
		if b.prefix.Bits() <= within.Bits() {
			here = here.union(b.ports)
		} else {
			smaller = append(smaller, b)
		}
	}
	low, high := halves(within)
	var inLow, inHigh []block
	for _, b := range smaller {
		if low.Contains(b.prefix.Addr()) {
			inLow = append(inLow, b)
		} else {
			inHigh = append(inHigh, b)
		}
	}
	// A port is covered by smaller blocks only when both halves have it.
	if len(inLow) == 0 || len(inHigh) == 0 {
		return here
	}
	return here.union(covering(low, inLow).intersect(covering(high, inHigh)))
}

// halves splits a range in two. It is not called on a single address with blocks
// smaller than it, of which there are none.
func halves(p netip.Prefix) (low, high netip.Prefix) {
	bits := p.Bits()
	raw := p.Addr().AsSlice()
	if bits >= len(raw)*8 {
		return p, p
	}
	low = netip.PrefixFrom(p.Addr(), bits+1)
	raw[bits/8] |= 0x80 >> (bits % 8)
	upper, _ := netip.AddrFromSlice(raw)
	return low, netip.PrefixFrom(upper, bits+1)
}
