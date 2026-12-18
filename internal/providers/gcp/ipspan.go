package gcp

import (
	"math/big"
	"net/netip"
	"slices"
)

// The verdict of `instance firewall --port` splits the address space at
// the edges of the ranges of the rules into spans, each of which every
// rule matches whole or not at all, and evaluates one address of each.

// ipSpan is the addresses lo to hi, both included, of one family.
type ipSpan struct{ lo, hi netip.Addr }

// lastAddr is the last address of the prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// familyRoot is the prefix that holds every address of the family.
func familyRoot(v6 bool) netip.Prefix {
	if v6 {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
}

// splitSpans cuts the address space of the family at the edges of the
// prefixes of that family into the spans they make, in address order.
func splitSpans(v6 bool, prefixes []netip.Prefix) []ipSpan {
	root := familyRoot(v6)
	cuts := []netip.Addr{root.Addr()}
	for _, p := range prefixes {
		if p.Addr().Is6() != v6 {
			continue
		}
		cuts = append(cuts, p.Masked().Addr())
		if next := lastAddr(p).Next(); next.IsValid() {
			cuts = append(cuts, next)
		}
	}
	slices.SortFunc(cuts, netip.Addr.Compare)
	cuts = slices.Compact(cuts)
	out := make([]ipSpan, len(cuts))
	for i, c := range cuts {
		hi := lastAddr(root)
		if i+1 < len(cuts) {
			hi = cuts[i+1].Prev()
		}
		out[i] = ipSpan{c, hi}
	}
	return out
}

// spanSize is the number of addresses of the span.
func spanSize(s ipSpan) *big.Int {
	lo := new(big.Int).SetBytes(s.lo.AsSlice())
	n := new(big.Int).SetBytes(s.hi.AsSlice())
	n.Sub(n, lo)
	return n.Add(n, big.NewInt(1))
}

// spanPrefixes are the fewest prefixes that hold exactly the span, in
// address order.
func spanPrefixes(s ipSpan) []netip.Prefix {
	var out []netip.Prefix
	lo := s.lo
	for {
		p := netip.PrefixFrom(lo, lo.BitLen())
		for bits := 0; bits < lo.BitLen(); bits++ {
			q := netip.PrefixFrom(lo, bits)
			if q.Masked().Addr() == lo && lastAddr(q).Compare(s.hi) <= 0 {
				p = q
				break
			}
		}
		out = append(out, p)
		end := lastAddr(p)
		if end.Compare(s.hi) >= 0 {
			return out
		}
		lo = end.Next()
	}
}
