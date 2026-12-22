package main

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrRangeTooSmall is returned when a prefix has fewer addresses than asked for.
var ErrRangeTooSmall = errors.New("prefix has too few addresses")

// nthAddr returns the n-th address of prefix, counting the network address as 0.
func nthAddr(prefix netip.Prefix, n uint32) (netip.Addr, error) {
	prefix = prefix.Masked()
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits < 32 && uint64(n) >= uint64(1)<<hostBits {
		return netip.Addr{}, fmt.Errorf("%w: address %d of %s", ErrRangeTooSmall, n, prefix)
	}
	b := prefix.Addr().AsSlice()
	for i := len(b) - 1; n > 0 && i >= 0; i-- {
		sum := uint32(b[i]) + n&0xff
		b[i] = byte(sum)
		n = n>>8 + sum>>8
	}
	a, _ := netip.AddrFromSlice(b)
	return a, nil
}

// isDead says whether target i of a list with deadPct percent dead targets is
// a dead one. Dead targets are spread evenly: the count of dead targets among
// the first k is floor(k*deadPct/100).
func isDead(i, deadPct int) bool {
	return (i+1)*deadPct/100 > i*deadPct/100
}

// Target is one address to probe.
type Target struct {
	Addr string
	Dead bool
	Band int // band of a mix, see bandOf
}

// bandOf returns the band of an address in a mix: its last three bits. The
// responder sorts replies into bands by the same rule.
func bandOf(a netip.Addr) int {
	b := a.AsSlice()
	if len(b) == 0 {
		return 0
	}
	return int(b[len(b)-1]) & (mixBands - 1)
}

// buildTargets returns n targets, deadPct percent of them from the dead
// prefix, interleaved with the live ones. Live and dead targets are numbered
// separately, each from the first address of its prefix.
func buildTargets(live, dead netip.Prefix, n, deadPct int) ([]Target, error) {
	if n < 0 {
		return nil, fmt.Errorf("negative target count %d", n)
	}
	if deadPct < 0 || deadPct > 100 {
		return nil, fmt.Errorf("dead share %d%% is outside 0-100", deadPct)
	}
	out := make([]Target, 0, n)
	var nLive, nDead uint32
	for i := range n {
		prefix, idx := live, &nLive
		isD := isDead(i, deadPct)
		if isD {
			prefix, idx = dead, &nDead
		}
		a, err := nthAddr(prefix, *idx)
		if err != nil {
			return nil, err
		}
		*idx++
		out = append(out, Target{Addr: a.String(), Dead: isD, Band: bandOf(a)})
	}
	return out, nil
}
