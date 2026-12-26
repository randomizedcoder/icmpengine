package main

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrRangeTooSmall is returned when a prefix has fewer addresses than asked for.
var ErrRangeTooSmall = errors.New("prefix has too few addresses")

// mixBands is the number of RTT bands of a mix. A target's band is the last
// three bits of its address; the responder sorts replies by the same rule.
const mixBands = 8

// Target is one address to ping.
type Target struct {
	Addr netip.Addr
	Dead bool // in the dead prefix: never answers
	Band int  // band of a mix, see bandOf
}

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

// bandOf returns the band of an address in a mix: its last three bits.
func bandOf(a netip.Addr) int {
	b := a.AsSlice()
	if len(b) == 0 {
		return 0
	}
	return int(b[len(b)-1]) & (mixBands - 1)
}

// isDead says whether target i of a list with deadPct percent dead targets is
// a dead one. Dead targets are spread evenly: the count of dead targets among
// the first k is floor(k*deadPct/100).
func isDead(i, deadPct int) bool {
	return (i+1)*deadPct/100 > i*deadPct/100
}

// checkFamily checks the prefixes against family: 4 or 6 (every prefix of
// that family), or 46 (dual stack: at least one prefix of each).
func checkFamily(live []netip.Prefix, family int) error {
	var n4, n6 int
	for _, p := range live {
		if p.Addr().Is4() {
			n4++
		} else {
			n6++
		}
	}
	switch family {
	case 4:
		if n6 > 0 {
			return fmt.Errorf("family 4 with %d IPv6 prefixes", n6)
		}
	case 6:
		if n4 > 0 {
			return fmt.Errorf("family 6 with %d IPv4 prefixes", n4)
		}
	case 46:
		if n4 == 0 || n6 == 0 {
			return fmt.Errorf("family 46 needs IPv4 and IPv6 prefixes, have %d and %d", n4, n6)
		}
	default:
		return fmt.Errorf("family %d is not 4, 6 or 46", family)
	}
	return nil
}

// buildTargets returns n targets. Live targets are spread over the live
// prefixes in turn (target k from prefix k mod len(live)), so a split over
// two responders, or over two families, is even and interleaved. deadPct
// percent of the targets come from the dead prefix instead. Each prefix is
// numbered from its first address.
func buildTargets(live []netip.Prefix, dead netip.Prefix, n, deadPct, family int) ([]Target, error) {
	if n < 0 {
		return nil, fmt.Errorf("negative target count %d", n)
	}
	if deadPct < 0 || deadPct > 100 {
		return nil, fmt.Errorf("dead share %d%% is outside 0-100", deadPct)
	}
	if len(live) == 0 && deadPct < 100 {
		return nil, errors.New("no live prefix")
	}
	if deadPct > 0 && !dead.IsValid() {
		return nil, errors.New("dead share without a dead prefix")
	}
	if err := checkFamily(live, family); err != nil && deadPct < 100 {
		return nil, err
	}
	out := make([]Target, 0, n)
	var nLive, nDead uint32
	for i := range n {
		var (
			a   netip.Addr
			err error
		)
		d := isDead(i, deadPct)
		if d {
			a, err = nthAddr(dead, nDead)
			nDead++
		} else {
			k := int(nLive)
			a, err = nthAddr(live[k%len(live)], uint32(k/len(live))) //nolint:gosec // k < n <= 2^31
			nLive++
		}
		if err != nil {
			return nil, err
		}
		out = append(out, Target{Addr: a, Dead: d, Band: bandOf(a)})
	}
	return out, nil
}
