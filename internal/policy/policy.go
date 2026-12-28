// SPDX-License-Identifier: Apache-2.0

// Package policy reads what a network is to have of Samewire from the labels
// virtax keeps for it, so that every worker of a cluster is told the same.
package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Sacura1/samewire/internal/virtax"
)

// The labels, on a network unless it says otherwise.
const (
	Switch = "samewire"         // on or off
	Moving = "samewire.vips"    // the addresses that may move, comma-separated
	Limit  = "samewire.limit"   // packets to everyone, a second and machine
	ForkOf = "samewire.fork-of" // the network a fork was made of
	Kept   = "samewire.kept"    // on a machine: the addresses it had where it was forked, as eth0=10.64.0.2
)

// Defaults for a network whose labels say nothing.
const DefaultRate = 1000

// MostAddresses is how many moving addresses one network may have.
const MostAddresses = 4096

// Policy is what one network is to have.
type Policy struct {
	Number    uint64
	ID        string
	Name      string
	On        bool
	ForkOf    string
	Moving    []netip.Prefix
	Kept      map[netip.Addr]virtax.Address // each to the one machine that may have it
	Rate      uint32
	Broadcast virtax.Address // of the network's own range, or 0
	Problems  []string
}

// Of reads the policy of a network. A label that says nothing sensible is a
// problem to tell, and never turns into something wider than was asked.
func Of(network virtax.Network, on bool) Policy {
	p := Policy{
		Number: virtax.Number(network.ID), ID: network.ID, Name: network.Name,
		On: on, Rate: DefaultRate, ForkOf: network.Labels[ForkOf],
		Kept: map[netip.Addr]virtax.Address{},
	}
	switch said := network.Labels[Switch]; said {
	case "":
	case "on":
		p.On = true
	case "off":
		p.On = false
	default:
		p.Problems = append(p.Problems, fmt.Sprintf("label %s is %q, not on or off", Switch, said))
	}
	moving, err := ParseMoving(network.Labels[Moving])
	if err != nil {
		p.Problems = append(p.Problems, fmt.Sprintf("label %s: %v", Moving, err))
	} else {
		p.Moving = moving
	}
	if said := network.Labels[Limit]; said != "" {
		if rate, err := ParseRate(said); err != nil {
			p.Problems = append(p.Problems, fmt.Sprintf("label %s: %v", Limit, err))
		} else {
			p.Rate = rate
		}
	}
	if span, err := netip.ParsePrefix(network.Range); err == nil && span.Addr().Is4() && span.Bits() < 31 {
		p.Broadcast = virtax.AddressOf(last(span))
	}
	return p
}

// ParseKept reads the addresses a forked machine had, by the names of its devices.
func ParseKept(text string) map[string]netip.Addr {
	kept := map[string]netip.Addr{}
	for _, part := range strings.Split(text, ",") {
		device, address, _ := strings.Cut(strings.TrimSpace(part), "=")
		if at, err := netip.ParseAddr(address); err == nil && at.Is4() && device != "" {
			kept[device] = at
		}
	}
	return kept
}

// ParseRate reads a limit in packets a second.
func ParseRate(text string) (uint32, error) {
	rate, err := strconv.ParseUint(text, 10, 32)
	if err != nil || rate < 1 || rate > 1_000_000 {
		return 0, fmt.Errorf("%q is not a number of packets a second from 1 to 1000000", text)
	}
	return uint32(rate), nil
}

// ParseMoving reads addresses and blocks, separated by commas.
func ParseMoving(text string) ([]netip.Prefix, error) {
	var all []netip.Prefix
	count := 0
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix, err := ParseBlock(part)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(all, prefix) {
			all = append(all, prefix)
			count += 1 << (32 - prefix.Bits())
		}
		if count > MostAddresses {
			return nil, fmt.Errorf("more than %d addresses", MostAddresses)
		}
	}
	return all, nil
}

// ParseBlock reads one address, or one block of addresses, that may move.
func ParseBlock(text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		address, err := netip.ParseAddr(text)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a block such as 192.168.50.0/28", text)
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s is not IPv4, which virtax's networks carry", text)
	}
	if prefix.Bits() < 20 {
		return netip.Prefix{}, fmt.Errorf("%s is wider than a /20", text)
	}
	prefix = prefix.Masked()
	for _, never := range []string{"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3"} {
		if netip.MustParsePrefix(never).Overlaps(prefix) {
			return netip.Prefix{}, fmt.Errorf("%s lies in %s, which no machine can hold", text, never)
		}
	}
	return prefix, nil
}

// Text is the label's value for the blocks.
func Text(blocks []netip.Prefix) string {
	parts := make([]string, len(blocks))
	for i, block := range blocks {
		parts[i] = Short(block)
	}
	return strings.Join(parts, ",")
}

// Short is a block without the /32 of a single address.
func Short(block netip.Prefix) string {
	if block.IsSingleIP() {
		return block.Addr().String()
	}
	return block.String()
}

func last(span netip.Prefix) netip.Addr {
	four := span.Masked().Addr().As4()
	host := uint32(1)<<(32-span.Bits()) - 1
	for i := range four {
		four[i] |= byte(host >> (24 - 8*i))
	}
	return netip.AddrFrom4(four)
}
