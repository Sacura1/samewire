// SPDX-License-Identifier: Apache-2.0

// Package policy reads what a network is to have of Samewire from the labels
// virtax keeps for it, so that every worker of a cluster is told the same.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Sacura1/samewire/internal/virtax"
)

// The labels, on a network unless it says otherwise.
const (
	Switch    = "samewire"            // on or off
	Moving    = "samewire.vips"       // the addresses that may move, comma-separated
	Limit     = "samewire.limit"      // packets to everyone, a second and machine
	ForkOf    = "samewire.fork-of"    // the network a fork was made of
	Standbys  = "samewire.standby"    // the addresses with a standby, and which machines have them
	StandbyOf = "samewire.standby-of" // on a machine Samewire made as one: of which address
	Kept      = "samewire.kept"       // on a machine: the addresses it had where it was forked, as eth0=10.64.0.2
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
	Standbys  []Standby
	Rate      uint32
	Broadcast virtax.Address        // of the network's own range, or 0
	Keys      map[netip.Addr]string // the names of its workers' keys, by their addresses
	Problems  []string
}

// Of reads the policy of a network. A label that says nothing sensible is a
// problem to tell, and never turns into something wider than was asked.
func Of(network virtax.Network, on bool) Policy {
	p := Policy{
		Number: virtax.Number(network.ID), ID: network.ID, Name: network.Name,
		On: on, Rate: DefaultRate, ForkOf: network.Labels[ForkOf],
		Kept: map[netip.Addr]virtax.Address{}, Keys: map[netip.Addr]string{},
	}
	for name, value := range network.Labels {
		if at, is := strings.CutPrefix(name, key); is {
			if worker, err := netip.ParseAddr(at); err == nil && value != "" {
				p.Keys[worker] = value
			}
		}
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
	standbys, err := ParseStandbys(network.Labels[Standbys])
	if err != nil {
		p.Problems = append(p.Problems, fmt.Sprintf("label %s: %v", Standbys, err))
	}
	for _, is := range standbys {
		if slices.ContainsFunc(p.Moving, func(block netip.Prefix) bool { return block.Contains(is.Address) }) {
			p.Standbys = append(p.Standbys, is)
		} else {
			p.Problems = append(p.Problems, fmt.Sprintf("%s is to have a standby and is none of the addresses that may move", is.Address))
		}
	}
	if span, err := netip.ParsePrefix(network.Range); err == nil && span.Addr().Is4() && span.Bits() < 31 {
		p.Broadcast = virtax.AddressOf(last(span))
	}
	return p
}

// Standby is an address that is to have a standby. In its label it is
//
//	ADDRESS=ACTIVE                       one is to be made
//	ADDRESS=ACTIVE/@WORKER/MADE          it is being made, on that worker
//	ADDRESS=ACTIVE/STANDBY@WORKER/MADE   it is there
//
// While it is made the same as the active machine again, MADE is followed by a
// dot and what it was before: if the active one dies meanwhile, the standby
// takes over as it was then.
//
// With /asks behind that, neither side goes on without the other before
// virtax's control has settled which.
type Standby struct {
	Address netip.Addr
	Active  netip.Addr // the machine that answers
	Standby netip.Addr // the one that is ready to
	Worker  netip.Addr // of the standby
	Made    uint64     // when, in milliseconds: it tells one standby from the next
	Before  uint64     // what Made was, while the standby is made the same again
	Asks    bool
}

// InLabel is the standby as its label has it. That does not name the machine
// while it is made the same as the active one again.
func (s Standby) InLabel() Standby {
	if s.Before != 0 {
		s.Standby = netip.Addr{}
	}
	return s
}

const (
	asks = "asks"
	key  = "samewire.key-"
)

// KeyOf is the label by which a worker's key is known to the others.
func KeyOf(worker netip.Addr) string { return key + worker.String() }

// Speaks is the label by which the machine that goes on is marked, and Mark its value.
func Speaks(address netip.Addr) string { return "samewire.speaks-" + address.String() }
func Mark(made uint64) string          { return strconv.FormatUint(made, 36) }

func (s Standby) String() string {
	is := s.Address.String() + "=" + s.Active.String()
	if s.Made == 0 {
		return is
	}
	is += "/"
	if s.Standby.IsValid() {
		is += s.Standby.String()
	}
	is += "@" + s.Worker.String() + "/" + Mark(s.Made)
	if s.Before != 0 {
		is += "." + Mark(s.Before)
	}
	if s.Asks {
		is += "/" + asks
	}
	return is
}

// ParseStandbys reads the label of the addresses that have a standby.
func ParseStandbys(text string) ([]Standby, error) {
	var all []Standby
	four := func(text string) (netip.Addr, error) {
		is, err := netip.ParseAddr(text)
		if err != nil || !is.Is4() {
			return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", text)
		}
		return is, nil
	}
	for _, part := range strings.Split(text, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		var is Standby
		address, rest, _ := strings.Cut(part, "=")
		fields := strings.Split(rest, "/")
		if len(fields) == 4 && fields[3] == asks {
			is.Asks, fields = true, fields[:3]
		}
		var failures [4]error
		is.Address, failures[0] = four(address)
		is.Active, failures[1] = four(fields[0])
		if len(fields) == 3 {
			standby, worker, _ := strings.Cut(fields[1], "@")
			if standby != "" {
				is.Standby, failures[2] = four(standby)
			}
			is.Worker, failures[3] = four(worker)
			made, before, _ := strings.Cut(fields[2], ".")
			is.Made, _ = strconv.ParseUint(made, 36, 64)
			is.Before, _ = strconv.ParseUint(before, 36, 64)
		}
		if err := errors.Join(failures[:]...); err != nil || (len(fields) != 1 && is.Made == 0) {
			return all, fmt.Errorf("%q is not an address and its machines", part)
		}
		if !slices.ContainsFunc(all, func(other Standby) bool { return other.Address == is.Address }) {
			all = append(all, is)
		}
	}
	return all, nil
}

// StandbyText is the label's value.
func StandbyText(all []Standby) string {
	parts := make([]string, len(all))
	for i, is := range all {
		parts[i] = is.String()
	}
	return strings.Join(parts, ",")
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
