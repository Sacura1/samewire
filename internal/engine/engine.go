// SPDX-License-Identifier: Apache-2.0

// Package engine loads Samewire's packet programs beside virtax's and keeps
// their maps. All of it is pinned: the programs go on while the daemon is
// restarted or upgraded.
package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"

	"github.com/Sacura1/samewire/internal/virtax"
)

const (
	// Pins is where Samewire keeps its maps and links.
	Pins = "/sys/fs/bpf/samewire"
	// Tunnel is the device that carries packets to the other workers.
	Tunnel = "samewire0"
	// Port is the UDP port of the tunnel.
	Port = 14790

	MostTaps    = 512
	MostWorkers = 64
	tunnelMTU   = 1450
)

// The types of the maps, as the program has them.
type (
	Lan       = bpfLan
	AllowKey  = bpfAllowKey
	Allowed   = bpfAllowed
	MovingKey = bpfMovingKey
	Holder    = bpfHolder
	GroupKey  = bpfGroupKey
	PortState = bpfPort
	Counts    = bpfCounts
	Event     = bpfEvent
	Pair      = bpfPair
	Flow      = bpfFlow
	FlowKey   = bpfFlowKey
	Skew      = bpfSkew
	Tail      = bpfTail
)

// What an event tells.
const (
	Claimed     = 1
	Refused     = 2
	IGMP        = 3
	TookOver    = 4
	StandbyLost = 5
	Apart       = 6
	Look        = 7
	Asks        = 8
)

// What a pair of machines with one address is at.
const (
	PairReady = 1
	PairLive  = 2
	PairAlone = 3
)

// What is known of a flow.
const (
	FlowOpened   = 1
	FlowApart    = 2
	FlowClient   = 4
	FlowOver     = 8
	FlowGot      = 32
	FlowShown    = 128
	FlowDiffered = 256
	FlowNumbered = 1024

	SkewOver   = 1
	SkewShown  = 2
	SkewGot    = 4
	SkewCopied = 8
	SkewLost   = 16

	SideKnown = 1
	SideEnds  = 4
)

// What one worker's daemon says to the others.
const (
	SaysKeeper  = 1
	SaysLook    = 2
	SaysAway    = 3
	SaysEnded   = 4
	saysNumbers = 5
	SaysHere    = 6
	SaysAsk     = 7
)

// Give gives the worker that a machine has moved to its numbers in one connection.
func (e *Engine) Give(of FlowKey, skew Skew) error {
	return e.say(saysNumbers, struct {
		Of   FlowKey
		Skew Skew
	}{of, skew})
}

// Say gives the other workers' daemons a message.
func (e *Engine) Say(what uint16, network uint64, address uint32, made uint64) error {
	return e.say(what, struct {
		Address       uint32
		Network, Made uint64
	}{address, network, made})
}

func (e *Engine) say(what uint16, body any) error {
	frame := make([]byte, 16, 96)
	frame[0], frame[6] = 2, 2
	binary.BigEndian.PutUint16(frame[12:], 0x88b5)
	binary.NativeEndian.PutUint16(frame[14:], what)
	frame, err := binary.Append(frame, binary.NativeEndian, body)
	if err != nil {
		return err
	}
	_, err = e.ToDaemons.Run(&ebpf.RunOptions{Data: frame})
	return err
}

// The counters, in the program's order.
var CounterNames = []string{"broadcast", "multicast", "copies", "to_workers", "from_workers",
	"limited", "moving", "claims", "refused", "unheld"}

// Engine is the loaded programs and their maps.
type Engine struct {
	*bpfObjects
	pins string
}

// Load loads the programs beside the virtax maps given.
func Load(theirs *virtax.Maps, pins string) (*Engine, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("lifting the memory limit: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(pins, "links"), 0o700); err != nil {
		return nil, err
	}
	spec, err := loadBpf()
	if err != nil {
		return nil, err
	}
	replaced := map[string]*ebpf.Map{
		"virtax_taps": theirs.Taps, "virtax_nets": theirs.Nets,
		"virtax_under": theirs.Under, "virtax_config": theirs.Config,
	}
	for name, m := range replaced {
		spec.Maps[name].Type = m.Type()
		spec.Maps[name].MaxEntries = m.MaxEntries()
		spec.Maps[name].Flags = m.Flags()
	}
	for name, m := range spec.Maps {
		if _, is := replaced[name]; !is && name != "events" && name[0] != '.' {
			m.Pinning = ebpf.PinByName
		}
	}
	options := &ebpf.CollectionOptions{
		Maps:            ebpf.MapOptions{PinPath: pins},
		MapReplacements: replaced,
	}
	objects := new(bpfObjects)
	err = spec.LoadAndAssign(objects, options)
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		// Another release's maps: this one starts with its own.
		if err := unpinMaps(pins); err != nil {
			return nil, err
		}
		err = spec.LoadAndAssign(objects, options)
	}
	if err != nil {
		var refused *ebpf.VerifierError
		if errors.As(err, &refused) {
			return nil, fmt.Errorf("the kernel refuses the packet programs: %+v", refused)
		}
		return nil, fmt.Errorf("loading the packet programs: %w", err)
	}
	return &Engine{bpfObjects: objects, pins: pins}, nil
}

func unpinMaps(pins string) error {
	entries, err := os.ReadDir(pins)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			if err := os.Remove(filepath.Join(pins, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// MakeTunnel makes the device to the other workers, and has what comes from them seen.
func (e *Engine) MakeTunnel() (uint32, error) {
	device, err := netlink.LinkByName(Tunnel)
	if err == nil {
		if is, ok := device.(*netlink.Vxlan); !ok || !is.FlowBased || is.Port != Port {
			if err := netlink.LinkDel(device); err != nil {
				return 0, fmt.Errorf("removing an old %s: %w", Tunnel, err)
			}
			device = nil
		}
	} else {
		device = nil
	}
	if device == nil {
		attributes := netlink.NewLinkAttrs()
		attributes.Name = Tunnel
		attributes.MTU = tunnelMTU
		if err := netlink.LinkAdd(&netlink.Vxlan{LinkAttrs: attributes, FlowBased: true, Learning: false, Port: Port}); err != nil {
			return 0, fmt.Errorf("making %s: %w", Tunnel, err)
		}
		if device, err = netlink.LinkByName(Tunnel); err != nil {
			return 0, err
		}
	}
	// It carries no addresses of the host's own.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+Tunnel+"/disable_ipv6", []byte("1"), 0o644)
	if err := netlink.LinkSetUp(device); err != nil {
		return 0, fmt.Errorf("bringing %s up: %w", Tunnel, err)
	}
	index := uint32(device.Attrs().Index)
	if err := e.attach(index, e.AtTunnel, "tunnel"); err != nil {
		return 0, err
	}
	return index, e.Settings.Put(uint32(0), bpfEngineSettings{Tunnel: index})
}

// AttachTap has what the machine at the tap sends seen by Samewire first.
func (e *Engine) AttachTap(tap uint32) error {
	return e.attach(tap, e.AtTap, strconv.FormatUint(uint64(tap), 10))
}

// DetachTap lets go of a tap that is gone.
func (e *Engine) DetachTap(tap uint32) {
	_ = os.Remove(filepath.Join(e.pins, "links", strconv.FormatUint(uint64(tap), 10)))
}

func (e *Engine) attach(index uint32, program *ebpf.Program, name string) error {
	pin := filepath.Join(e.pins, "links", name)
	if have, err := link.LoadPinnedLink(pin, nil); err == nil {
		defer have.Close()
		if info, err := have.Info(); err == nil && info.TCX() != nil && info.TCX().Ifindex == index {
			if err := have.Update(program); err == nil && first(index, program) {
				return nil
			}
		}
		if err := os.Remove(pin); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = have.Close()
	}
	made, err := link.AttachTCX(link.TCXOptions{
		Interface: int(index), Program: program, Attach: ebpf.AttachTCXIngress, Anchor: link.Head(),
	})
	if err != nil {
		return fmt.Errorf("attaching to device %d: %w", index, err)
	}
	defer made.Close()
	if err := made.Pin(pin); err != nil {
		return fmt.Errorf("pinning the program at device %d: %w", index, err)
	}
	return nil
}

func first(index uint32, program *ebpf.Program) bool {
	info, err := program.Info()
	if err != nil {
		return false
	}
	own, ok := info.ID()
	if !ok {
		return false
	}
	query, err := link.QueryPrograms(link.QueryOptions{Target: int(index), Attach: ebpf.AttachTCXIngress})
	return err == nil && len(query.Programs) > 0 && query.Programs[0].ID == own
}

// First reports whether Samewire is the first to see what comes from the tap.
func (e *Engine) First(tap uint32) bool { return first(tap, e.AtTap) }

// Attached are the taps with a pinned program.
func (e *Engine) Attached() []uint32 {
	entries, _ := os.ReadDir(filepath.Join(e.pins, "links"))
	var taps []uint32
	for _, entry := range entries {
		if tap, err := strconv.ParseUint(entry.Name(), 10, 32); err == nil {
			taps = append(taps, uint32(tap))
		}
	}
	return taps
}

// Remove takes all of Samewire out of the kernel: virtax is as it was.
func Remove(pins string) error {
	if err := os.RemoveAll(filepath.Join(pins, "links")); err != nil {
		return err
	}
	if err := os.RemoveAll(pins); err != nil {
		return err
	}
	if device, err := netlink.LinkByName(Tunnel); err == nil {
		return netlink.LinkDel(device)
	}
	return nil
}
