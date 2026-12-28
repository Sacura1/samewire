// SPDX-License-Identifier: Apache-2.0

// Package virtax reads what virtax says of itself: its pinned maps on this
// worker, and its API through the vx command.
package virtax

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Pins is where virtax's worker keeps its maps.
const Pins = "/sys/fs/bpf/virtax-net"

// Where a net is.
const (
	Here  = 1
	There = 2
)

const kindWorker = 2

// Net is one network device of a machine, as virtax's worker knows it.
type Net struct {
	Network uint64
	At      uint64
	Place   uint32
	Kind    uint8
	Moved   uint8
	_       [2]uint8
}

// Worker is the address of the worker a net that is elsewhere is on.
func (n Net) Worker() Address { return Address(n.Place) }

type host struct {
	Underlay Address
	Kind     uint8
	_        [3]uint8
}

// Config is virtax's own configuration of this worker's network.
type Config struct {
	Gateway  Address
	Mask     Address
	This     Address
	Underlay Address
	_        [28]uint8
}

// Broadcast is the broadcast address of the whole block of machines.
func (c Config) Broadcast() Address { return c.Gateway | ^c.Mask }

// Maps are virtax's maps on this worker, opened read only.
type Maps struct {
	Taps, Nets, Under, Config *ebpf.Map
}

type shape struct {
	name       string
	kind       ebpf.MapType
	key, value uint32
	to         func(*Maps) **ebpf.Map
}

var shapes = []shape{
	{"VIRTAX_TAPS", ebpf.Hash, 4, 4, func(m *Maps) **ebpf.Map { return &m.Taps }},
	{"VIRTAX_NETS", ebpf.Hash, 4, 24, func(m *Maps) **ebpf.Map { return &m.Nets }},
	{"VIRTAX_UNDER", ebpf.Hash, 4, 8, func(m *Maps) **ebpf.Map { return &m.Under }},
	{"VIRTAX_CONFIG", ebpf.Array, 4, 44, func(m *Maps) **ebpf.Map { return &m.Config }},
}

// ErrNotHere says that no virtax worker runs on this host yet.
var ErrNotHere = errors.New("virtax's worker has no network here yet")

// OpenMaps opens virtax's maps, and refuses maps of a shape this build was not made for.
func OpenMaps(pins string) (*Maps, error) {
	maps := new(Maps)
	for _, want := range shapes {
		path := filepath.Join(pins, want.name)
		m, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: false})
		if errors.Is(err, os.ErrNotExist) {
			maps.Close()
			return nil, fmt.Errorf("%w (%s is missing)", ErrNotHere, path)
		}
		if err != nil {
			maps.Close()
			return nil, fmt.Errorf("opening %s: %w", path, err)
		}
		*want.to(maps) = m
		if m.Type() != want.kind || m.KeySize() != want.key || m.ValueSize() != want.value {
			err := fmt.Errorf("%s is a %s of %d and %d bytes, and this samewire knows a %s of %d and %d: this virtax release needs another samewire",
				want.name, m.Type(), m.KeySize(), m.ValueSize(), want.kind, want.key, want.value)
			maps.Close()
			return nil, err
		}
	}
	return maps, nil
}

// Close closes the maps that are open.
func (m *Maps) Close() {
	for _, each := range []*ebpf.Map{m.Taps, m.Nets, m.Under, m.Config} {
		if each != nil {
			_ = each.Close()
		}
	}
}

// Same reports whether the pins still lead to these very maps.
func (m *Maps) Same(pins string) bool {
	now, err := OpenMaps(pins)
	if err != nil {
		return false
	}
	defer now.Close()
	return id(now.Taps) == id(m.Taps) && id(now.Nets) == id(m.Nets) &&
		id(now.Under) == id(m.Under) && id(now.Config) == id(m.Config)
}

func id(m *ebpf.Map) ebpf.MapID {
	info, err := m.Info()
	if err != nil {
		return 0
	}
	id, _ := info.ID()
	return id
}

// State is one look at virtax's maps.
type State struct {
	Config  Config
	Taps    map[uint32]Address
	Nets    map[Address]Net
	Workers []Address // the other workers
}

// Read looks at the maps once.
func (m *Maps) Read() (*State, error) {
	state := &State{Taps: map[uint32]Address{}, Nets: map[Address]Net{}}
	if err := m.Config.Lookup(uint32(0), &state.Config); err != nil {
		return nil, fmt.Errorf("reading virtax's configuration: %w", err)
	}
	if err := each(m.Taps, state.Taps); err != nil {
		return nil, fmt.Errorf("reading virtax's taps: %w", err)
	}
	if err := each(m.Nets, state.Nets); err != nil {
		return nil, fmt.Errorf("reading virtax's nets: %w", err)
	}
	hosts := map[Address]host{}
	if err := each(m.Under, hosts); err != nil {
		return nil, fmt.Errorf("reading virtax's hosts: %w", err)
	}
	for address, host := range hosts {
		if host.Kind == kindWorker {
			state.Workers = append(state.Workers, address)
		}
	}
	return state, nil
}

// each reads a whole hash. One that is walked key by key while it changes may
// lack what was there all along: an entry that is set again goes to the front of
// its bucket, behind the one who walks. In batches the kernel gives each bucket
// whole, under its lock.
func each[K comparable, V any](m *ebpf.Map, into map[K]V) error {
	size := 256
	for {
		clear(into)
		keys, values := make([]K, size), make([]V, size)
		var at ebpf.MapBatchCursor
		var err error
		for err == nil {
			var n int
			n, err = m.BatchLookup(&at, keys, values, nil)
			for i := range n {
				into[keys[i]] = values[i]
			}
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil // that was the last
		}
		if !errors.Is(err, unix.ENOSPC) || size > 1<<20 {
			return err
		}
		size *= 4 // a bucket has more than that
	}
}

// Address is an IPv4 address as it lies in a packet.
type Address uint32

// AddressOf is the address `at` as it lies in a packet, and 0 for none.
func AddressOf(at netip.Addr) Address {
	if !at.Is4() {
		return 0
	}
	four := at.As4()
	return Address(uint32(four[0]) | uint32(four[1])<<8 | uint32(four[2])<<16 | uint32(four[3])<<24)
}

// Bytes are the address's four bytes, in order.
func (a Address) Bytes() [4]byte {
	return [4]byte{byte(a), byte(a >> 8), byte(a >> 16), byte(a >> 24)}
}

// Addr is the address as net/netip has it.
func (a Address) Addr() netip.Addr { return netip.AddrFrom4(a.Bytes()) }

func (a Address) String() string { return a.Addr().String() }

// Hardware is the hardware address virtax gives the machine at the address.
func (a Address) Hardware() [6]byte {
	b := a.Bytes()
	return [6]byte{2, 0, b[0], b[1], b[2], b[3]}
}

// Number is the number virtax's worker knows a network by: FNV-1a of its id.
func Number(id string) uint64 {
	hash := uint64(0xcbf29ce484222325)
	for _, b := range []byte(id) {
		hash = (hash ^ uint64(b)) * 0x100000001b3
	}
	return max(hash, 1)
}
