// SPDX-License-Identifier: Apache-2.0

// Package daemon keeps the packet programs told: which machines are on which
// network, what each network may have, who has joined which group and who
// holds which address.
package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/fork"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

const (
	lookEvery   = 200 * time.Millisecond
	lookSoon    = 10 * time.Millisecond
	askEvery    = 2 * time.Second
	mostReads   = 4 // questions for the labels at a time
	checkEvery  = 2 * time.Second
	probeEvery  = 5 * time.Second
	groupsEvery = 60 * time.Second

	// A group is kept for longer than its machine takes to say it again, and
	// a machine whose groups are not asked for any more is sent every group.
	groupLasts  = 190 * time.Second
	groupsKnown = 150 * time.Second
	groupsAfter = 4 * time.Second

	releaseHere  = 16 * time.Second
	releaseThere = 40 * time.Second
	goneFor      = 2 * time.Second

	// Of a network's moving addresses, how many that nobody has are asked for.
	mostAsked  = 256
	mostEvents = 500
)

// Settings are the daemon's.
type Settings struct {
	Pins      string // of virtax
	OwnPins   string
	API       virtax.API
	DefaultOn bool
	Socket    string
	Metrics   string // address to serve metrics at, or nothing
	Version   string
	Records   string        // of forks in the making
	Renew     time.Duration // how often at the most a standby is made anew while connections go on to differ, or 0
}

type tapState struct {
	machine  virtax.Address
	network  uint64
	since    time.Time
	asked    time.Time // for its groups
	probes   int       // done since it came
	probed   time.Time
	verified time.Time

	bare      bool // it was moved or woken: it has lost what it held
	wants     map[virtax.Address]bool
	restoring bool
	restored  time.Time
	tries     int
}

type holding struct {
	network uint64
	address virtax.Address
}

// Daemon is a running daemon.
type Daemon struct {
	settings Settings
	log      *slog.Logger

	mutex    sync.Mutex
	theirs   *virtax.Maps
	engine   *engine.Engine
	wire     *wire
	state    *virtax.State
	taps     map[uint32]*tapState
	lans     map[uint64]engine.Lan
	policies map[uint64]policy.Policy
	allowed  map[engine.AllowKey]engine.Allowed
	missing  map[holding]time.Time
	asleep   map[virtax.Address][]virtax.Address // what hibernated machines held
	apiError string
	apiAt    time.Time
	asked    uint64 // how many times the policies were asked for
	known    uint64 // which of those times they are from
	problems map[string]string
	history  []Happening
	watchers map[chan Happening]struct{}
	refresh  chan chan error
	unknown  bool
	looks    uint64        // done without a failure
	idle     bool          // there is no worker to run beside
	soon     chan struct{} // there is something to look at before the next look is due
	hurry    chan struct{} // another worker says the labels have changed
	standbys map[holding]*standbyState
	leaving  map[uint64]time.Time // pairs that no label names, by when they were made: since when
	flowsAt  time.Time
	here     map[virtax.Address]bool      // the machines that were here at the last look
	moved    map[virtax.Address]time.Time // those that went to another worker, and when

	tooSlow map[string]slowness // the workers on which a copy did not run in time

	labelling sync.Mutex // held while this daemon changes labels

	twins  map[holding]*twinned // what is needed to update the standbys of machines that run here
	halted map[holding]halted   // the standbys here that were held still last, to be updated
	peers  peers
}

// Happening is something worth telling.
type Happening struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Network string    `json:"network,omitempty"`
	Address string    `json:"address,omitempty"`
	Machine string    `json:"machine,omitempty"`
	Before  string    `json:"before,omitempty"`
}

// Run runs a daemon until the context ends. What it put into the kernel stays and goes on.
func Run(ctx context.Context, settings Settings, log *slog.Logger) error {
	d := &Daemon{
		settings: settings, log: log,
		policies: map[uint64]policy.Policy{}, problems: map[string]string{},
		watchers: map[chan Happening]struct{}{}, asleep: map[virtax.Address][]virtax.Address{}, refresh: make(chan chan error),
		soon: make(chan struct{}, 1), hurry: make(chan struct{}, 1), standbys: map[holding]*standbyState{}, leaving: map[uint64]time.Time{}, moved: map[virtax.Address]time.Time{}, tooSlow: map[string]slowness{},
		twins: map[holding]*twinned{}, halted: map[holding]halted{},
	}
	wire, err := openWire()
	if err != nil {
		return err
	}
	d.wire = wire
	stop, err := d.serve(ctx)
	if err != nil {
		return err
	}
	defer stop()
	go d.askPolicies(ctx)
	go d.servePeers(ctx)
	go d.recoverForks(ctx)
	go d.dismissAll(ctx)
	waiting := false
	for {
		err := d.runBeside(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, virtax.ErrNotHere) {
			d.setIdle(true)
			if !waiting {
				log.Info("waiting for virtax's worker", "why", err)
			}
			waiting = true
		} else if err != nil {
			return err
		} else {
			waiting = false
			log.Info("virtax's worker has made its network anew: starting beside it again")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}

func (d *Daemon) setIdle(is bool) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.idle = is
}

// runBeside runs beside the virtax worker of now, until it makes its maps anew.
func (d *Daemon) runBeside(ctx context.Context) error {
	theirs, err := virtax.OpenMaps(d.settings.Pins)
	if err != nil {
		return err
	}
	defer theirs.Close()
	d.setIdle(false)
	began := time.Now()
	loaded, err := engine.Load(theirs, d.settings.OwnPins)
	if err != nil {
		return err
	}
	defer loaded.Close()
	if _, err := loaded.MakeTunnel(); err != nil {
		return err
	}
	reader, err := ringbuf.NewReader(loaded.Events)
	if err != nil {
		return err
	}
	defer reader.Close()

	d.mutex.Lock()
	d.theirs, d.engine = theirs, loaded
	d.taps, d.lans = map[uint32]*tapState{}, map[uint64]engine.Lan{}
	d.missing = map[holding]time.Time{}
	d.allowed = map[engine.AllowKey]engine.Allowed{}
	var key engine.AllowKey
	var rule engine.Allowed
	for entries := loaded.Allow.Iterate(); entries.Next(&key, &rule); {
		d.allowed[key] = rule
	}
	d.mutex.Unlock()
	defer func() {
		d.mutex.Lock()
		d.engine, d.theirs = nil, nil
		d.mutex.Unlock()
	}()
	d.log.Info("running", "version", d.settings.Version, "loadedIn", time.Since(began).Round(time.Millisecond))

	go d.readEvents(reader)
	look := time.NewTicker(lookEvery)
	defer look.Stop()
	checked := time.Now()
	for {
		d.trouble("look", d.lookLocked())
		if time.Since(checked) > checkEvery {
			if !theirs.Same(d.settings.Pins) {
				return nil
			}
			checked = time.Now()
		}
		select {
		case <-ctx.Done():
			d.sayAway()
			return nil
		case <-look.C:
		case <-d.soon:
			time.Sleep(lookSoon) // not one after the other without end
		}
	}
}

// lookNow has the next look come soon. A pair is made and updated in some steps
// that each wait for one.
func (d *Daemon) lookNow() {
	select {
	case d.soon <- struct{}{}:
	default:
	}
}

func (d *Daemon) lookLocked() error {
	d.mutex.Lock()
	defer d.mutex.Unlock() // also when it panics: the daemon then ends, and is started again
	err := d.look(time.Now())
	if err == nil {
		d.looks++
	}
	return err
}

func (d *Daemon) trouble(what string, err error) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.troubleLocked(what, err)
}

func (d *Daemon) troubleLocked(what string, err error) {
	if err == nil {
		if _, was := d.problems[what]; was {
			d.log.Info("in order again", "what", what)
			delete(d.problems, what)
		}
		return
	}
	if d.problems[what] != err.Error() {
		d.log.Warn("trouble", "what", what, "why", err)
	}
	d.problems[what] = err.Error()
}

// look makes the programs' maps say what virtax's say now.
func (d *Daemon) look(now time.Time) error {
	state, err := d.theirs.Read()
	if err != nil {
		return err
	}
	before := d.state
	d.state = state

	// Every network virtax has a machine on, here or elsewhere: a machine
	// that moves here finds its network ready.
	lans := map[uint64]*engine.Lan{}
	workers := map[uint64][]uint32{}
	for _, net := range state.Nets {
		if lans[net.Network] == nil {
			is, known := d.policies[net.Network]
			if !known {
				is = policy.Policy{Number: net.Network, On: d.settings.DefaultOn, Rate: policy.DefaultRate}
				d.unknown = true
			}
			if !is.On {
				continue
			}
			lans[net.Network] = &engine.Lan{Rate: is.Rate, Burst: max(2*is.Rate, 20), Broadcast: uint32(is.Broadcast)}
		}
		if net.Kind == virtax.There && !slices.Contains(workers[net.Network], net.Place) {
			workers[net.Network] = append(workers[net.Network], net.Place)
		}
	}
	taps := map[uint32]virtax.Address{}
	for tap, machine := range state.Taps {
		net, is := state.Nets[machine]
		if !is || net.Kind != virtax.Here || net.Place != tap || lans[net.Network] == nil {
			continue
		}
		taps[tap] = machine
		have := d.taps[tap]
		if have == nil || have.machine != machine || have.network != net.Network {
			port := engine.PortState{Tokens: uint64(lans[net.Network].Burst) * 1000, Last: monotonic()}
			if err := d.engine.Ports.Put(tap, port); err != nil {
				return fmt.Errorf("adding a machine: %w", err)
			}
			d.forgetGroups(tap)
			have = &tapState{machine: machine, network: net.Network, since: now}
			d.taps[tap] = have
			d.arrived(have, before)
		}
		lan := lans[net.Network]
		if lan.TapCount == engine.MostTaps {
			d.troubleLocked("size", fmt.Errorf("network %s has more than %d machines on this worker: the rest are sent no broadcasts", d.name(net.Network), engine.MostTaps))
			continue
		}
		lan.Taps[lan.TapCount] = tap
		lan.TapCount++
	}
	all := &engine.Lan{}
	lans[0] = all
	workers[0] = nil
	for _, worker := range state.Workers {
		if worker != state.Config.Underlay {
			workers[0] = append(workers[0], uint32(worker))
		}
	}
	for number, lan := range lans {
		to := workers[number]
		slices.Sort(to)
		if len(to) > engine.MostWorkers {
			d.troubleLocked("workers", fmt.Errorf("network %s is on more than %d workers", d.name(number), engine.MostWorkers))
			to = to[:engine.MostWorkers]
		}
		lan.WorkerCount = uint32(copy(lan.Workers[:], to))
		slices.Sort(lan.Taps[:lan.TapCount])
		if have, is := d.lans[number]; !is || have != *lan {
			if err := d.engine.Counters.Update(number, make([]engine.Counts, ebpf.MustPossibleCPU()), ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
				return fmt.Errorf("counting for a network: %w", err)
			}
			if err := d.engine.Lans.Put(number, lan); err != nil {
				return fmt.Errorf("telling the programs of a network: %w", err)
			}
			d.lans[number] = *lan
		}
	}
	if err := d.dropOld(lans, taps); err != nil {
		return err
	}
	for tap, is := range d.taps {
		// Virtax puts its own program at a new tap at about the same time, so the order is looked at again soon and then now and then.
		if every := min(max(now.Sub(is.since)/2, lookEvery), checkEvery); now.Sub(is.verified) >= every {
			if !is.verified.IsZero() && d.engine.First(tap) {
				is.verified = now
			} else if err := d.engine.AttachTap(tap); err != nil {
				if _, still := stateTap(d.theirs, tap); still {
					return err
				}
			} else {
				is.verified = now
			}
		}
		d.askGroups(tap, is, now)
	}
	if err := d.allow(state); err != nil {
		return err
	}
	if err := d.keepHolders(state, now); err != nil {
		return err
	}
	if err := d.handOver(state, now); err != nil {
		return err
	}
	if err := d.keepPairs(state, now); err != nil {
		return err
	}
	d.forgetFlows(state, now)
	d.restore(now)
	return nil
}

func stateTap(maps *virtax.Maps, tap uint32) (virtax.Address, bool) {
	var machine virtax.Address
	err := maps.Taps.Lookup(tap, &machine)
	return machine, err == nil
}

func (d *Daemon) dropOld(lans map[uint64]*engine.Lan, taps map[uint32]virtax.Address) error {
	var number uint64
	var lan engine.Lan
	var gone []uint64
	for entries := d.engine.Lans.Iterate(); entries.Next(&number, &lan); {
		if lans[number] == nil {
			gone = append(gone, number)
		}
	}
	for _, number := range gone {
		_ = d.engine.Lans.Delete(number)
		_ = d.engine.Counters.Delete(number)
		delete(d.lans, number)
	}
	for tap := range d.taps {
		if _, is := taps[tap]; !is {
			d.engine.DetachTap(tap)
			_ = d.engine.Ports.Delete(tap)
			d.forgetGroups(tap)
			delete(d.taps, tap)
		}
	}
	for _, tap := range d.engine.Attached() {
		if _, is := taps[tap]; !is {
			d.engine.DetachTap(tap)
		}
	}
	return nil
}

// allow makes the programs' rules those of the networks' labels. Until the
// labels have been read once, the rules of the daemon before stay.
func (d *Daemon) allow(state *virtax.State) error {
	if d.apiAt.IsZero() {
		return nil
	}
	want := map[engine.AllowKey]engine.Allowed{}
	for number, is := range d.policies {
		if !is.On {
			continue
		}
		for _, block := range is.Moving {
			want[allowKey(number, block)] = engine.Allowed{}
		}
		for _, label := range is.Standbys {
			if only := d.onlyFor(number, label, state); only != 0 {
				want[allowKey(number, netip.PrefixFrom(label.Address, 32))] = engine.Allowed{Only: uint32(only)}
			}
		}
		for address, only := range is.Kept {
			want[allowKey(number, netip.PrefixFrom(address, 32))] = engine.Allowed{Only: uint32(only)}
		}
	}
	changed := false
	for key, rule := range want {
		if have, is := d.allowed[key]; !is || have != rule {
			if err := d.engine.Allow.Put(key, rule); err != nil {
				return fmt.Errorf("allowing an address to move: %w", err)
			}
			d.allowed[key] = rule
			changed = true
		}
	}
	for key := range d.allowed {
		if _, is := want[key]; !is {
			if err := d.engine.Allow.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("allowing an address to move no more: %w", err)
			}
			delete(d.allowed, key)
			changed = true
		}
	}
	if changed {
		for _, tap := range d.taps {
			tap.probes = 0
		}
	}
	return nil
}

// onlyFor is the one machine that may have an address which is to have a
// standby: the label's, for as long as that is there. One that was taken over
// from has the address still, and would claim it. While there is a pair, the
// programs hear only the machine of the two that answers.
func (d *Daemon) onlyFor(network uint64, label policy.Standby, state *virtax.State) virtax.Address {
	active := virtax.AddressOf(label.Active)
	if label.Made != 0 || state.Nets[active].Kind == 0 || state.Nets[active].Network != network {
		return 0
	}
	return active
}

func allowKey(network uint64, block netip.Prefix) engine.AllowKey {
	key := engine.AllowKey{Prefix: uint32(64 + block.Bits()), Address: uint32(virtax.AddressOf(block.Addr()))}
	binary.NativeEndian.PutUint64(key.Network[:], network)
	return key
}

func (d *Daemon) permits(network uint64, address, machine virtax.Address) bool {
	is, known := d.policies[network]
	if !known {
		return d.apiAt.IsZero()
	}
	if only, kept := is.Kept[address.Addr()]; kept {
		return is.On && only == machine
	}
	for _, label := range is.Standbys {
		if only := d.onlyFor(network, label, d.state); label.Address == address.Addr() && only != 0 && only != machine {
			return false
		}
	}
	return is.On && slices.ContainsFunc(is.Moving, func(block netip.Prefix) bool { return block.Contains(address.Addr()) })
}

// keepHolders asks the machines that hold addresses whether they still do,
// asks everyone for the addresses nobody holds, and lets go of those whose
// machine is gone or silent.
func (d *Daemon) keepHolders(state *virtax.State, now time.Time) error {
	clock := monotonic()
	held := map[holding]virtax.Address{}
	var key engine.MovingKey
	var holder engine.Holder
	type release struct {
		key  engine.MovingKey
		of   virtax.Address
		gone bool // with its machine
	}
	var over []release
	left := map[virtax.Address][]virtax.Address{}
	entries := d.engine.Holders.Iterate()
	for entries.Next(&key, &holder) {
		is := holding{key.Network, virtax.Address(key.Address)}
		machine := virtax.Address(holder.Machine)
		silent := time.Duration(0)
		if clock > holder.Seen {
			silent = time.Duration(clock - holder.Seen)
		}
		net, there := state.Nets[machine]
		there = there && net.Network == key.Network && net.Kind != 0
		if there {
			delete(d.missing, is)
		} else if d.missing[is].IsZero() {
			d.missing[is] = now
		}
		switch {
		case !d.permits(is.network, is.address, machine):
			over = append(over, release{key, machine, false})
		case !there && d.inPair(key):
			held[is] = machine // the standby has it, and says so in a moment
		case !there && now.Sub(d.missing[is]) > goneFor:
			over = append(over, release{key, machine, true})
		case there && net.Kind == virtax.Here && silent > releaseHere,
			there && net.Kind == virtax.There && silent > releaseThere:
			over = append(over, release{key, machine, false})
		default:
			held[is] = machine
		}
	}
	for _, each := range over {
		// Taken over since it was read, it is somebody else's and stays.
		var last engine.Holder
		if err := d.engine.Holders.Lookup(each.key, &last); err != nil || last.Machine != uint32(each.of) {
			continue
		}
		_ = d.engine.Holders.Delete(each.key)
		delete(d.missing, holding{each.key.Network, virtax.Address(each.key.Address)})
		if each.gone {
			left[each.of] = append(left[each.of], virtax.Address(each.key.Address))
		}
		d.tell(Happening{Kind: "released", Network: d.name(each.key.Network), Address: virtax.Address(each.key.Address).String(), Machine: each.of.String()})
	}

	if len(left) > 0 {
		go d.remember(left)
	}

	for tap, is := range d.taps {
		// Soon after a machine comes, or its network changes, and then regularly.
		wait := probeEvery
		if is.probes < 5 || now.Sub(is.since) < restoreFor {
			wait = 500 * time.Millisecond
		}
		if now.Sub(is.probed) < wait {
			continue
		}
		is.probed = now
		is.probes++
		network, known := d.policies[is.network]
		if !known {
			continue
		}
		for address, only := range network.Kept {
			if only == is.machine {
				_ = d.wire.send(tap, whoHas(state.Config.Gateway, virtax.AddressOf(address)))
			}
		}
		asked := 0
		for _, block := range network.Moving {
			for address := block.Addr(); block.Contains(address) && asked < mostAsked; address = address.Next() {
				if _, somebody := held[holding{is.network, virtax.AddressOf(address)}]; !somebody {
					_ = d.wire.send(tap, whoHas(state.Config.Gateway, virtax.AddressOf(address)))
					asked++
				}
			}
		}
		for has, machine := range held {
			if has.network == is.network && machine == is.machine {
				if _, kept := network.Kept[has.address.Addr()]; !kept {
					_ = d.wire.send(tap, whoHas(state.Config.Gateway, has.address))
				}
			}
		}
	}
	return nil
}

func (d *Daemon) inPair(key engine.MovingKey) bool {
	var pair engine.Pair
	return d.engine.Pairs.Lookup(key, &pair) == nil && pair.Mode != engine.PairReady && pair.Lost == 0
}

func (d *Daemon) askGroups(tap uint32, is *tapState, now time.Time) {
	early := now.Sub(is.since) < groupsAfter && now.Sub(is.asked) >= time.Second
	if early || now.Sub(is.asked) >= groupsEvery {
		if err := d.wire.send(tap, whichGroups(d.state.Config.Gateway)); err == nil {
			is.asked = now
		}
	}
	var port engine.PortState
	if now.Sub(is.since) < groupsAfter || d.engine.Ports.Lookup(tap, &port) != nil {
		return
	}
	// Written again well before it runs out. The tokens beside it are the program's: one write over them now and then costs a machine nothing.
	if until := monotonic() + uint64(groupsKnown); port.Snooped < until-uint64(groupsKnown/3) && now.Sub(is.asked) < groupsKnown/2 {
		port.Snooped = until
		_ = d.engine.Ports.Update(tap, port, ebpf.UpdateExist)
	}
}

func (d *Daemon) forgetGroups(tap uint32) {
	var key engine.GroupKey
	var until uint64
	var gone []engine.GroupKey
	for entries := d.engine.Groups.Iterate(); entries.Next(&key, &until); {
		if key.Tap == tap {
			gone = append(gone, key)
		}
	}
	for _, key := range gone {
		_ = d.engine.Groups.Delete(key)
	}
}

func (d *Daemon) readEvents(reader *ringbuf.Reader) {
	for {
		record, err := reader.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		event, bytes, ok := readEvent(record.RawSample)
		if !ok {
			continue
		}
		d.mutex.Lock()
		if d.engine == nil {
			d.mutex.Unlock()
			return
		}
		d.event(event, bytes)
		d.mutex.Unlock()
	}
}

type event struct {
	network                  uint64
	kind, tap                uint32
	machine, address, before virtax.Address
}

const eventHead = 32

func readEvent(raw []byte) (event, []byte, bool) {
	if len(raw) < eventHead {
		return event{}, nil, false
	}
	four := func(at int) uint32 { return binary.NativeEndian.Uint32(raw[at:]) }
	length := int(four(28))
	if length > len(raw)-eventHead {
		return event{}, nil, false
	}
	return event{
		network: binary.NativeEndian.Uint64(raw), kind: four(8), tap: four(12),
		machine: virtax.Address(four(16)), address: virtax.Address(four(20)), before: virtax.Address(four(24)),
	}, raw[eventHead : eventHead+length], true
}

func (d *Daemon) event(e event, bytes []byte) {
	switch e.kind {
	case engine.IGMP:
		if is := d.taps[e.tap]; is == nil || is.machine != e.machine {
			return
		}
		for _, said := range memberships(bytes) {
			key := engine.GroupKey{Tap: e.tap, Group: uint32(said.group)}
			if said.joined {
				if err := d.engine.Groups.Put(key, monotonic()+uint64(groupLasts)); err != nil {
					d.troubleLocked("groups", err)
				}
			} else {
				_ = d.engine.Groups.Delete(key)
			}
		}
	case engine.Look:
		select {
		case d.hurry <- struct{}{}:
		default:
		}
	case engine.TookOver, engine.StandbyLost, engine.Apart, engine.Asks:
		d.standbyEvent(e)
	case engine.Claimed, engine.Refused:
		is := Happening{Kind: "claimed", Network: d.name(e.network), Address: e.address.String(), Machine: e.machine.String()}
		if e.kind == engine.Refused {
			is.Kind = "refused"
			// A machine that keeps on asking is told of once.
			for _, past := range slices.Backward(d.history) {
				if time.Since(past.At) > time.Minute {
					break
				}
				if past.Kind == is.Kind && past.Network == is.Network && past.Address == is.Address && past.Machine == is.Machine {
					return
				}
			}
		} else if e.before != 0 {
			is.Kind, is.Before = "moved", e.before.String()
		}
		d.tell(is)
	}
}

func (d *Daemon) tell(is Happening) {
	is.At = time.Now()
	d.log.Info(is.Kind, "network", is.Network, "address", is.Address, "machine", is.Machine, "before", is.Before)
	d.history = append(d.history, is)
	if len(d.history) > mostEvents {
		d.history = slices.Clone(d.history[len(d.history)-mostEvents:])
	}
	for watcher := range d.watchers {
		select {
		case watcher <- is:
		default:
		}
	}
}

func (d *Daemon) name(number uint64) string {
	if is, known := d.policies[number]; known {
		if is.Name != "" {
			return is.Name
		}
		return is.ID
	}
	return fmt.Sprintf("%016x", number)
}

// askPolicies keeps the networks' labels known. When they have changed they are
// asked for at once, also while an answer to an earlier question is awaited:
// that one is of before, and clients may be waiting for the new one.
func (d *Daemon) askPolicies(ctx context.Context) {
	answers := make(chan error, mostReads)
	open, again := 0, false
	ask := func() {
		open++
		go func() { answers <- d.readPolicies(ctx) }()
	}
	ask()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case err := <-answers:
			open--
			last = time.Now()
			if ctx.Err() == nil {
				d.trouble("api", err)
			}
			if again {
				again = false
				ask()
			}
		case <-d.hurry:
			if open < mostReads {
				ask()
			} else {
				again = true
			}
		case answer := <-d.refresh:
			go func() { answer <- d.readPolicies(ctx) }()
		case <-time.After(lookEvery):
			d.mutex.Lock()
			soon := d.unknown
			d.unknown = false
			d.mutex.Unlock()
			if open == 0 && (soon || time.Since(last) > askEvery) {
				ask()
			}
		}
	}
}

// recoverForks lets go of machines, and removes what was made, when a fork's
// maker was killed before it was done.
func (d *Daemon) recoverForks(ctx context.Context) {
	forker := fork.Forker{API: d.settings.API, Say: func(format string, args ...any) { d.log.Info(fmt.Sprintf(format, args...)) }}
	for {
		count, err := forker.Recover(ctx, d.settings.Records)
		if ctx.Err() != nil {
			return
		}
		if count > 0 {
			d.log.Info("took back forks that were not finished", "count", count)
		}
		d.trouble("forks", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (d *Daemon) readPolicies(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	d.mutex.Lock()
	d.asked++
	asked := d.asked
	d.mutex.Unlock()
	networks, err := d.settings.API.Networks(ctx)
	if err != nil {
		return err
	}
	policies := make(map[uint64]policy.Policy, len(networks))
	forks := map[string]uint64{}
	for _, network := range networks {
		is := policy.Of(network, d.settings.DefaultOn)
		policies[is.Number] = is
		if is.ForkOf != "" {
			forks[is.ID] = is.Number
		}
	}
	if len(forks) > 0 {
		machines, err := d.settings.API.Machines(ctx)
		if err != nil {
			return err
		}
		for _, machine := range machines {
			kept := policy.ParseKept(machine.Labels[policy.Kept])
			for _, device := range machine.Shape.Devices {
				number, forked := forks[device.Network]
				before, had := kept[device.Name]
				if own, err := netip.ParseAddr(device.Address); forked && had && err == nil && own.Is4() {
					policies[number].Kept[before] = virtax.AddressOf(own)
				}
			}
		}
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if asked < d.known {
		// Several ask at a time, and this answer took longer than a later one.
		// With it a pair that has ended would be there again.
		return nil
	}
	d.policies, d.apiAt, d.known = policies, time.Now(), asked
	d.lookNow()
	for _, is := range policies {
		for _, problem := range is.Problems {
			if d.problems["network "+is.ID] != problem {
				d.log.Warn("a label is not followed", "network", d.name(is.Number), "why", problem)
			}
			d.problems["network "+is.ID] = problem
		}
		if len(is.Problems) == 0 {
			delete(d.problems, "network "+is.ID)
		}
	}
	return nil
}

func monotonic() uint64 {
	var now unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &now)
	return uint64(now.Nano())
}
