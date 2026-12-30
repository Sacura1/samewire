// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/guest"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/twin"
	"github.com/Sacura1/samewire/internal/virtax"
)

// A machine and its standby run on the same input, and still come to differ
// where a program is given something random. Where virtax has the patch for it,
// the standby is then made the same as the active machine again as it runs: it
// is given the memory and the blocks that either has written since they were the
// same, and goes on from there. The active machine is held still for some
// hundredths of a second. Its daemon leads; the one beside the standby, which
// sees the two differ, asks it to, and does on the standby what it says.

const (
	updateTakes = 30 * time.Second
	updateBytes = 512 << 20 // with more to copy a new standby is as good
	marking     = 3 * time.Second
	settles     = time.Second // after this without another update one is looked after
	looking     = 10 * time.Second
)

var errCannotUpdate = errors.New("the standby cannot be updated in place")

// twinned is a pair whose two machines were the same when they were marked.
type twinned struct {
	of, copied virtax.Machine
	device     string
	hostname   string      // of both
	worker     virtax.Node // of the copy
	mark       uint64
	copiedMark uint64    // or 0 while that is the one it was made with
	kept       time.Time // when the machine was last made ready to be copied
}

// halted is a standby that was held still for the pair that was `made`.
type halted struct {
	id   string
	made uint64
	over bool // it takes over, and is not to be held still any more
}

func twinKey(network policy.Policy, label policy.Standby) holding {
	return holding{network.Number, virtax.AddressOf(label.Address)}
}

// markTwin has what a machine writes from now on be known. It gives 0 where
// virtax cannot do that.
func (d *Daemon) markTwin(ctx context.Context, of virtax.Machine) uint64 {
	ctx, cancel := context.WithTimeout(ctx, marking)
	defer cancel()
	machine, err := twin.Find(ctx, twin.Sockets, of.ID)
	if err == nil {
		defer machine.Close()
		var marked *twin.Marked
		if marked, err = machine.Mark(ctx, &twin.MarkRequest{}); err == nil {
			return marked.Mark
		}
	}
	d.log.Info("the standby is one that cannot be updated in place", "of", of.Name, "why", twin.Plain(err))
	return 0
}

func (d *Daemon) rememberTwin(network policy.Policy, label policy.Standby, is *twinned) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.twins[twinKey(network, label)] = is
}

func (t *twinned) isAt(standby netip.Addr) bool {
	for _, is := range t.copied.Shape.Devices {
		if is.Name == t.device {
			return is.Address == standby.String()
		}
	}
	return false
}

// askUpdate has the daemon beside the active machine update the standby here.
func (d *Daemon) askUpdate(network policy.Policy, label policy.Standby, is *standbyState) error {
	ctx, cancel := context.WithTimeout(context.Background(), updateTakes)
	defer cancel()
	d.mutex.Lock()
	is.stop = cancel
	var active virtax.Net
	if d.state != nil {
		active = d.state.Nets[virtax.AddressOf(label.Active)]
	}
	d.mutex.Unlock()
	switch active.Kind {
	case virtax.Here:
		d.mutex.Lock()
		is.making = true
		d.mutex.Unlock()
		err := d.updateStandby(ctx, network, label)
		d.mutex.Lock()
		is.making = false
		d.mutex.Unlock()
		return err
	case virtax.There:
		link, err := d.peers.to(d, active.Worker().Addr())
		if err != nil {
			return fmt.Errorf("%w: %w", errCannotUpdate, err)
		}
		_, err = twin.NewPeerClient(link).Update(ctx, &twin.UpdateRequest{Network: network.Number, Address: label.Address.String(), Made: label.Made})
		if code := status.Code(err); code == codes.FailedPrecondition || code == codes.Unavailable || code == codes.Unimplemented {
			return fmt.Errorf("%w: %w", errCannotUpdate, err)
		}
		return err
	}
	return fmt.Errorf("%w: the active machine is nowhere", errCannotUpdate)
}

// updateStandby makes a standby the same again as the machine it stands by for,
// which is here. When it cannot be done nothing has changed. When it fails there
// is no standby.
func (d *Daemon) updateStandby(ctx context.Context, network policy.Policy, label policy.Standby) error {
	key := twinKey(network, label)
	d.mutex.Lock()
	is := d.twins[key]
	d.mutex.Unlock()
	if is == nil || !is.isAt(label.Standby) {
		return fmt.Errorf("%w: it was not made by this daemon, or by another virtax", errCannotUpdate)
	}
	cannot := func(err error) error { return fmt.Errorf("%w: %w", errCannotUpdate, twin.Plain(err)) }
	if time.Since(is.kept) > guest.Keeps-time.Minute {
		kept := time.Now()
		if _, err := guest.Keep(ctx, d.settings.API, is.of, is.copied.Name, is.device, label.Address); err != nil {
			return cannot(err)
		}
		is.kept = kept
	}
	machine, err := twin.Find(ctx, twin.Sockets, is.of.ID)
	if err != nil {
		return cannot(err)
	}
	defer machine.Close()
	var copied twin.TwinsClient
	isHere := label.Worker == d.at().Addr()
	if isHere {
		here, err := twin.Find(ctx, twin.Sockets, is.copied.ID)
		if err != nil {
			return cannot(err)
		}
		defer here.Close()
		copied = here
	} else {
		link, err := d.peers.to(d, label.Worker)
		if err != nil {
			return cannot(err)
		}
		copied = twin.NewTwinsClient(link)
	}
	about := func(ctx context.Context) context.Context { return twin.For(ctx, is.copied.ID) }
	mark := is.copiedMark
	if mark == 0 {
		marked, err := copied.Mark(about(ctx), &twin.MarkRequest{SinceMade: true})
		if err != nil {
			return cannot(err)
		}
		mark = marked.Mark
	}
	// Each mark is good once.
	d.mutex.Lock()
	delete(d.twins, key)
	d.mutex.Unlock()
	whole, err := d.forker().Doubt(is.copied.ID)
	if err != nil {
		return err
	}
	back := policy.Standby{Address: label.Address, Active: label.Active}
	next := back
	next.Worker, next.Asks, next.Before = label.Worker, label.Asks, label.Made
	after := *is
	err = d.pairUp(ctx, network, label, back, next, is.of, is.device, is.worker, func(ctx context.Context, before func(context.Context) error, ran func(virtax.Machine) error) (virtax.Machine, time.Duration, error) {
		began := time.Now()
		if err := before(ctx); err != nil {
			return is.copied, 0, err
		}
		known := time.Since(began)
		if isHere {
			if err := d.halts(is.copied); err != nil {
				return is.copied, 0, err
			}
		}
		halted, err := copied.Halt(about(ctx), &twin.HaltRequest{Mark: mark})
		if err != nil {
			return is.copied, 0, fmt.Errorf("halting the copy: %w", err)
		}
		from, err := machine.Capture(ctx, &twin.CaptureRequest{Mark: is.mark, Memory: halted.Memory, Disks: halted.Disks, Most: updateBytes})
		if err != nil {
			return is.copied, 0, fmt.Errorf("capturing what the machine wrote: %w", err)
		}
		to, err := copied.Renew(about(ctx))
		if err != nil {
			return is.copied, 0, fmt.Errorf("renewing the copy: %w", err)
		}
		var still time.Duration
		bytes := 0
		renewed, err := twin.Copy(from, to, func(one *twin.Captured) {
			if state := one.GetState(); state != nil {
				still, after.mark = time.Duration(state.StillUs)*time.Microsecond, state.Mark
			}
			bytes += len(one.GetPiece().GetData())
		})
		if err != nil {
			return is.copied, still, fmt.Errorf("renewing the copy: %w", err)
		}
		after.copiedMark = renewed.Mark
		same := time.Since(began)
		if err := ran(is.copied); err != nil {
			return is.copied, still, err
		}
		d.log.Info("the standby is the same again", "machine", is.copied.Name, "bytes", bytes, "labelled", known, "same", same, "all", time.Since(began))
		return is.copied, still, nil
	})
	if errors.Is(err, errLeft) {
		whole() // it takes over, or whoever settles that removes it
		return err
	}
	if err != nil {
		if gone := d.dismiss(context.WithoutCancel(ctx), label); gone == nil {
			whole()
		}
		return err
	}
	whole()
	d.mutex.Lock()
	d.twins[key] = &after
	d.mutex.Unlock()
	time.AfterFunc(settles, func() { d.lookAfter(network, key, &after) })
	return nil
}

// When the active machine dies while its standby is updated, no Renew comes, and
// the standby still is what it was when the update began. Since then the client
// was told that something has arrived only where the standby had it as well, and
// the programs have kept what either said. So it takes over from there, except
// for the connections on which the two differed: those end.

var errLeft = errors.New("the standby may take over, or has done so")

// halts notes that a standby here is held still, if the pair is one that is being updated.
func (d *Daemon) halts(machine virtax.Machine) error {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.engine == nil || d.state == nil {
		return errors.New("virtax's worker has gone")
	}
	for number, network := range d.policies {
		for _, label := range network.Standbys {
			address := label.Address
			if label.Before == 0 || !isStandbyOf(machine, network, label) || virtax.AddressOf(label.Worker) != d.state.Config.Underlay {
				continue
			}
			var pair engine.Pair
			key := engine.MovingKey{Network: number, Address: key32(address)}
			if was := d.halted[holding{number, virtax.AddressOf(address)}]; was.made == label.Made && was.over {
				continue
			}
			if d.engine.Pairs.Lookup(key, &pair) == nil && pair.Made == label.Made && pair.Mode == engine.PairReady {
				d.halted[holding{number, virtax.AddressOf(address)}] = halted{id: machine.ID, made: label.Made}
				return nil
			}
		}
	}
	return errors.New("no standby is to be updated for that address, or it has taken over")
}

// keepOld looks after a pair whose standby is here and is being updated.
func (d *Daemon) keepOld(network policy.Policy, label policy.Standby, is *standbyState, pair engine.Pair, active, standby virtax.Net, now time.Time) {
	if active.Kind != 0 {
		is.missing = time.Time{}
	} else if is.missing.IsZero() {
		is.missing = now
	}
	silent := time.Duration(0)
	if !is.here {
		silent = silentFor(pair.Heard)
	}
	gone := !is.missing.IsZero() && now.Sub(is.missing) >= standbyGone
	switch {
	case pair.Mode == engine.PairAlone:
		if !is.busy {
			is.busy = true
			go d.endPair(network, label, is, pair.Active == 1)
		}
	case gone || silent > keeperSilent:
		if is.busy {
			if is.stop != nil {
				is.stop()
			}
			return
		}
		if standby.Kind != virtax.Here || is.taking || now.Before(is.next) {
			return
		}
		is.busy = true
		if label.Asks && silent > otherSilent {
			go d.goOn(network, label, is, true)
			return
		}
		go func() {
			if err := d.standIn(network, label); err != nil {
				d.log.Warn("a standby that was being updated cannot take over yet", "address", label.Address, "why", err)
				d.mutex.Lock()
				is.busy, is.next = false, time.Now().Add(refereeAgain)
				d.mutex.Unlock()
				return
			}
			d.endPair(network, label, is, true)
		}()
	case !is.busy && now.Sub(is.found) > updateTakes:
		is.busy = true // whoever updated it has gone
		go d.endPair(network, label, is, false)
	}
}

// standIn has a standby here that was being updated go on in the active
// machine's place: as it was, or as that machine if it had become that already.
func (d *Daemon) standIn(network policy.Policy, label policy.Standby) error {
	key := engine.MovingKey{Network: network.Number, Address: key32(label.Address)}
	d.mutex.Lock()
	was := d.halted[twinKey(network, label)]
	if was.made != label.Made {
		was = halted{made: label.Made}
	}
	was.over = true
	d.halted[twinKey(network, label)] = was
	d.mutex.Unlock()
	renewed := false
	if was.id != "" {
		ctx, cancel := context.WithTimeout(context.Background(), marking)
		defer cancel()
		machine, err := twin.Find(ctx, twin.Sockets, was.id)
		if err != nil {
			return err
		}
		defer machine.Close()
		goes, err := machine.GoOn(ctx, &twin.GoOnRequest{})
		if err != nil {
			return fmt.Errorf("having it go on: %w", err)
		}
		renewed = goes.Renewed
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.engine == nil {
		return errors.New("virtax's worker has gone")
	}
	var pair engine.Pair
	if err := d.engine.Pairs.Lookup(key, &pair); err != nil || pair.Made != label.Made || pair.Mode != engine.PairReady {
		return errStandbyChanged
	}
	if renewed {
		d.numberAs(key, label, false)
		pair.Before = 0
	}
	pair.Mode, pair.Active = engine.PairAlone, 1
	if err := d.engine.Pairs.Update(key, pair, ebpf.UpdateExist); err != nil {
		return err
	}
	d.log.Info("the active machine died while its standby was updated, which takes over", "address", label.Address, "machine", label.Standby, "asTheDeadOne", renewed)
	return nil
}

// numberAs gives a standby that has become the active machine that one's numbers.
// Its worker may not have given them any more, and then the connections tell them.
// What it gave may be from after the update: the standby has not sent as much, and
// it is `copied` until it is heard itself, which it may not be before it takes over.
func (d *Daemon) numberAs(key engine.MovingKey, label policy.Standby, copied bool) {
	d.forgetSaid(key32(label.Standby))
	var of engine.FlowKey
	var flow engine.Flow
	all := map[engine.FlowKey]engine.Skew{}
	for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		if of.Network != key.Network || of.Address != key.Address {
			continue
		}
		if skew, is := numbersOf(flow, label); is {
			all[of] = skew
		}
	}
	for of, skew := range all {
		of.Machine = key32(label.Standby)
		var has engine.Skew
		if d.engine.Skews.Lookup(of, &has) == nil && has.Is&engine.SkewCopied != 0 && has.Made == uint32(label.Made) {
			if has.Is&engine.SkewLost != 0 {
				continue
			}
			skew.Seq, skew.Clock = has.Seq, has.Clock
		}
		if copied {
			skew.Is, skew.Made = skew.Is|engine.SkewCopied, uint32(label.Made)
		}
		_ = d.engine.Skews.Put(of, skew)
	}
}

// numbersOf gives the active machine's numbers on a connection. `Sent` is what it
// had sent by the update's beginning: the standby may not have sent more, and
// would not take an answer to that. What it says itself moves it on.
func numbersOf(flow engine.Flow, label policy.Standby) (skew engine.Skew, is bool) {
	active := flow.Side[0]
	switch {
	case flow.Made == label.Made && flow.Is&engine.FlowNumbered != 0:
		skew.Seq, skew.Sent = flow.Side[1].Start, flow.Side[1].Sent
	case (flow.Made == label.Made || flow.Made == label.Before) && active.Is&engine.SideKnown != 0:
		skew.Sent = active.Sent
		if flow.Is&engine.FlowOpened == 0 { // on one it has opened they are the client's
			skew.Seq = active.Start
		}
	default:
		return skew, false
	}
	if flow.Is&engine.FlowGot != 0 {
		skew.Got, skew.Is = flow.ClientGot, skew.Is|engine.SkewGot
	}
	if flow.Is&engine.FlowShown != 0 {
		skew.Stamp, skew.Is = flow.Shown, skew.Is|engine.SkewShown
	}
	skew.Seen = monotonic()
	return skew, true
}

// mayGoOn finds out, when an update has failed, whether the active machine lives
// and has the address alone from here on. If not, the label is not to be touched.
func (d *Daemon) mayGoOn(network policy.Policy, label policy.Standby, standby netip.Addr, of virtax.Machine) error {
	ctx, cancel := context.WithTimeout(context.Background(), marking)
	defer cancel()
	for {
		d.mutex.Lock()
		isGone := d.state == nil || d.state.Nets[virtax.AddressOf(label.Active)].Kind == 0
		d.mutex.Unlock()
		if isGone {
			return errLeft
		}
		if machine, err := twin.Find(ctx, twin.Sockets, of.ID); err == nil {
			// One that is being stopped is still there for a moment, and marks nothing any more.
			_, err = machine.Mark(ctx, &twin.MarkRequest{})
			machine.Close()
			if err == nil {
				break
			}
			if status.Code(err) == codes.FailedPrecondition {
				return errLeft
			}
		}
		if ctx.Err() != nil {
			return errLeft
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !label.Asks {
		return nil
	}
	label.Standby = standby
	d.mutex.Lock()
	is := d.standbyOf(network.Number, label.Address)
	d.mutex.Unlock()
	if err := d.settle(ctx, network, label, is, label.Active, standby); err != nil {
		return fmt.Errorf("%w: %w", errLeft, err)
	}
	return nil
}

// isNeeded reports whether a machine that was to be removed has the address, or
// stands by for the one that has it.
func (d *Daemon) isNeeded(machine virtax.Machine) bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	for _, network := range d.policies {
		for _, label := range network.Standbys {
			if label.Before != 0 && isStandbyOf(machine, network, label) {
				return true
			}
			for _, device := range machine.On(network.ID) {
				if device.Address == label.Active.String() || device.Address == label.Standby.String() {
					return true
				}
			}
		}
	}
	return false
}

// lookAfter sees to it that a standby that was updated has the address and the
// name again. Virtax takes them from it as it goes on, and what gives them back
// runs in it unseen. One that has not got them could not take over, and is
// better replaced. Nothing is done when it was updated once more meanwhile.
func (d *Daemon) lookAfter(network policy.Policy, key holding, twins *twinned) {
	last := func() bool { return d.twins[key] == twins }
	d.mutex.Lock()
	is := last()
	d.mutex.Unlock()
	if !is {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), looking)
	defer cancel()
	err := guest.Become(ctx, d.settings.API, twins.copied, twins.hostname, twins.device, key.address.Addr())
	if err == nil {
		return
	}
	// Virtax's control may be what does not answer, and then all is as it was.
	if _, err := d.settings.API.Run(ctx, nil, "machine", "get", twins.of.ID, "--json"); err != nil {
		return
	}
	d.mutex.Lock()
	state := d.standbys[key]
	if !last() || state == nil || state.busy || state.taking || !twins.isAt(state.label.Standby) ||
		d.state == nil || d.state.Nets[virtax.AddressOf(state.label.Active)].Kind != virtax.Here {
		d.mutex.Unlock()
		return
	}
	state.busy, state.plain = true, state.label.Made
	label := state.label
	delete(d.twins, key)
	d.mutex.Unlock()
	d.log.Warn("a standby that was updated does not answer: another is made", "machine", twins.copied.Name, "why", err)
	d.renewStandby(network, label, state)
}

// peers are the daemons of the other workers. Each has a key of its own, whose
// name is on the networks where it is needed: who may write there says who is
// which.
type peers struct {
	mutex sync.Mutex
	key   *twin.Key
	links map[netip.Addr]*grpc.ClientConn
	// What virtax had of the machines that are standbys, when it was asked last.
	standbys map[string]virtax.Machine
}

func (p *peers) own(d *Daemon) (twin.Key, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.key == nil {
		key, err := twin.ReadKey(filepath.Join(filepath.Dir(d.settings.Records), "key"))
		if err != nil {
			return key, fmt.Errorf("this worker's key: %w", err)
		}
		p.key = &key
	}
	return *p.key, nil
}

// knows reports whether a key is that of a worker, or of any when none is given.
func (d *Daemon) knows(worker netip.Addr, name string) bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	for _, network := range d.policies {
		for at, is := range network.Keys {
			if is == name && (at == worker || !worker.IsValid()) {
				return true
			}
		}
	}
	return false
}

func (p *peers) to(d *Daemon, worker netip.Addr) (*grpc.ClientConn, error) {
	key, err := p.own(d)
	if err != nil {
		return nil, err
	}
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if link := p.links[worker]; link != nil {
		return link, nil
	}
	link, err := key.Dial(net.JoinHostPort(worker.String(), strconv.Itoa(engine.Port)), func(name string) bool { return d.knows(worker, name) })
	if err != nil {
		return nil, err
	}
	if p.links == nil {
		p.links = map[netip.Addr]*grpc.ClientConn{}
	}
	p.links[worker] = link
	return link, nil
}

// servePeers serves the other workers from when a machine here and its standby,
// or the other way round, are on two of them.
func (d *Daemon) servePeers(ctx context.Context) {
	var serves *grpc.Server
	defer func() {
		if serves != nil {
			serves.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		needed, own := d.needsPeers()
		if len(needed) == 0 && serves == nil {
			continue
		}
		key, err := d.peers.own(d)
		if err == nil && serves == nil {
			var listens net.Listener
			if listens, err = net.Listen("tcp4", net.JoinHostPort(own.String(), strconv.Itoa(engine.Port))); err == nil {
				serves = key.Server(func(name string) bool { return d.knows(netip.Addr{}, name) })
				twin.RegisterPeerServer(serves, peerServer{d: d})
				twin.RegisterTwinsServer(serves, twinsServer{d: d})
				go func(serves *grpc.Server) { d.trouble("other workers", serves.Serve(listens)) }(serves)
			}
		}
		for _, network := range needed {
			if err != nil {
				break
			}
			if network.Keys[own] != key.Name {
				d.labelling.Lock()
				err = d.settings.API.Label(ctx, network.ID, func(virtax.Network) (map[string]string, error) {
					return map[string]string{policy.KeyOf(own): key.Name}, nil
				})
				d.labelling.Unlock()
				if errors.Is(err, virtax.ErrCrossed) {
					err = nil // the next look finds out
				}
			}
		}
		d.trouble("keys", err)
	}
}

// needsPeers gives the networks on which this worker has one machine of a pair and another worker the other.
func (d *Daemon) needsPeers() (all []policy.Policy, own netip.Addr) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if d.state == nil || d.engine == nil {
		return nil, own
	}
	for _, network := range d.policies {
		for _, is := range network.Standbys {
			if is.Made == 0 {
				continue
			}
			active := d.state.Nets[virtax.AddressOf(is.Active)].Kind
			keeps := virtax.AddressOf(is.Worker) == d.state.Config.Underlay
			if (keeps && active == virtax.There) || (!keeps && active == virtax.Here) {
				all = append(all, network)
				break
			}
		}
	}
	return all, d.state.Config.Underlay.Addr()
}

type peerServer struct {
	twin.UnimplementedPeerServer
	d *Daemon
}

func (s peerServer) Update(ctx context.Context, asked *twin.UpdateRequest) (*twin.Updated, error) {
	d := s.d
	address, err := netip.ParseAddr(asked.Address)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	d.mutex.Lock()
	network := d.policies[asked.Network]
	var label policy.Standby
	for _, is := range network.Standbys {
		if is.Address == address {
			label = is
		}
	}
	if label.Made == 0 || label.Made != asked.Made || !label.Standby.IsValid() {
		d.mutex.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "that pair is not one here")
	}
	is := d.standbyOf(asked.Network, address)
	if is.busy {
		d.mutex.Unlock()
		return nil, status.Error(codes.Aborted, "something else is done to that pair")
	}
	// It is seen through when who asked goes away.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), updateTakes)
	defer cancel()
	is.busy, is.making, is.stop = true, true, cancel
	d.mutex.Unlock()
	err = d.updateStandby(ctx, network, label)
	d.mutex.Lock()
	is.busy, is.making = false, false
	d.mutex.Unlock()
	if errors.Is(err, errCannotUpdate) {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	if err != nil {
		return nil, status.Error(codes.Aborted, err.Error())
	}
	return &twin.Updated{}, nil
}

// twinsServer passes on what another worker's daemon asks of a standby here. It
// serves no other machine, and gives nothing of what is in one.
type twinsServer struct {
	twin.UnimplementedTwinsServer
	d *Daemon
}

func (s twinsServer) standby(ctx context.Context) (*twin.Monitor, error) {
	id := twin.About(ctx)
	if _, is := s.d.standbyHere(ctx, id); !is {
		return nil, status.Error(codes.PermissionDenied, "that machine is no standby here")
	}
	is, err := twin.Find(ctx, twin.Sockets, id)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return is, nil
}

// isStandbyOf tells it by the network too: others may use the same address.
func isStandbyOf(machine virtax.Machine, network policy.Policy, label policy.Standby) bool {
	return machine.Labels[policy.StandbyOf] == label.Address.String() && machine.On(network.ID) != nil
}

// standbyHere asks virtax once for each machine: what is a standby stays one until it takes over.
func (d *Daemon) standbyHere(ctx context.Context, id string) (virtax.Machine, bool) {
	d.peers.mutex.Lock()
	defer d.peers.mutex.Unlock()
	machine, known := d.peers.standbys[id]
	if !known {
		machines, err := d.settings.API.Machines(ctx)
		if err != nil {
			return machine, false
		}
		// Several may be updated at a time, and so all are kept.
		d.peers.standbys = map[string]virtax.Machine{}
		for _, is := range machines {
			if is.Labels[policy.StandbyOf] != "" {
				d.peers.standbys[is.ID] = is
			}
		}
		if machine, known = d.peers.standbys[id]; !known {
			return machine, false
		}
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	for _, network := range d.policies {
		for _, label := range network.Standbys {
			if d.state != nil && virtax.AddressOf(label.Worker) == d.state.Config.Underlay && isStandbyOf(machine, network, label) {
				return machine, true
			}
		}
	}
	return machine, false
}

func (s twinsServer) Mark(ctx context.Context, asked *twin.MarkRequest) (*twin.Marked, error) {
	is, err := s.standby(ctx)
	if err != nil {
		return nil, err
	}
	defer is.Close()
	return is.Mark(ctx, asked)
}

func (s twinsServer) Halt(ctx context.Context, asked *twin.HaltRequest) (*twin.Halted, error) {
	is, err := s.standby(ctx)
	if err != nil {
		return nil, err
	}
	defer is.Close()
	machine, here := s.d.standbyHere(ctx, twin.About(ctx))
	if !here {
		return nil, status.Error(codes.PermissionDenied, "that machine is no standby here")
	}
	if err := s.d.halts(machine); err != nil {
		return nil, status.Error(codes.Aborted, err.Error())
	}
	return is.Halt(ctx, asked)
}

func (s twinsServer) Renew(from grpc.ClientStreamingServer[twin.Captured, twin.Renewed]) error {
	is, err := s.standby(from.Context())
	if err != nil {
		return err
	}
	defer is.Close()
	to, err := is.Renew(from.Context())
	if err != nil {
		return err
	}
	renewed, err := twin.Copy(from, to, nil)
	if err != nil {
		return err
	}
	return from.SendAndClose(renewed)
}
