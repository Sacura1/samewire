// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/fork"
	"github.com/Sacura1/samewire/internal/guest"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// An address with a standby has two machines that both have it and are both
// sent all that comes for it. The network's label says which they are, so that
// every worker knows. The daemon beside the active machine makes the standby;
// the one beside the standby, the keeper, looks after the pair and makes its
// end known: whether the standby took over or was lost, the label names one
// machine again, and another standby is made of that.
const (
	behindAfter    = 100 * time.Millisecond // a standby is this much later at the most when all is well
	standbyGone    = 400 * time.Millisecond // how long virtax must not know a machine of a pair
	standbyMaking  = 5 * time.Minute        // more than this, and its maker has gone
	standbyHolds   = 5 * time.Second        // for how long clients wait for a copy to run, and twice that after each time it was too short
	standbyLongest = 20 * time.Second       // but no longer
	standbyRests   = 15 * time.Second       // after that, so that every client is heard before it may have to wait again
	standbySays    = 2 * time.Second        // for how long the label waits for one that took over to say so
	standbyMeets   = 3 * time.Second        // for how long a new one is asked where it is in each connection
	standbyAgain   = 3 * time.Second        // before the next is made, and twice that after each failure
	standbyRarest  = 2 * time.Minute
	keeperSilent   = 1500 * time.Millisecond // so long, and it does not keep the pair any more
	keeperLooks    = 5 * time.Second         // it has seen by then that the label has changed
	dismissing     = 20 * time.Second        // for as long, and as often, one is tried to be removed

	copiedEvery  = 500 * time.Millisecond // and so often those of a machine that was copied, while the copy is met
	movedFor     = 3 * time.Second        // the numbers of a moved machine are said again and again
	flowsEvery   = 20 * time.Second
	apartEvery   = time.Second
	apartLasts   = 3 * time.Second // one that ends before is not worth a new standby
	renewSoonest = 5 * time.Second

	// Where virtax can update a standby in place there is none for some tenths
	// of a second only, and it is worth it for every connection.
	updateSoonest = 300 * time.Millisecond
	updateMost    = 2 * time.Second
	flowsOver     = 2 * time.Minute  // what has ended is kept this long
	flowsLeft     = 10 * time.Second // and what a pair that has ended leaves behind
	flowsSilent   = 24 * time.Hour
)

type standbyState struct {
	label   policy.Standby // as it was at the last look
	busy    bool
	making  bool      // that is what it is busy with
	missing time.Time // since when one of the two is
	found   time.Time // when it was first seen in the making here
	made    uint64
	ended   uint64    // the pair that was ended last
	live    time.Time // since when the programs know both
	gave    time.Time // when the active machine's numbers were last given to the keeper
	told    uint64    // the pair whose takeover was told
	owed    uint64    // and the one of which it was noted what the client had heard
	failed  int
	next    time.Time // not before this is another made
	why     string    // there is none
	here    bool      // the active machine is, or was when it was last seen
	asking  string    // why neither side of the two may go on yet
	marked  uint64    // the pair for which this side's machine is marked, or may be
	since   time.Time // when it was
	taking  bool      // it back, and nothing is to be settled meanwhile
	stop    func()    // ends the update it is busy with

	look  time.Time // for connections on which the two differ, not before this
	pace  pace
	quick pace   // the same for updates in place
	plain uint64 // the pair whose standby cannot be updated in place
	apart map[engine.FlowKey]time.Time
}

func (d *Daemon) standbyOf(network uint64, address netip.Addr) *standbyState {
	key := holding{network, virtax.AddressOf(address)}
	if d.standbys[key] == nil {
		d.standbys[key] = &standbyState{}
	}
	return d.standbys[key]
}

// keepPairs has the programs' pairs be those of the labels, and does what is to be done for each.
func (d *Daemon) keepPairs(state *virtax.State, now time.Time) error {
	if d.apiAt.IsZero() {
		return nil
	}
	here := state.Config.Underlay
	want := map[engine.MovingKey]bool{}
	for number, network := range d.policies {
		if !network.On {
			continue
		}
		on := func(address netip.Addr) virtax.Net {
			net := state.Nets[virtax.AddressOf(address)]
			if net.Network != number {
				return virtax.Net{}
			}
			return net
		}
		for _, label := range network.Standbys {
			key := engine.MovingKey{Network: number, Address: uint32(virtax.AddressOf(label.Address))}
			is := d.standbyOf(number, label.Address)
			if !is.label.Address.IsValid() {
				is.marked = label.Made // the daemon before this one may have
			}
			if was := is.label; was.Standby.IsValid() && label.Active == was.Standby && virtax.AddressOf(was.Worker) != here {
				// The keeper's programs say so there, and here it is the label.
				d.tell(Happening{Network: network.Name, Address: label.Address.String(), Kind: "took over",
					Machine: was.Standby.String(), Before: was.Active.String()})
			}
			if is.label.Made != 0 && label.Made == 0 {
				// Who has the address is settled, also for a worker that did not hear the new one say so.
				clock := monotonic()
				_ = d.engine.Holders.Put(key, engine.Holder{Machine: key32(label.Active), Since: clock, Seen: clock})
				is.asking = ""
			}
			if at := on(label.Active); at.Kind != 0 {
				is.here = at.Kind == virtax.Here
			}
			if label.Made != 0 && label.Made == is.ended {
				continue // the label is from before that
			}
			is.label = label
			if label.Made == 0 {
				d.wantStandby(network, label, is, key, on(label.Active), now)
				continue
			}
			want[key] = true
			pair, err := d.putPair(key, label, is, now)
			if err != nil {
				return err
			}
			if pair.Mode == engine.PairLive && now.Sub(is.live) < standbyMeets && now.Sub(is.gave) >= copiedEvery && on(label.Active).Kind == virtax.Here {
				is.gave = now
				if err := d.giveCopied(key, pair.Made, pair.Machine[0], pair.Machine[1], virtax.AddressOf(label.Worker) == here); err != nil {
					return fmt.Errorf("giving a standby's worker its numbers: %w", err)
				}
			}
			for _, machine := range []virtax.Net{on(label.Active), on(label.Standby)} {
				if machine.Kind == virtax.Here && label.Standby.IsValid() {
					// Its answer is how the keeper's programs know that it lives.
					_ = d.wire.send(machine.Place, whoHas(state.Config.Gateway, virtax.AddressOf(label.Address)))
				}
			}
			// While the standby is made the same again the label does not name
			// it, but it may yet have to take over as it was.
			whole := label
			if pair.Before != 0 {
				whole.Standby = virtax.Address(pair.Machine[1]).Addr()
			}
			if virtax.AddressOf(label.Worker) != here {
				// The keeper is not heard, and the active machine is here: it goes on alone.
				// Its programs answer, also while its daemon starts again.
				if err := d.engine.Say(engine.SaysAsk, number, key.Address, label.Made); err != nil {
					return fmt.Errorf("asking after a standby: %w", err)
				}
				silent := silentFor(pair.Heard)
				switch {
				case !whole.Standby.IsValid() || (is.busy && !is.making) || !is.here:
				case silent < hearsKeeper:
					is.asking = ""
					d.unmark(label, is, label.Active, now)
					if err := d.engine.Say(engine.SaysHere, number, key.Address, label.Made); err != nil {
						return fmt.Errorf("telling the keeper of a standby that the active machine's worker is there: %w", err)
					}
				case is.busy:
					if silent > keeperSilent && is.stop != nil {
						is.stop()
					}
				case on(label.Active).Kind != virtax.Here:
				case pair.Lost != 0:
					is.busy = true
					go d.endPair(network, whole, is, false)
				case label.Asks && silent > keeperSilent:
					if now.After(is.next) && !is.taking {
						is.busy = true
						go d.goOn(network, whole, is, false)
					}
				case pair.Before != 0 && now.Sub(is.found) > updateTakes:
					is.busy = true // whoever updated it has gone
					go d.endPair(network, whole, is, false)
				}
				continue
			}
			if err := d.engine.Say(engine.SaysKeeper, number, key.Address, label.Made); err != nil {
				return fmt.Errorf("telling the other workers that a standby is kept: %w", err)
			}
			if pair.Before != 0 {
				d.keepOld(network, whole, is, pair, on(label.Active), on(whole.Standby), now)
				continue
			}
			if !label.Standby.IsValid() {
				if now.Sub(is.found) > standbyMaking && !is.busy {
					is.busy = true
					go d.endPair(network, label, is, false)
				}
				continue
			}
			active, standby := on(label.Active), on(label.Standby)
			if active.Kind != 0 && standby.Kind == virtax.Here {
				is.missing = time.Time{}
			} else if is.missing.IsZero() {
				is.missing = now
			}
			// It may live on, where virtax's control does not reach it either.
			unsure := label.Asks && !is.here && silentFor(pair.Heard) > otherSilent
			missing := pair.Mode == engine.PairLive && !is.missing.IsZero() && now.Sub(is.missing) >= standbyGone
			if !unsure {
				is.asking = ""
				if pair.Mode == engine.PairLive && !is.busy {
					d.unmark(label, is, label.Standby, now)
				}
			} else if pair.Mode == engine.PairLive && !is.busy && !is.taking && now.After(is.next) && standby.Kind == virtax.Here &&
				(pair.Wants != 0 || (missing && active.Kind == 0)) {
				is.busy = true
				go d.goOn(network, label, is, true)
			}
			if missing && !(unsure && active.Kind == 0) {
				// Virtax knows sooner than those who wait for an answer.
				pair.Mode = engine.PairAlone
				if active.Kind == 0 && standby.Kind == virtax.Here {
					pair.Active = 1
				}
				if err := d.engine.Pairs.Update(key, pair, ebpf.UpdateExist); err != nil {
					return fmt.Errorf("having a standby take over: %w", err)
				}
			}
			if pair.Mode == engine.PairLive && now.Sub(is.live) < standbyMeets {
				d.meet(state, key, pair, standby.Place)
			}
			if pair.Mode == engine.PairLive && !is.busy && d.isToRenew(is, pair, now) {
				is.busy = true
				go d.renewStandby(network, label, is)
			}
			if pair.Mode == engine.PairAlone && !is.busy {
				is.busy = true
				go d.endPair(network, label, is, pair.Active == 1)
			}
		}
	}
	var key engine.MovingKey
	var pair engine.Pair
	gone := map[engine.MovingKey]engine.Pair{}
	for entries := d.engine.Pairs.Iterate(); entries.Next(&key, &pair); {
		if !want[key] {
			gone[key] = pair
		}
	}
	return d.letGo(gone, here, now)
}

// letGo ends pairs that no label names any more, the keeper first. Were another
// worker to do so before it, the keeper would not hear the active machine any
// more, take it for dead, and have the standby take over.
func (d *Daemon) letGo(gone map[engine.MovingKey]engine.Pair, here virtax.Address, now time.Time) error {
	for made := range d.leaving {
		if !slices.ContainsFunc(slices.Collect(maps.Values(gone)), func(is engine.Pair) bool { return is.Made == made }) {
			delete(d.leaving, made)
		}
	}
	for key, pair := range gone {
		if virtax.Address(pair.Keeper) == here {
			_ = d.engine.Pairs.Delete(key)
			if err := d.engine.Say(engine.SaysEnded, key.Network, key.Address, pair.Made); err != nil {
				return fmt.Errorf("telling the other workers that a pair has ended: %w", err)
			}
			continue
		}
		since, known := d.leaving[pair.Made]
		if !known {
			since = now
			d.leaving[pair.Made] = now
			if err := d.engine.Say(engine.SaysLook, 0, 0, 0); err != nil {
				return fmt.Errorf("having the other workers look: %w", err)
			}
		}
		clock := monotonic()
		silent := time.Duration(clock - min(pair.Heard, clock)) // nothing at all once it has said that it is the end
		if silent > keeperSilent || now.Sub(since) > keeperLooks {
			_ = d.engine.Pairs.Delete(key)
		}
	}
	return nil
}

// sayAway tells the other workers that this daemon ends, and perhaps starts
// again: the programs it leaves behind go on, and the standbys here with them.
func (d *Daemon) sayAway() {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	var key engine.MovingKey
	var pair engine.Pair
	for entries := d.engine.Pairs.Iterate(); entries.Next(&key, &pair); {
		if virtax.Address(pair.Keeper) == d.state.Config.Underlay {
			_ = d.engine.Say(engine.SaysAway, key.Network, key.Address, pair.Made)
		}
	}
}

// putPair has the programs know the pair of a label. What they have found out about it since stays.
func (d *Daemon) putPair(key engine.MovingKey, label policy.Standby, is *standbyState, now time.Time) (engine.Pair, error) {
	next := engine.Pair{
		Machine: [2]uint32{uint32(virtax.AddressOf(label.Active))}, Mode: engine.PairReady,
		Keeper: uint32(virtax.AddressOf(label.Worker)), Made: label.Made, Heard: monotonic(),
		Spoke: [2]uint64{monotonic(), monotonic()},
	}
	if label.Asks {
		next.Asks = 1
	}
	if label.Standby.IsValid() {
		next.Machine[1], next.Mode = uint32(virtax.AddressOf(label.Standby)), engine.PairLive
	}
	var have engine.Pair
	if err := d.engine.Pairs.Lookup(key, &have); err == nil && have.Made == next.Made {
		if have.Machine == next.Machine && have.Mode != engine.PairReady || !label.Standby.IsValid() {
			return have, nil
		}
		next.Heard, next.Spoke[0] = have.Heard, max(have.Spoke[0], next.Spoke[0])
	} else if err == nil && label.Before != 0 && have.Made == label.Before && have.Machine[0] == next.Machine[0] && have.Keeper == next.Keeper {
		switch {
		case have.Mode == engine.PairLive && have.Lost == 0:
			next.Before, next.Machine[1], next.Heard = have.Made, have.Machine[1], have.Heard
		case have.Mode == engine.PairAlone && have.Active == 1: // it had to take over just before
			next.Before, next.Machine[1], next.Heard = have.Made, have.Machine[1], have.Heard
			next.Mode, next.Active = have.Mode, have.Active
		}
	}
	if is.made != label.Made {
		is.made, is.found, is.missing = label.Made, now, time.Time{}
	}
	if next.Mode == engine.PairLive {
		is.live = now
		d.forgetNumbers(next.Machine[1], next.Made)
		if have.Before != 0 {
			was := label
			was.Before = have.Before
			d.numberAs(key, was, true)
		}
		active := virtax.Address(next.Machine[0])
		if _, moving := d.moved[active]; !moving && d.state.Nets[active].Kind == virtax.There {
			d.forgetNumbers(next.Machine[0], 0) // its own worker has them
		}
	}
	if err := d.engine.Pairs.Put(key, next); err != nil {
		return next, fmt.Errorf("telling the programs of a standby: %w", err)
	}
	return next, nil
}

// forgetNumbers drops the numbers of connections kept for an address that a
// machine has just been given. They are of one that had it before, and with
// them the new one's would be taken for what they are not. Those it was given as
// the standby of the pair that was `made` stay.
func (d *Daemon) forgetNumbers(machine uint32, made uint64) {
	var of engine.FlowKey
	var skew engine.Skew
	var old []engine.FlowKey
	for entries := d.engine.Skews.Iterate(); entries.Next(&of, &skew); {
		if of.Machine == machine && (made == 0 || skew.Made != uint32(made)) {
			old = append(old, of)
		}
	}
	for _, of := range old {
		_ = d.engine.Skews.Delete(of)
		_ = d.engine.Tails.Delete(of)
		_ = d.engine.Owed.Delete(of)
	}
}

// owe has all that a machine says after it has taken over compared with what
// the dead one had, until it is past that. The pair, and its flows, end before.
func (d *Daemon) owe(key engine.MovingKey, label policy.Standby) {
	var pair engine.Pair
	_ = d.engine.Pairs.Lookup(key, &pair)
	var of engine.FlowKey
	var flow engine.Flow
	for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		isOf := flow.Made == label.Made || (pair.Before != 0 && flow.Made == pair.Before)
		if isOf && flow.Is&engine.FlowOver == 0 {
			of.Machine = key32(label.Standby)
			if (flow.Is&engine.FlowApart != 0 && flow.Whose == 0) || (pair.Before != 0 && flow.Is&engine.FlowDiffered != 0) {
				// It was the dead one's alone. Its client is told so as soon as it says something.
				_ = d.engine.Skews.Put(of, engine.Skew{Is: engine.SkewLost, Seen: monotonic()})
				continue
			}
			_ = d.engine.Owed.Put(of, key32(label.Active))
		}
	}
}

// handOver gives the numbers of machines that were moved live to the workers
// they are on now. Those that have taken over cannot be understood without.
func (d *Daemon) handOver(state *virtax.State, now time.Time) error {
	here := map[virtax.Address]bool{}
	for machine, net := range state.Nets {
		if net.Kind == virtax.Here {
			here[machine] = true
			delete(d.moved, machine)
		} else if d.here[machine] {
			d.moved[machine] = now
		}
	}
	d.here = here
	if len(d.moved) == 0 {
		return nil
	}
	var of engine.FlowKey
	var skew engine.Skew
	var given []engine.FlowKey
	for entries := d.engine.Skews.Iterate(); entries.Next(&of, &skew); {
		since, moved := d.moved[virtax.Address(of.Machine)]
		if !moved {
			continue
		}
		if now.Sub(since) > movedFor {
			given = append(given, of)
			continue
		}
		skew.Made = 0 // it is not for a standby that is being made
		if err := d.engine.Give(of, skew); err != nil {
			return fmt.Errorf("handing over a moved machine's connections: %w", err)
		}
	}
	for _, of := range given {
		_ = d.engine.Skews.Delete(of)
	}
	for machine, since := range d.moved {
		if now.Sub(since) > movedFor {
			delete(d.moved, machine)
		}
	}
	return nil
}

// meet asks a standby that has just come how far it is in the connections it
// was copied with. Until it is heard on one, the client waits.
func (d *Daemon) meet(state *virtax.State, key engine.MovingKey, pair engine.Pair, tap uint32) {
	var of engine.FlowKey
	var flow engine.Flow
	for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		if of.Network == key.Network && of.Address == key.Address && flow.Made == pair.Made &&
			flow.Is&(engine.FlowOpened|engine.FlowApart|engine.FlowOver) == 0 &&
			flow.Side[0].Is&engine.SideKnown != 0 && flow.Side[1].Is&engine.SideKnown == 0 {
			_ = d.wire.send(tap, whereAreYou(state.Config.Gateway, virtax.Address(pair.Machine[1]), of, flow.Side[1].Got))
		}
	}
}

// giveCopied gives the worker of a new standby the numbers of the machine it is
// a copy of. A connection on which nothing is said for as long as the standby is
// one tells nobody how the two number, and is not to end when it takes over.
// It is done before the standby may take over, and a few times after, as what is
// said to another worker may be lost.
func (d *Daemon) giveCopied(key engine.MovingKey, made uint64, active, standby uint32, here bool) error {
	var of engine.FlowKey
	var skew engine.Skew
	all := map[engine.FlowKey]engine.Skew{}
	for entries := d.engine.Skews.Iterate(); entries.Next(&of, &skew); {
		if of.Network == key.Network && of.Address == key.Address && of.Machine == active {
			skew.Is |= engine.SkewCopied
			skew.Made = uint32(made)
			of.Machine = standby
			all[of] = skew
		}
	}
	var pair engine.Pair
	live := d.engine.Pairs.Lookup(key, &pair) == nil && pair.Mode != engine.PairReady
	for of, skew := range all {
		if !here {
			if err := d.engine.Give(of, skew); err != nil {
				return err
			}
			continue
		}
		// As the program does with what another worker gives.
		skew.Seen = monotonic()
		if !live {
			if err := d.engine.Skews.Put(of, skew); err != nil {
				return err
			}
			continue
		}
		with := of
		with.Machine = 0
		isOwn := func() bool {
			var flow engine.Flow
			return d.engine.Flows.Lookup(with, &flow) == nil && flow.Made == made && flow.Is&(engine.FlowApart|engine.FlowOpened) != 0
		}
		if isOwn() {
			continue
		}
		if d.engine.Skews.Update(of, skew, ebpf.UpdateNoExist) == nil && isOwn() {
			if d.engine.Skews.Lookup(of, &skew) == nil && skew.Is&engine.SkewCopied != 0 {
				_ = d.engine.Skews.Delete(of)
			}
		}
	}
	return nil
}

// isToRenew reports whether a pair has connections that last and on which its
// two machines differ, as each new one over TLS, for which a machine picks its
// own random keys. Those have no standby, but a new copy of the active machine
// has them all.
func (d *Daemon) isToRenew(is *standbyState, pair engine.Pair, now time.Time) bool {
	if d.settings.Renew <= 0 || now.Before(is.look) {
		return false
	}
	began := time.Now()
	apart, first := map[engine.FlowKey]time.Time{}, now
	var of engine.FlowKey
	var flow engine.Flow
	for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		if flow.Made != pair.Made || flow.Is&engine.FlowApart == 0 || hasEnded(flow) {
			continue
		}
		since, was := is.apart[of]
		if !was {
			since = now
		}
		apart[of] = since
		if since.Before(first) {
			first = since
		}
	}
	is.apart = apart
	// With very many connections this takes a while, and is done less often.
	took := 20 * time.Since(began)
	if is.plain != pair.Made {
		is.look = now.Add(took)
		return len(apart) > 0 && is.quick.isTime(is.live, first, now, updateSoonest, updateMost)
	}
	is.look = now.Add(max(apartEvery, took))
	return now.Sub(first) >= apartLasts && is.pace.isTime(is.live, first, now, renewSoonest, d.settings.Renew)
}

// pace is how long a standby is kept at the least before it is made anew. While
// it is, there is none for some two seconds, for no connection. So the first
// time is soon, and as long as the need goes on each time is twice as long after
// the one before, up to `most`.
type pace time.Duration

// isTime reports whether a standby that is there since `live` may be made anew
// for a connection that differs since `first`, and if so counts that.
func (p *pace) isTime(live, first, now time.Time, soonest, most time.Duration) bool {
	kept := min(max(time.Duration(*p), soonest), most)
	if first.Sub(live) >= most {
		kept = soonest // there was no need for long
	}
	if now.Sub(live) < kept {
		return false
	}
	*p = pace(min(2*kept, most))
	return true
}

// isOver reports whether what is known of a connection can go. That of a pair
// that has ended stays for a while: the connection goes on, and its next packet
// has the programs begin anew with it, in the same place.
func isOver(flow engine.Flow, hasPair bool, silent time.Duration) bool {
	if !hasPair {
		return silent > flowsLeft
	}
	return silent > flowsSilent || (hasEnded(flow) && silent > flowsOver)
}

func hasEnded(flow engine.Flow) bool {
	if flow.Is&engine.FlowApart != 0 && flow.Side[flow.Whose&1].Is&engine.SideEnds != 0 {
		return true // the other one's end is not waited for, and may never come
	}
	return flow.Is&engine.FlowOver != 0 || (flow.Side[0].Is&engine.SideEnds != 0 && flow.Side[1].Is&engine.SideEnds != 0)
}

// isBehind reports whether the standby has said nothing for a while on a
// connection on which the active machine has. Whether the two say the same is not
// known until it does.
func isBehind(flow engine.Flow, clock uint64) bool {
	return flow.Behind != 0 && clock > flow.Behind && time.Duration(clock-flow.Behind) > behindAfter
}

// forgetSaid drops what a machine has said last: it goes on as another one.
func (d *Daemon) forgetSaid(machine uint32) {
	var of engine.FlowKey
	var tail engine.Tail
	var old []engine.FlowKey
	for entries := d.engine.Tails.Iterate(); entries.Next(&of, &tail); {
		if of.Machine == machine {
			old = append(old, of)
		}
	}
	for _, of := range old {
		_ = d.engine.Tails.Delete(of)
	}
}

func (d *Daemon) renewStandby(network policy.Policy, label policy.Standby, is *standbyState) {
	d.mutex.Lock()
	isPlain := is.plain == label.Made
	d.mutex.Unlock()
	if !isPlain {
		err := d.askUpdate(network, label, is)
		d.mutex.Lock()
		defer d.mutex.Unlock()
		is.busy, is.apart = false, nil
		if errors.Is(err, errLeft) {
			d.log.Info("a standby was not updated, and is left as it is", "address", label.Address, "why", err)
		} else if errors.Is(err, errCannotUpdate) {
			is.plain = label.Made
			d.log.Info("a standby cannot be updated in place: it is made anew when that is needed", "address", label.Address, "why", err)
		} else if err != nil {
			d.log.Warn("a standby was not updated: another is made", "address", label.Address, "why", err)
		}
		return
	}
	d.mutex.Lock()
	is.told, is.apart = label.Made, nil
	d.tell(Happening{Kind: "standby renewed", Network: d.name(network.Number), Address: label.Address.String(), Machine: label.Standby.String()})
	d.mutex.Unlock()
	d.endPair(network, label, is, false)
	d.mutex.Lock()
	is.next = time.Time{}
	d.mutex.Unlock()
}

// wantStandby has one made of the machine that holds the address, when that runs here.
func (d *Daemon) wantStandby(network policy.Policy, label policy.Standby, is *standbyState, key engine.MovingKey, active virtax.Net, now time.Time) {
	var holder engine.Holder
	err := d.engine.Holders.Lookup(key, &holder)
	held := err == nil && holder.Machine != 0
	if active.Kind == 0 && held {
		// The label's machine is gone, and another has the address by its own doing.
		if net := d.state.Nets[virtax.Address(holder.Machine)]; net.Network == key.Network && net.Kind == virtax.Here && !is.busy && now.After(is.next) {
			is.busy = true
			next := policy.Standby{Address: label.Address, Active: virtax.Address(holder.Machine).Addr()}
			go func() {
				err := d.setStandby(network, label, &next)
				d.freeStandby(is, err)
			}()
		}
		return
	}
	if active.Kind != virtax.Here || is.busy || now.Before(is.next) {
		return
	}
	if !held || holder.Machine != uint32(virtax.AddressOf(label.Active)) {
		is.why = fmt.Sprintf("%s does not answer for %s", label.Active, label.Address)
		return
	}
	is.busy, is.making = true, true
	go func() {
		err := d.makeStandby(network, label)
		d.freeStandby(is, err)
	}()
}

func (d *Daemon) freeStandby(is *standbyState, err error) {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	is.busy, is.making = false, false
	if err == nil {
		is.failed, is.why = 0, ""
		return
	}
	again := min(standbyAgain<<min(is.failed, 6), standbyRarest)
	if errors.Is(err, errStandbySlow) {
		again = max(again, standbyRests)
	}
	is.next = time.Now().Add(again)
	is.failed++
	is.why = err.Error()
	d.log.Warn("no standby yet", "why", err, "try", is.failed)
}

var errStandbyChanged = errors.New("the label of the standby was changed meanwhile")

// setStandby puts `next`, or nothing, in place of an address's entry in the
// label, if that still is what it was, and has every worker look.
func (d *Daemon) setStandby(network policy.Policy, before policy.Standby, next *policy.Standby) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d.labelling.Lock()
	var err error
	for range 4 {
		err = d.settings.API.Label(ctx, network.ID, func(now virtax.Network) (map[string]string, error) {
			all, err := policy.ParseStandbys(now.Labels[policy.Standbys])
			if err != nil {
				return nil, err
			}
			at := slices.IndexFunc(all, func(is policy.Standby) bool { return is.Address == before.Address })
			if at >= 0 && next != nil && all[at] == *next {
				return nil, nil // set by the try before, over which another wrote and was itself written over
			}
			if at < 0 || all[at] != before {
				return nil, errStandbyChanged
			}
			if next == nil {
				all = slices.Delete(all, at, at+1)
			} else {
				all[at] = *next
			}
			return map[string]string{policy.Standbys: policy.StandbyText(all)}, nil
		})
		if !errors.Is(err, virtax.ErrCrossed) {
			break
		}
	}
	d.labelling.Unlock()
	if err != nil {
		return err
	}
	// The others are not to wait until it is known here.
	d.mutex.Lock()
	if d.engine == nil {
		err = errors.New("virtax's worker has gone")
	} else {
		err = d.engine.Say(engine.SaysLook, 0, 0, 0)
	}
	d.mutex.Unlock()
	return errors.Join(d.readPolicies(ctx), err)
}

func (d *Daemon) forker() fork.Forker {
	return fork.Forker{
		API: d.settings.API, Refresh: d.readPolicies, Records: d.settings.Records,
		Holding: func(context.Context) (map[string][]netip.Addr, error) { return nil, nil },
		Say:     func(format string, args ...any) { d.log.Info(fmt.Sprintf(format, args...)) },
	}
}

func (d *Daemon) makeStandby(network policy.Policy, label policy.Standby) error {
	ctx, cancel := context.WithTimeout(context.Background(), standbyMaking-30*time.Second)
	defer cancel()
	of, device, err := d.machineAt(ctx, virtax.AddressOf(label.Active))
	if err != nil {
		return err
	}
	if of.Shape.Kind != "oci" {
		return guest.ErrOwnSystem
	}
	workers, err := d.settings.API.Workers(ctx)
	if err != nil {
		return err
	}
	own := func(is virtax.Node) bool { return is.Name == of.Worker }
	d.mutex.Lock()
	place := map[string]int{}
	for _, is := range workers {
		place[is.Name] = d.tooSlow[is.Name].place(own(is), time.Now())
	}
	d.mutex.Unlock()
	at := slices.IndexFunc(workers, own)
	if at < 0 {
		return fmt.Errorf("its worker %s takes no machines now", of.Worker)
	}
	architecture := workers[at].Has.Architecture
	workers = slices.DeleteFunc(workers, func(is virtax.Node) bool { return is.Has.Architecture != architecture })
	// Another worker than the machine's own, and there the one with the most room.
	slices.SortStableFunc(workers, func(a, b virtax.Node) int {
		if place[a.Name] != place[b.Name] {
			return place[a.Name] - place[b.Name]
		}
		return int(int64(b.Memory-b.Given)/(1<<20) - int64(a.Memory-a.Given)/(1<<20))
	})
	var failures []error
	for _, worker := range workers {
		err := d.makeStandbyOn(ctx, network, label, of, device, worker)
		if err == nil || errors.Is(err, errStandbyChanged) || errors.Is(err, errStandbySlow) || ctx.Err() != nil {
			return err
		}
		failures = append(failures, fmt.Errorf("on %s: %w", worker.Name, err))
	}
	return errors.Join(failures...)
}

var errStandbySlow = errors.New("the copy did not run in time: the clients go on without it")

// slowness is how often in a row a worker did not have a copy run in time.
type slowness struct {
	times int
	last  time.Time
}

// holds is for how long clients may be held for the next copy there.
func (s slowness) holds() time.Duration {
	return min(standbyHolds<<min(s.times, 6), standbyLongest)
}

// place is the worker's in the order in which they are tried. Too slow once may
// have been chance. The machine's own worker comes late: were that to fail, the
// machine and its standby would both be gone.
func (s slowness) place(own bool, now time.Time) int {
	times := s.times
	if now.Sub(s.last) >= standbyRarest {
		times = 0
	}
	switch {
	case own:
		return 2
	case times >= 4:
		return 3
	case times >= 2:
		return 1
	}
	return 0
}

func (d *Daemon) makeStandbyOn(ctx context.Context, network policy.Policy, label policy.Standby, of virtax.Machine, device string, worker virtax.Node) error {
	keeper, err := netip.ParseAddr(worker.At)
	if err != nil {
		return fmt.Errorf("its address is %q", worker.At)
	}
	next := label
	next.Worker, next.Made = keeper, 0
	next.Asks = worker.Name != of.Worker && hasReferee(ctx, d.settings.API, d.at().String(), worker.At)
	var mark uint64
	var called string
	return d.pairUp(ctx, network, label, label, next, of, device, worker, func(ctx context.Context, before func(context.Context) error, after func(virtax.Machine) error) (virtax.Machine, time.Duration, error) {
		kept := time.Now()
		copied, still, err := d.forker().MakeTwin(ctx, fork.Twin{
			Of: of, Device: device, Address: label.Address, On: worker.Name, Before: before,
			Still: func(ctx context.Context, hostname string) { mark, called = d.markTwin(ctx, of), hostname },
			After: func(_ context.Context, copied virtax.Machine) error { return after(copied) },
		})
		if err == nil && mark != 0 {
			d.rememberTwin(network, label, &twinned{of: of, copied: copied, device: device, hostname: called, worker: worker, mark: mark, kept: kept})
		}
		return copied, still, err
	})
}

// pairUp has a machine and a copy of it stand for an address together. The
// label is `was`, says while the copy is made that `next` is, and when that
// fails it says `back`. What makes the copy calls `before` before the machine is
// held still, and `after` once the copy runs.
func (d *Daemon) pairUp(ctx context.Context, network policy.Policy, was, back, next policy.Standby, of virtax.Machine, device string, worker virtax.Node,
	makes func(ctx context.Context, before func(context.Context) error, after func(virtax.Machine) error) (virtax.Machine, time.Duration, error),
) error {
	keeper := next.Worker
	now := was
	set := func(next policy.Standby) error {
		err := d.setStandby(network, now, &next)
		if !errors.Is(err, errStandbyChanged) {
			now = next // with another error it may be there all the same
		}
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var late *time.Timer
	var isLate atomic.Bool
	ended := make(chan struct{})
	key := engine.MovingKey{Network: network.Number, Address: uint32(virtax.AddressOf(was.Address))}
	copied, still, err := makes(ctx, func(ctx context.Context) error {
		next.Made = uint64(time.Now().UnixMilli())
		since := time.Now()
		if err := set(next); err != nil {
			return err
		}
		// Were virtax to hang now, they would hang with it. The label goes
		// back first, and only then is what was made removed.
		d.mutex.Lock()
		holds := d.tooSlow[worker.Name].holds()
		d.mutex.Unlock()
		late = time.AfterFunc(holds-time.Since(since), func() {
			defer close(ended)
			if next.Before != 0 {
				isLate.Store(true) // whether the label may go back is seen to below
				stop()
				return
			}
			if err := d.setStandby(network, next, &back); !errors.Is(err, errStandbyChanged) {
				isLate.Store(true)
				stop()
			}
		})
		// From here on the client is told that something has arrived only
		// when the copy that is made next has it too. The keeper must know.
		return d.keeperKnows(ctx, key, next)
	}, func(copied virtax.Machine) error {
		next := now
		next.Before = 0
		for _, is := range copied.Shape.Devices {
			if is.Name == device {
				next.Standby, _ = netip.ParseAddr(is.Address)
			}
		}
		if !next.Standby.IsValid() {
			return fmt.Errorf("%s has no address", copied.Name)
		}
		d.mutex.Lock()
		err := errors.New("virtax's worker has gone")
		if d.engine != nil {
			err = d.giveCopied(key, next.Made, key32(next.Active), key32(next.Standby), virtax.AddressOf(keeper) == d.state.Config.Underlay)
		}
		d.mutex.Unlock()
		if err != nil {
			return fmt.Errorf("giving its worker the numbers of the connections: %w", err)
		}
		return set(next)
	})
	if late != nil && !late.Stop() {
		<-ended
	}
	d.mutex.Lock()
	if isLate.Load() {
		d.tooSlow[worker.Name] = slowness{d.tooSlow[worker.Name].times + 1, time.Now()}
	} else if err == nil {
		delete(d.tooSlow, worker.Name)
	}
	d.mutex.Unlock()
	if err != nil {
		if next.Before != 0 {
			// The standby was there before. It is removed only when the label is
			// known not to name it any more: it may have the address by now.
			if now == was {
				return errors.Join(err, errLeft)
			}
			if left := d.mayGoOn(network, now, was.Standby, of); left != nil {
				return errors.Join(err, left)
			}
			if back := d.setStandby(network, now, &back); back != nil {
				return errors.Join(err, back, errLeft)
			}
		} else if now != was {
			if back := d.setStandby(network, now, &back); back != nil && !errors.Is(back, errStandbyChanged) {
				err = errors.Join(err, back)
			}
		}
		if isLate.Load() {
			return errStandbySlow
		}
		return err
	}
	kind, said := "ready", "made a standby"
	if was.Standby.IsValid() {
		kind, said = "standby updated", "updated a standby"
	}
	d.log.Info(said, "machine", copied.Name, "of", of.Name, "worker", worker.Name, "heldStill", still)
	d.mutex.Lock()
	defer d.mutex.Unlock()
	d.tell(Happening{Kind: kind, Network: d.name(network.Number), Address: was.Address.String(), Machine: now.Standby.String(), Before: was.Active.String()})
	return nil
}

func (d *Daemon) at() virtax.Address {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.state.Config.Underlay
}

// keeperKnows waits until the standby's worker follows the label.
func (d *Daemon) keeperKnows(ctx context.Context, key engine.MovingKey, label policy.Standby) error {
	put := uint64(0)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
		d.mutex.Lock()
		if d.engine == nil {
			d.mutex.Unlock()
			return errors.New("virtax's worker has gone")
		}
		var pair engine.Pair
		err := d.engine.Pairs.Lookup(key, &pair)
		same := d.state.Config.Underlay == virtax.AddressOf(label.Worker)
		d.mutex.Unlock()
		if err != nil || pair.Made != label.Made {
			continue
		}
		if pair.Mode != engine.PairReady {
			return errors.New("the standby has had to take over")
		}
		if put == 0 {
			put = pair.Heard
		}
		if same || pair.Heard != put {
			return nil
		}
	}
	return errors.New("samewire on that worker does not answer: does it run there, and does its UDP port 14790 reach this one?")
}

// endPair has the label name one machine again, and tells of it.
func (d *Daemon) endPair(network policy.Policy, label policy.Standby, is *standbyState, tookOver bool) {
	next := policy.Standby{Address: label.Address, Active: label.Active}
	if tookOver {
		next.Active = label.Standby
	}
	key := engine.MovingKey{Network: network.Number, Address: uint32(virtax.AddressOf(label.Address))}
	d.mutex.Lock()
	if is.told != label.Made && label.Standby.IsValid() {
		is.told = label.Made
		if tookOver {
			d.tell(Happening{Kind: "took over", Network: d.name(network.Number), Address: label.Address.String(), Machine: label.Standby.String(), Before: label.Active.String()})
		} else {
			d.tell(Happening{Kind: "standby lost", Network: d.name(network.Number), Address: label.Address.String(), Machine: label.Standby.String()})
		}
	}
	if tookOver && d.engine != nil {
		clock := monotonic()
		_ = d.engine.Holders.Put(key, engine.Holder{Machine: key32(label.Standby), Since: clock, Seen: clock})
		if is.owed != label.Made {
			is.owed = label.Made
			d.owe(key, label)
		}
	}
	d.mutex.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var err error
	if tookOver {
		// It says itself, to every worker, that the address is its. The label
		// says so too, and does not wait for a machine whose disk hangs.
		said := make(chan struct{})
		go func() {
			defer close(said)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			machine, device, err := d.machineAt(ctx, virtax.AddressOf(label.Standby))
			if err == nil {
				err = guest.Give(ctx, d.settings.API, machine, map[string][]netip.Addr{device: {label.Address}})
			}
			if err != nil {
				// They ask it themselves within seconds.
				d.log.Warn("the machine that took over could not be made to say so", "machine", label.Standby, "why", err)
			}
		}()
		select {
		case <-said:
		case <-time.After(standbySays):
		}
	}
	err = d.setStandby(network, label.InLabel(), &next)
	isLabelled := err == nil
	if err == nil && !tookOver && label.Standby.IsValid() {
		err = d.dismiss(ctx, label)
	}
	if errors.Is(err, errStandbyChanged) {
		err = nil
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	is.busy = false
	if isLabelled {
		is.ended = label.Made
	}
	// Not at once: what ended this one may still go on.
	is.next = time.Now().Add(standbyAgain)
	if err != nil {
		d.log.Warn("a pair's end could not be made known", "address", label.Address, "why", err)
	}
}

// dismiss removes a standby. When its worker has failed that takes until the
// worker is back, and the next standby is not to wait for it.
func (d *Daemon) dismiss(ctx context.Context, label policy.Standby) error {
	id, err := d.forker().FindTwin(ctx, label.Address, label.Standby)
	if err != nil || id == "" {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), dismissing)
		defer cancel()
		if err := d.forker().Dismiss(ctx, id); err != nil {
			d.log.Warn("a standby that is not needed any more could not be removed yet", "machine", id, "why", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(standbyAgain):
	}
	return nil
}

// dismissAll goes on with those that could not be removed.
func (d *Daemon) dismissAll(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(dismissing):
		}
		trying, cancel := context.WithTimeout(ctx, dismissing)
		count, err := 0, d.readPolicies(trying)
		if err == nil {
			forker := d.forker()
			forker.Stays = d.isNeeded
			count, err = forker.Recover(trying, fork.Dismissed(d.settings.Records))
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		if count > 0 {
			d.log.Info("removed standbys that were not needed any more", "count", count)
		}
		d.trouble("dismissed standbys", err)
	}
}

func key32(address netip.Addr) uint32 { return uint32(virtax.AddressOf(address)) }

// forgetFlows drops what is known of connections that are over.
func (d *Daemon) forgetFlows(state *virtax.State, now time.Time) {
	if now.Sub(d.flowsAt) < flowsEvery {
		return
	}
	d.flowsAt = now
	clock := monotonic()
	since := func(seen uint64) time.Duration { return time.Duration(clock - min(seen, clock)) }
	made := map[uint64]bool{}
	var key engine.MovingKey
	var pair engine.Pair
	for entries := d.engine.Pairs.Iterate(); entries.Next(&key, &pair); {
		made[pair.Made] = true
	}
	var of engine.FlowKey
	var flow engine.Flow
	var flows, skews []engine.FlowKey
	for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		if isOver(flow, made[flow.Made], since(flow.Seen)) {
			flows = append(flows, of)
		}
	}
	for _, of := range flows {
		// A packet may have made it a connection of the next pair meanwhile.
		if d.engine.Flows.Lookup(of, &flow) != nil || !isOver(flow, made[flow.Made], since(flow.Seen)) {
			continue
		}
		if made[flow.Made] {
			// Its machines' numbers end with it. Those of a pair that has ended stay.
			for _, side := range d.pairMachines(flow.Made) {
				with := of
				with.Machine = side
				_ = d.engine.Skews.Delete(with)
			}
		}
		_ = d.engine.Flows.Delete(of)
	}
	var skew engine.Skew
	for entries := d.engine.Skews.Iterate(); entries.Next(&of, &skew); {
		silent := since(skew.Seen)
		if silent > flowsSilent || (skew.Is&engine.SkewOver != 0 && silent > flowsOver) ||
			(silent > flowsOver && state.Nets[virtax.Address(of.Machine)].Kind != virtax.Here) {
			skews = append(skews, of)
		}
	}
	for _, of := range skews {
		if d.engine.Skews.Lookup(of, &skew) == nil && since(skew.Seen) > flowsOver {
			_ = d.engine.Skews.Delete(of)
		}
	}
	d.forgetTails()
}

// forgetTails drops what machines have said last, once nothing is compared with it.
func (d *Daemon) forgetTails() {
	needed := map[engine.FlowKey]bool{}
	var of engine.FlowKey
	var flow engine.Flow
	for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		for _, machine := range d.pairMachines(flow.Made) {
			of.Machine = machine
			needed[of] = true
		}
	}
	var whose uint32
	var skew engine.Skew
	var old []engine.FlowKey
	for entries := d.engine.Owed.Iterate(); entries.Next(&of, &whose); {
		if d.engine.Skews.Lookup(of, &skew) != nil {
			old = append(old, of)
			continue
		}
		of.Machine = whose
		needed[of] = true
	}
	for _, of := range old {
		_ = d.engine.Owed.Delete(of)
	}
	old = nil
	var tail engine.Tail
	for entries := d.engine.Tails.Iterate(); entries.Next(&of, &tail); {
		if !needed[of] {
			old = append(old, of)
		}
	}
	for _, of := range old {
		_ = d.engine.Tails.Delete(of)
	}
}

func (d *Daemon) pairMachines(made uint64) []uint32 {
	var key engine.MovingKey
	var pair engine.Pair
	for entries := d.engine.Pairs.Iterate(); entries.Next(&key, &pair); {
		if pair.Made == made {
			return pair.Machine[:]
		}
	}
	return nil
}

// StandbyStatus is an address that is to have a standby.
type StandbyStatus struct {
	Address string `json:"address"`
	Active  string `json:"active"`
	Standby string `json:"standby,omitempty"`
	Worker  string `json:"worker,omitempty"` // of the standby
	State   string `json:"state"`            // wanted, making, ready, or taking over
	Why     string `json:"why,omitempty"`    // there is none yet
	Referee bool   `json:"referee"`          // virtax's control settles who goes on when the workers lose each other
	Both    bool   `json:"both_may_answer"`  // nobody does, though they are on two workers
	// Connections are known on the standby's worker alone.
	Connections *int `json:"connections,omitempty"`
	Differing   *int `json:"differing,omitempty"`
	Behind      *int `json:"behind,omitempty"` // it has yet to say what the active one has said, and may say something else
}

// bothMayAnswer reports whether the two of a pair are on different workers and
// nobody would settle which of them goes on if those lost each other.
func bothMayAnswer(label policy.Standby, state *virtax.State) bool {
	net, known := state.Nets[virtax.AddressOf(label.Active)]
	if !known || label.Asks || !label.Standby.IsValid() {
		return false
	}
	worker := state.Config.Underlay
	if net.Kind == virtax.There {
		worker = net.Worker()
	}
	return worker != virtax.AddressOf(label.Worker)
}

func (d *Daemon) standbyStatus(network policy.Policy) []StandbyStatus {
	all := []StandbyStatus{}
	for _, label := range network.Standbys {
		is := StandbyStatus{Address: label.Address.String(), Active: label.Active.String(), State: "wanted"}
		if state := d.standbys[holding{network.Number, virtax.AddressOf(label.Address)}]; state != nil && label.Made == 0 {
			is.Why = strings.ReplaceAll(state.why, "\n", "; ")
		}
		if label.Made != 0 {
			is.State, is.Worker = "making", label.Worker.String()
		}
		if label.Standby.IsValid() {
			is.State, is.Standby, is.Referee = "ready", label.Standby.String(), label.Asks
			is.Both = d.state != nil && bothMayAnswer(label, d.state)
		}
		var pair engine.Pair
		key := engine.MovingKey{Network: network.Number, Address: uint32(virtax.AddressOf(label.Address))}
		if d.engine == nil || !label.Standby.IsValid() || d.engine.Pairs.Lookup(key, &pair) != nil {
			all = append(all, is)
			continue
		}
		if pair.Mode == engine.PairAlone || pair.Lost != 0 {
			is.State = "ending"
			if pair.Active == 1 {
				is.State = "taking over"
			}
		} else if state := d.standbys[holding{network.Number, virtax.AddressOf(label.Address)}]; state != nil && state.asking != "" {
			is.State, is.Why = "waiting", state.asking
		}
		if virtax.AddressOf(label.Worker) == d.state.Config.Underlay {
			open, differing, behind := 0, 0, 0
			clock := monotonic()
			var of engine.FlowKey
			var flow engine.Flow
			for entries := d.engine.Flows.Iterate(); entries.Next(&of, &flow); {
				if flow.Made != pair.Made || hasEnded(flow) {
					continue
				}
				if flow.Is&engine.FlowApart != 0 {
					differing++
				} else if isBehind(flow, clock) {
					behind++
				} else if flow.Side[0].Is&flow.Side[1].Is&engine.SideKnown != 0 {
					open++
				}
			}
			is.Connections, is.Differing, is.Behind = &open, &differing, &behind
			is.Worker = "this one"
		}
		all = append(all, is)
	}
	return all
}

// standbyEvent is what the programs say of a pair.
func (d *Daemon) standbyEvent(e event) {
	is := d.standbys[holding{e.network, e.address}]
	happening := Happening{Network: d.name(e.network), Address: e.address.String(), Machine: e.machine.String()}
	switch e.kind {
	case engine.Asks:
		if is == nil || is.busy || is.taking || is.label.Made == 0 {
			return
		}
		if network, known := d.policies[e.network]; known {
			is.busy = true
			go d.goOn(network, is.label, is, true)
		}
		return
	case engine.TookOver:
		happening.Kind, happening.Before = "took over", e.before.String()
	case engine.StandbyLost:
		happening.Kind = "standby lost"
	case engine.Apart:
		happening.Kind = "differs"
		d.lookNow()
		d.tell(happening)
		return
	}
	if is != nil {
		if is.told == is.made {
			return
		}
		is.told = is.made
	}
	d.tell(happening)
}
