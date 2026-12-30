// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Workers that lose each other may both live, and each has a machine with the
// address. Neither can tell this from the other's death, so neither goes on
// before virtax's control has settled that it, and only it, may.
//
// Virtax writes labels without a condition, so that of two who write the same
// one both could think that it was theirs. Each therefore marks its own
// machine first and looks for the other's mark after that: whichever comes
// second sees the first one's. When both are there, the standby's side goes
// on, and the active one's takes its mark back.
//
// The active one's side speaks only once the label names it alone. When its
// mark is there and the label does not change for longer than that can take, it
// has failed in between: whatever it tries after the standby's mark, it loses.
const (
	refereeLasts = 25 * time.Second // more than the label's change may take
	refereeWait  = 3 * time.Second  // for one answer
	refereeAgain = 500 * time.Millisecond
	hearsKeeper  = 600 * time.Millisecond // only so long does the active machine's worker say that it is there
	otherSilent  = 250 * time.Millisecond // as in the programs
)

var errOther = errors.New("the other one of the two goes on")

func silentFor(heard uint64) time.Duration {
	clock := monotonic()
	return time.Duration(clock - min(heard, clock))
}

// hasReferee reports whether virtax's control can settle which of two workers
// goes on: it can when it runs on neither. Otherwise the death of that worker
// would be the end of both, and the other one is to go on by itself.
func hasReferee(ctx context.Context, api virtax.API, workers ...string) bool {
	if api.Get("SAMEWIRE_REFEREE") == "off" {
		return false
	}
	own := map[string]bool{}
	if all, err := net.InterfaceAddrs(); err == nil {
		for _, is := range all {
			if at, err := netip.ParsePrefix(is.String()); err == nil {
				own[at.Addr().Unmap().String()] = true
			}
		}
	}
	total, there := 0, map[string]int{}
	for _, each := range strings.Split(api.Get("VIRTAX_API"), ",") {
		host := hostOf(each)
		if host == "" {
			continue
		}
		total++
		all, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return false
		}
		for _, worker := range workers {
			if slices.ContainsFunc(all, func(at string) bool {
				is, err := netip.ParseAddr(at)
				return at == worker || err != nil || is.IsLoopback() || (own[at] && own[worker])
			}) {
				there[worker]++
			}
		}
	}
	for _, worker := range workers {
		if 2*(total-there[worker]) <= total {
			return false
		}
	}
	return total > 0
}

// hostOf is the host of an address such as https://10.0.0.1:7400 or 10.0.0.1.
func hostOf(text string) string {
	text = strings.TrimSpace(text)
	if _, rest, found := strings.Cut(text, "://"); found {
		text = rest
	}
	text, _, _ = strings.Cut(text, "/")
	if host, _, err := net.SplitHostPort(text); err == nil {
		return host
	}
	return strings.Trim(text, "[]")
}

// settle has virtax's control settle that `mine` goes on with the address, and
// not `other`. That has happened when it returns nothing.
func (d *Daemon) settle(ctx context.Context, network policy.Policy, label policy.Standby, is *standbyState, mine, other netip.Addr) error {
	name, mark := policy.Speaks(label.Address), policy.Mark(label.Made)
	own, found, err := d.machineWith(ctx, mine)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("virtax knows no machine %s", mine)
	}
	if own.Labels[name] != mark {
		d.mutex.Lock()
		is.marked, is.since = label.Made, time.Time{}
		d.mutex.Unlock()
		if err := d.settings.API.LabelMachine(ctx, own, name, mark); err != nil {
			return err
		}
	}
	d.mutex.Lock()
	if is.since.IsZero() {
		is.since = time.Now()
	}
	since := is.since
	d.mutex.Unlock()
	they, found, err := d.machineWith(ctx, other)
	if err != nil {
		return err
	}
	if found && they.Labels[name] == mark {
		if mine == label.Active {
			if err := d.takeBack(ctx, label, is, mine); err != nil {
				return err
			}
			return errOther
		}
		if time.Since(since) < refereeLasts {
			return errOther
		}
	}
	// It may have been settled, and have ended, before this one asked.
	now, err := d.settings.API.Network(ctx, network.ID)
	if err != nil {
		return err
	}
	if all, err := policy.ParseStandbys(now.Labels[policy.Standbys]); err != nil {
		return err
	} else if !slices.Contains(all, label.InLabel()) {
		return errStandbyChanged
	}
	return nil
}

// machineWith is the machine that has an address of its own, when there is one.
func (d *Daemon) machineWith(ctx context.Context, own netip.Addr) (is virtax.Machine, found bool, err error) {
	machines, err := d.settings.API.Machines(ctx)
	if err != nil {
		return is, false, err
	}
	for _, is := range machines {
		for _, device := range is.Shape.Devices {
			if device.Address == own.String() {
				return is, true, nil
			}
		}
	}
	return is, false, nil
}

func (d *Daemon) takeBack(ctx context.Context, label policy.Standby, is *standbyState, mine netip.Addr) error {
	own, found, err := d.machineWith(ctx, mine)
	if err != nil {
		return err
	}
	if name := policy.Speaks(label.Address); found && own.Labels[name] != "" {
		if err := d.settings.API.LabelMachine(ctx, own, name, ""); err != nil {
			return err
		}
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	if is.marked == label.Made {
		is.marked, is.since = 0, time.Time{}
	}
	return nil
}

// unmark takes this side's mark back when the workers hear each other again
// and nothing was settled. Left there, it would stand in the other's way later.
func (d *Daemon) unmark(label policy.Standby, is *standbyState, mine netip.Addr, now time.Time) {
	if !label.Asks || is.marked != label.Made || is.taking || now.Before(is.next) {
		return
	}
	is.taking = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), refereeWait)
		defer cancel()
		err := d.takeBack(ctx, label, is, mine)
		d.mutex.Lock()
		defer d.mutex.Unlock()
		if is.taking = false; err != nil {
			is.next = time.Now().Add(refereeAgain)
		}
	}()
}

// goOn has one side of a pair go on alone, if it may: the standby's, which
// takes over, or the active machine's.
func (d *Daemon) goOn(network policy.Policy, label policy.Standby, is *standbyState, takesOver bool) {
	ctx, cancel := context.WithTimeout(context.Background(), refereeWait)
	defer cancel()
	mine, other := label.Active, label.Standby
	if takesOver {
		mine, other = other, mine
	}
	began := time.Now()
	err := d.settle(ctx, network, label, is, mine, other)
	if err == nil {
		d.log.Info("the two workers do not hear each other, and this side goes on", "address", label.Address, "machine", mine, "settledIn", time.Since(began).Round(time.Millisecond))
	}
	if err == nil && takesOver && label.Before != 0 {
		err = d.standIn(network, label)
	} else if err == nil && takesOver {
		key := engine.MovingKey{Network: network.Number, Address: uint32(virtax.AddressOf(label.Address))}
		d.mutex.Lock()
		var pair engine.Pair
		if d.engine != nil && d.engine.Pairs.Lookup(key, &pair) == nil && pair.Made == label.Made {
			pair.Active, pair.Mode = 1, engine.PairAlone
			err = d.engine.Pairs.Update(key, pair, ebpf.UpdateExist)
		}
		d.mutex.Unlock()
	}
	if err == nil {
		d.mutex.Lock()
		is.asking = ""
		d.mutex.Unlock()
		d.endPair(network, label, is, takesOver)
		return
	}
	d.mutex.Lock()
	why := "virtax's control does not answer, and only it can tell which side is to go on"
	if errors.Is(err, errOther) || errors.Is(err, errStandbyChanged) {
		why = "the other side goes on"
	}
	if is.asking != why {
		d.log.Warn("the two workers do not hear each other, and this side is silent", "address", label.Address, "machine", mine, "why", why, "answer", err)
	}
	is.asking = why
	is.busy, is.next = false, time.Now().Add(refereeAgain)
	d.mutex.Unlock()
	reading, stop := context.WithTimeout(context.Background(), refereeWait)
	defer stop()
	_ = d.readPolicies(reading)
}
