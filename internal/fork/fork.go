// SPDX-License-Identifier: Apache-2.0

// Package fork copies a whole running network: every machine on it at one
// instant, on a network of its own, each still at the address the others know
// it by, so that what was connected inside the network stays connected.
package fork

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Sacura1/samewire/internal/guest"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

const warmName = "-warm-" // between a fork's name and a machine's, for a point that only warms

const made = "samewire.made" // on what a fork made beside its networks and machines

// Forker makes and removes forks.
type Forker struct {
	API     virtax.API
	Refresh func(context.Context) error // has the daemon read the labels now
	// Holding gives the moving addresses each machine holds, by the machine's address.
	Holding func(context.Context) (map[string][]netip.Addr, error)
	Say     func(format string, args ...any)
	Records string // the directory for the records of forks in the making
	// Stays reports of a machine that a record has removed whether it is not to be.
	Stays func(virtax.Machine) bool
}

// Options are how a fork is to be made.
type Options struct {
	Name   string
	Sealed bool // nothing leaves the fork
}

// Copied is one machine of a fork.
type Copied struct {
	Of      string   `json:"of"`
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Kept    []string `json:"kept"`
}

// Result is a fork that was made.
type Result struct {
	Network  string   `json:"network"`
	Name     string   `json:"name"`
	Machines []Copied `json:"machines"`
	HeldFor  float64  `json:"heldStillSeconds"`
	Took     float64  `json:"tookSeconds"`
}

type point struct {
	ID     string `json:"id"`
	Ready  bool   `json:"ready"`
	Failed any    `json:"failed"`
	Disks  []struct {
		Name string `json:"name"`
		Disk string `json:"disk"`
	} `json:"disks"`
}

type one struct {
	machine virtax.Machine
	paused  bool // by this fork
	warm    string
	point   point
	disks   map[string]string
	copy    virtax.Machine
	kept    map[string]netip.Addr
	held    map[string][]netip.Addr // moving addresses, by device
	still   func(context.Context)   // called while it is held, once its point is taken
}

// all runs `do` for each at the same time, and gives every failure.
func all[T any](each []T, do func(T) error) error {
	failures := make([]error, len(each))
	var group sync.WaitGroup
	for i, item := range each {
		group.Go(func() { failures[i] = do(item) })
	}
	group.Wait()
	return errors.Join(failures...)
}

// Make forks a network.
func (f Forker) Make(ctx context.Context, network virtax.Network, options Options) (result Result, err error) {
	began := time.Now()
	machines, err := f.API.Machines(ctx)
	if err != nil {
		return result, err
	}
	ready := map[string]bool{}
	standbys, _ := policy.ParseStandbys(network.Labels[policy.Standbys])
	for _, is := range standbys {
		ready[is.Standby.String()] = is.Standby.IsValid()
	}
	var forked []*one
	for _, machine := range machines {
		on := machine.On(network.ID)
		if len(on) == 0 || ready[on[0].Address] {
			continue // or the standby of one that is copied
		}
		if machine.Phase != "running" && machine.Phase != "paused" {
			f.Say("%s is %s and stays out of the fork", machine.Name, machine.Phase)
			continue
		}
		forked = append(forked, &one{machine: machine, disks: map[string]string{}, kept: map[string]netip.Addr{}, held: map[string][]netip.Addr{}})
	}
	if len(forked) == 0 {
		return result, fmt.Errorf("no machine of %s runs: there is nothing to fork", network.Name)
	}
	if options.Name == "" {
		options.Name = network.Name + "-fork"
	}
	if err := f.nameIsFree(ctx, options.Name); err != nil {
		return result, err
	}
	written, err := newRecord(f.Records)
	if err != nil {
		return result, fmt.Errorf("writing down what the fork does: %w", err)
	}
	held := map[string]bool{}
	defer func() {
		// A machine that could not be let go stays recorded, for the daemon.
		if len(held) == 0 {
			written.done()
		} else {
			_ = written.file.Close()
		}
	}()
	undo := &undoing{written: written}
	defer func() {
		if err != nil {
			f.Say("the fork was not made: removing what was")
			f.takeAllBack(ctx, undo, options.Name, forked)
		}
		for _, each := range forked {
			if each.paused {
				held[each.machine.ID] = true
			}
		}
	}()
	defer func() { f.dropWarm(ctx, forked) }()
	if err := written.note("name", options.Name); err != nil {
		return result, err
	}

	if err := f.warm(ctx, forked, options.Name, written); err != nil {
		return result, err
	}
	still, err := f.capture(ctx, forked, options.Name, undo)
	if err != nil {
		return result, err
	}
	result.HeldFor = still.Seconds()
	f.Say("captured %d machines at one instant, held still for %s", len(forked), still.Round(time.Millisecond))

	if err := all(forked, func(each *one) error { return f.copyDisks(ctx, each, options.Name, undo) }); err != nil {
		return result, err
	}

	networks, err := f.makeNetworks(ctx, network, forked, options, undo)
	if err != nil {
		return result, err
	}
	if err := all(forked, func(each *one) error { return f.start(ctx, each, networks, options, undo) }); err != nil {
		return result, err
	}
	// The points have done their work: what was made of them keeps what it needs.
	defer func() {
		_ = all(forked, func(each *one) error {
			_, err := f.API.Run(ctx, nil, "point", "remove", each.point.ID)
			return err
		})
	}()
	if err := f.Refresh(ctx); err != nil {
		return result, fmt.Errorf("the daemon could not read the fork's labels: %w", err)
	}
	err = all(forked, func(each *one) error {
		addresses := map[string][]netip.Addr{}
		for device, kept := range each.kept {
			addresses[device] = append([]netip.Addr{kept}, each.held[device]...)
		}
		err := guest.Give(ctx, f.API, each.copy, addresses)
		if errors.Is(err, guest.ErrOwnSystem) {
			f.Say("%s boots its own system, which only sees its new address: programs in it that were connected connect again", each.copy.Name)
			return nil
		}
		return err
	})
	if err != nil {
		return result, err
	}

	result.Network, result.Name = networks[network.ID], options.Name
	for _, each := range forked {
		copied := Copied{Of: each.machine.ID, ID: each.copy.ID, Name: each.copy.Name, Kept: []string{}}
		if on := each.copy.On(result.Network); len(on) > 0 {
			copied.Address = on[0].Address
		}
		if each.copy.Shape.Kind == "oci" {
			for _, device := range slices.Sorted(maps.Keys(each.kept)) {
				copied.Kept = append(copied.Kept, each.kept[device].String())
				for _, held := range each.held[device] {
					copied.Kept = append(copied.Kept, held.String())
				}
			}
		}
		result.Machines = append(result.Machines, copied)
	}
	result.Took = time.Since(began).Seconds()
	return result, nil
}

// warm takes a point of every machine while it runs, for no use but this: its
// memory is then in the pool, and the point that counts, for which all of them
// are held still, has only what was written since to bring there.
func (f Forker) warm(ctx context.Context, forked []*one, name string, written *record) error {
	return all(forked, func(each *one) error {
		var first point
		if err := f.API.Ask(ctx, &first, "machine", "capture", each.machine.ID, "--name", name+warmName+each.machine.Name); err != nil {
			return err
		}
		each.warm = first.ID
		if err := written.note("point", first.ID); err != nil {
			return err
		}
		_, err := f.API.Run(ctx, nil, "point", "wait", first.ID)
		return err
	})
}

func (f Forker) dropWarm(ctx context.Context, forked []*one) {
	_ = all(forked, func(each *one) error {
		if each.warm == "" {
			return nil
		}
		_, err := f.API.Run(context.WithoutCancel(ctx), nil, "point", "remove", each.warm)
		return err
	})
}

// capture takes a point of every machine while all of them are held still.
func (f Forker) capture(ctx context.Context, forked []*one, name string, undo *undoing) (time.Duration, error) {
	// Held still machines are let go whatever comes.
	resume := func() error {
		return all(forked, func(each *one) error {
			if !each.paused {
				return nil
			}
			_, err := f.API.Run(context.WithoutCancel(ctx), nil, "machine", "resume", each.machine.ID, "--wait")
			if err == nil {
				each.paused = false
				_ = undo.written.note("letGo", each.machine.ID)
			}
			return err
		})
	}
	began := time.Now()
	failed := all(forked, func(each *one) error {
		if each.machine.Phase == "paused" {
			return nil
		}
		// Written down before it is done: there is no moment at which a
		// machine is held and nobody knows.
		if err := undo.written.note("holding", each.machine.ID); err != nil {
			return err
		}
		each.paused = true
		_, err := f.API.Run(ctx, nil, "machine", "pause", each.machine.ID, "--wait")
		return err
	})
	if failed == nil {
		// Read while nothing can move: a machine started from a point has none
		// of the addresses its programs gave it, and those programs, which go
		// on where they were, do not add them again.
		failed = f.readHeld(ctx, forked)
	}
	if failed == nil {
		failed = all(forked, func(each *one) error {
			err := f.API.Ask(ctx, &each.point, "machine", "capture", each.machine.ID, "--name", name+"-"+each.machine.Name)
			if err == nil {
				undo.add("point", each.point.ID)
			}
			return err
		})
	}
	if failed == nil {
		failed = all(forked, func(each *one) error { return f.taken(ctx, each) })
	}
	if failed == nil {
		for _, each := range forked {
			if each.still != nil {
				each.still(ctx)
			}
		}
	}
	if err := errors.Join(failed, resume()); err != nil {
		return 0, err
	}
	return time.Since(began), nil
}

func (f Forker) readHeld(ctx context.Context, forked []*one) error {
	holding, err := f.Holding(ctx)
	if err != nil {
		return fmt.Errorf("asking who holds the moving addresses: %w", err)
	}
	for _, each := range forked {
		for _, device := range each.machine.Shape.Devices {
			if held := holding[device.Address]; device.Kind == "net" && len(held) > 0 {
				each.held[device.Name] = held
			}
		}
	}
	return nil
}

// taken waits until the machine's point is taken, and not only asked for: a
// machine let go before that would go on past the instant of the others.
func (f Forker) taken(ctx context.Context, each *one) error {
	for deadline := time.Now().Add(time.Minute); ; {
		var machine struct {
			Waiting any `json:"waiting"`
		}
		if err := f.API.Ask(ctx, &each.point, "point", "get", each.point.ID); err != nil {
			return err
		}
		if each.point.Failed != nil {
			return fmt.Errorf("the point of %s failed: %v", each.machine.Name, each.point.Failed)
		}
		if each.point.Ready {
			return nil
		}
		if err := f.API.Ask(ctx, &machine, "machine", "get", each.machine.ID); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the point of %s was not taken within a minute: %v", each.machine.Name, machine.Waiting)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f Forker) copyDisks(ctx context.Context, each *one, name string, undo *undoing) error {
	for _, disk := range each.point.Disks {
		var copied struct{ ID string }
		err := f.API.Ask(ctx, &copied, "disk", "copy", disk.Disk, "--name", name+"-"+each.machine.Name+"-"+disk.Name, "--label", made+"="+name)
		if err != nil {
			return err
		}
		undo.add("disk", copied.ID)
		each.disks[disk.Name] = copied.ID
		if _, err := f.API.Run(ctx, nil, "disk", "wait", copied.ID); err != nil {
			return err
		}
	}
	return nil
}

// makeNetworks makes the fork's network, and one for each other network its
// machines are on: a fork shares no network with what it was made of.
func (f Forker) makeNetworks(ctx context.Context, main virtax.Network, forked []*one, options Options, undo *undoing) (map[string]string, error) {
	known, err := f.API.Networks(ctx)
	if err != nil {
		return nil, err
	}
	of := map[string]string{}
	for _, each := range forked {
		for _, device := range each.machine.Shape.Devices {
			if device.Kind != "net" || of[device.Network] != "" {
				continue
			}
			at := slices.IndexFunc(known, func(is virtax.Network) bool { return is.ID == device.Network })
			if at < 0 {
				return nil, fmt.Errorf("%s is on %s, which the cluster does not list", each.machine.Name, device.Network)
			}
			before := known[at]
			name := options.Name
			if before.ID != main.ID {
				name += "-" + before.Name
			}
			args := []string{"network", "create", "--name", name, "--label", policy.ForkOf + "=" + before.ID, "--label", policy.Switch + "=on"}
			for _, label := range []string{policy.Moving, policy.Limit} {
				if value := before.Labels[label]; value != "" {
					args = append(args, "--label", label+"="+value)
				}
			}
			var network virtax.Network
			if err := f.API.Ask(ctx, &network, args...); err != nil {
				return nil, err
			}
			undo.add("network", network.ID)
			of[before.ID] = network.ID
		}
	}
	return of, nil
}

func (f Forker) start(ctx context.Context, each *one, networks map[string]string, options Options, undo *undoing) error {
	name := options.Name + "-" + each.machine.Name
	args := []string{"machine", "create", each.disks["boot"], "--point", each.point.ID, "--name", name, "--wait"}
	args = append(args, each.blocks()...)
	var kept []string
	for _, device := range each.machine.Shape.Devices {
		if device.Kind != "net" {
			continue
		}
		args = append(args, "--net", device.Name+"="+networks[device.Network])
		for _, known := range device.Names {
			args = append(args, "--known-as", device.Name+"="+known)
		}
		if options.Sealed {
			args = append(args, "--egress", device.Name+"=none")
		}
		if address, err := netip.ParseAddr(device.Address); err == nil {
			// A fork of a fork: its peers know the machine by the first address.
			if first, is := policy.ParseKept(each.machine.Labels[policy.Kept])[device.Name]; is {
				address = first
			}
			each.kept[device.Name] = address
			kept = append(kept, device.Name+"="+address.String())
		}
	}
	labels := maps.Clone(each.machine.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	labels[policy.Kept] = strings.Join(kept, ",")
	labels[made] = options.Name
	delete(labels, policy.StandbyOf)
	for _, label := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--label", label+"="+labels[label])
	}
	if err := f.API.Ask(ctx, &each.copy, args...); err != nil {
		return err
	}
	undo.add("machine", each.copy.ID)
	return nil
}

// Remove removes a fork: its machines with their disks, and its networks.
func (f Forker) Remove(ctx context.Context, network virtax.Network) (int, error) {
	if network.Labels[policy.ForkOf] == "" {
		return 0, fmt.Errorf("%s is not a fork, and samewire removes nothing it did not make", network.Name)
	}
	machines, err := f.API.Machines(ctx)
	if err != nil {
		return 0, err
	}
	on := slices.DeleteFunc(slices.Clone(machines), func(is virtax.Machine) bool { return len(is.On(network.ID)) == 0 })
	networks := map[string]bool{network.ID: true}
	for _, machine := range on {
		if machine.Labels[made] == "" {
			return 0, fmt.Errorf("%s is on %s and was not made by the fork: take it off first", machine.Name, network.Name)
		}
		for _, device := range machine.Shape.Devices {
			if device.Kind == "net" {
				networks[device.Network] = true
			}
		}
	}
	err = all(on, func(machine virtax.Machine) error { return f.removeMachine(ctx, machine.ID, machine.Phase, false) })
	if err != nil {
		return 0, err
	}
	known, err := f.API.Networks(ctx)
	if err != nil {
		return 0, err
	}
	for _, each := range known {
		if networks[each.ID] && each.Labels[policy.ForkOf] != "" {
			if _, err := f.API.Run(ctx, nil, "network", "remove", each.ID); err != nil {
				return 0, err
			}
		}
	}
	return len(on), nil
}

// removeMachine removes a machine with its disks. At once is for one that is a
// copy no one has used: what runs in it is not asked to end, and to tell others.
func (f Forker) removeMachine(ctx context.Context, id, phase string, atOnce bool) error {
	if phase != "stopped" && phase != "hibernated" {
		if phase == "paused" {
			if _, err := f.API.Run(ctx, nil, "machine", "resume", id, "--wait"); err != nil {
				return err
			}
		}
		args := []string{"machine", "stop", id, "--wait"}
		if atOnce {
			args = append(args, "--force")
		}
		if _, err := f.API.Run(ctx, nil, args...); err != nil {
			return err
		}
	}
	_, err := f.API.Run(ctx, nil, "machine", "remove", id, "--disks", "all")
	return err
}

// undoing is what was made, for when the rest cannot be.
type undoing struct {
	mutex   sync.Mutex
	made    map[string][]string
	written *record
}

func (u *undoing) add(kind, id string) {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	if u.made == nil {
		u.made = map[string][]string{}
	}
	u.made[kind] = append(u.made[kind], id)
	_ = u.written.note(kind, id)
}

func (u *undoing) all(ctx context.Context, f Forker) {
	_ = all(u.made["machine"], func(id string) error { return f.removeMachine(ctx, id, "", true) })
	for _, kind := range []string{"disk", "network", "point"} {
		for _, id := range u.made[kind] {
			_, err := f.API.Run(ctx, nil, kind, "remove", id)
			// A machine's disks have gone with it, and a point may have.
			if err != nil && kind == "network" {
				f.Say("left behind: %s %s (%v)", kind, id, err)
			}
		}
	}
}
