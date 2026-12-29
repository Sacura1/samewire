// SPDX-License-Identifier: Apache-2.0

package fork

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/Sacura1/samewire/internal/guest"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Twin is the copy of one machine that is to stand by for an address of it.
type Twin struct {
	Of      virtax.Machine
	Device  string // that has the address
	Address netip.Addr
	On      string // the worker's name
	// Before is called before the machine is captured, and After once the
	// copy runs and has the address.
	Before func(context.Context) error
	// Still is called while the machine is held, when the copy that is made
	// next is the same as it.
	Still func(ctx context.Context, hostname string)
	After func(context.Context, virtax.Machine) error
}

var numbered = regexp.MustCompile(`-standby(-[0-9]+)?$`)

// twinName is a name no machine has or was made under.
func twinName(of string, machines []virtax.Machine) string {
	base := numbered.ReplaceAllString(of, "") + "-standby"
	for name, n := base, 2; ; n++ {
		if !slices.ContainsFunc(machines, func(is virtax.Machine) bool { return is.Name == name || is.Labels[made] == name }) {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, n)
	}
}

// MakeTwin copies a running machine onto the same networks. It gives for how
// long the machine was held still.
func (f Forker) MakeTwin(ctx context.Context, twin Twin) (copied virtax.Machine, still time.Duration, err error) {
	if twin.Of.Shape.Kind != "oci" {
		return copied, 0, guest.ErrOwnSystem
	}
	if twin.Of.Phase != "running" {
		return copied, 0, fmt.Errorf("%s is %s", twin.Of.Name, twin.Of.Phase)
	}
	machines, err := f.API.Machines(ctx)
	if err != nil {
		return copied, 0, err
	}
	name := twinName(twin.Of.Name, machines)
	written, err := newRecord(f.Records)
	if err != nil {
		return copied, 0, err
	}
	each := &one{machine: twin.Of, disks: map[string]string{}, kept: map[string]netip.Addr{}, held: map[string][]netip.Addr{}}
	only := []*one{each}
	undo := &undoing{written: written}
	defer func() {
		f.dropWarm(ctx, only)
		if err != nil {
			f.takeAllBack(ctx, undo, name, only)
		}
		if each.paused {
			_ = written.file.Close() // the daemon lets it go
		} else {
			written.done()
		}
	}()
	if err := written.note("name", name); err != nil {
		return copied, 0, err
	}
	// Before the first point: what is written to a disk after one takes up room
	// of its own in the pool, for as long as a copy of it is there.
	hostname, err := guest.Keep(ctx, f.API, twin.Of, name, twin.Device, twin.Address)
	if err != nil {
		return copied, 0, err
	}
	if twin.Still != nil {
		each.still = func(ctx context.Context) { twin.Still(ctx, hostname) }
	}
	if err := f.warm(ctx, only, name, written); err != nil {
		return copied, 0, err
	}
	if err := twin.Before(ctx); err != nil {
		return copied, 0, err
	}
	if still, err = f.capture(ctx, only, name, undo); err != nil {
		return copied, 0, err
	}
	if err := f.copyDisks(ctx, each, name, undo); err != nil {
		return copied, still, err
	}
	args := []string{"machine", "create", each.disks["boot"], "--point", each.point.ID, "--name", name, "--on", twin.On, "--wait"}
	args = append(args, each.blocks()...)
	for _, device := range twin.Of.Shape.Devices {
		if device.Kind == "net" {
			args = append(args, "--net", device.Name+"="+device.Network)
		}
	}
	labels := maps.Clone(twin.Of.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	delete(labels, policy.Kept)
	labels[made], labels[policy.StandbyOf] = name, twin.Address.String()
	for _, label := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--label", label+"="+labels[label])
	}
	if err := f.API.Ask(ctx, &each.copy, args...); err != nil {
		return copied, still, err
	}
	undo.add("machine", each.copy.ID)
	if err := guest.Become(ctx, f.API, each.copy, hostname, twin.Device, twin.Address); err != nil {
		return copied, still, err
	}
	if err := twin.After(ctx, each.copy); err != nil {
		return copied, still, err
	}
	if _, err := f.API.Run(ctx, nil, "point", "remove", each.point.ID); err != nil {
		f.Say("left behind: point %s (%v)", each.point.ID, err)
	}
	return each.copy, still, nil
}

// blocks are the arguments for the disks beside the boot disk.
func (o *one) blocks() (args []string) {
	for _, device := range o.machine.Shape.Devices {
		if device.Kind == "block" && device.Name != "boot" {
			block := device.Name + "=" + o.disks[device.Name]
			if device.Path != "" {
				block += ":" + device.Path
			}
			args = append(args, "--block", block)
		}
	}
	return args
}

// ErrNotOurs says that a machine is not a standby Samewire made.
var ErrNotOurs = errors.New("samewire did not make it as a standby, and removes nothing it did not make")

// FindTwin gives the id of a standby that Samewire made and that has this
// address of its own now, and nothing when there is none.
func (f Forker) FindTwin(ctx context.Context, address, own netip.Addr) (string, error) {
	machines, err := f.API.Machines(ctx)
	if err != nil {
		return "", err
	}
	for _, is := range machines {
		for _, device := range is.Shape.Devices {
			if device.Kind != "net" || device.Address != own.String() {
				continue
			}
			if is.Labels[policy.StandbyOf] != address.String() {
				return "", fmt.Errorf("%s: %w", is.Name, ErrNotOurs)
			}
			return is.ID, nil
		}
	}
	return "", nil
}

// Dismissed is where the standbys are written down that are to be removed.
func Dismissed(records string) string { return filepath.Join(records, "dismissed") }

// Doubt writes a standby down as one to be removed, until it is known to be
// whole again: were the daemon to end meanwhile, it would be.
func (f Forker) Doubt(id string) (whole func(), err error) {
	written, err := newRecord(Dismissed(f.Records))
	if err != nil {
		return nil, err
	}
	if err := written.note("machine", id); err != nil {
		written.done()
		return nil, err
	}
	return written.done, nil
}

// Dismiss removes a standby that is not needed any more, with its disks. It goes
// by the id, as another machine may have been given the address since. When it
// fails, as it does while the standby's worker does, the daemon tries again.
func (f Forker) Dismiss(ctx context.Context, id string) error {
	written, err := newRecord(Dismissed(f.Records))
	if err != nil {
		return err
	}
	if err := written.note("machine", id); err != nil {
		written.done()
		return err
	}
	machines, err := f.API.Machines(ctx)
	if err == nil {
		at := slices.IndexFunc(machines, func(is virtax.Machine) bool { return is.ID == id })
		if at >= 0 {
			err = f.removeMachine(ctx, id, machines[at].Phase, true)
		}
	}
	if err != nil {
		_ = written.file.Close() // whoever finds it unlocked goes on with it
		return err
	}
	written.done()
	return nil
}
