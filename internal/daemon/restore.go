// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/guest"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Virtax sets a machine's network anew when it has moved to another worker,
// was woken or was started from a point, and takes away every address but its
// own. The programs in it were not asked and do not know. A machine on a wire
// would still have them, so they are given back: those a moved machine holds,
// those a hibernated one held if nobody has them now, and those a forked one
// had where it was forked.
const (
	restoreFor   = 12 * time.Second // after it came
	restoreTries = 6
	answersIn    = 1500 * time.Millisecond // asked twice a second
)

// arrived notes what a machine that has just come here is to have.
func (d *Daemon) arrived(is *tapState, before *virtax.State) {
	is.wants = map[virtax.Address]bool{}
	for _, address := range d.asleep[is.machine] {
		is.wants[address] = true
		is.bare = true
	}
	delete(d.asleep, is.machine)
	if before == nil || before.Nets[is.machine].Kind != virtax.There {
		return
	}
	is.bare = true
	var key engine.MovingKey
	var holder engine.Holder
	for entries := d.engine.Holders.Iterate(); entries.Next(&key, &holder); {
		if key.Network == is.network && holder.Machine == uint32(is.machine) {
			is.wants[virtax.Address(key.Address)] = true
		}
	}
}

// restore gives machines that came lately what they are to have and do not answer for.
func (d *Daemon) restore(now time.Time) {
	clock := monotonic()
	for tap, is := range d.taps {
		age := now.Sub(is.since)
		if age > restoreFor || is.restoring || is.tries == restoreTries || now.Sub(is.restored) < answersIn {
			continue
		}
		// One that starts may have them all: it is asked first.
		if !is.bare && age < answersIn {
			continue
		}
		var lacks []netip.Addr
		look := func(address virtax.Address, own bool) {
			var holder engine.Holder
			err := d.engine.Holders.Lookup(engine.MovingKey{Network: is.network, Address: uint32(address)}, &holder)
			switch {
			case err == nil && holder.Machine != uint32(is.machine) && !own:
				// Somebody has taken it over: it is theirs.
				delete(is.wants, address)
			case err == nil && holder.Machine == uint32(is.machine) && is.tries > 0 && time.Duration(clock-min(holder.Seen, clock)) < answersIn,
				err == nil && holder.Machine == uint32(is.machine) && !is.bare && time.Duration(clock-min(holder.Seen, clock)) < answersIn:
			default:
				lacks = append(lacks, address.Addr())
			}
		}
		for address := range is.wants {
			if d.permits(is.network, address, is.machine) {
				look(address, false)
			}
		}
		for address, only := range d.policies[is.network].Kept {
			if only == is.machine {
				look(virtax.AddressOf(address), true)
			}
		}
		if len(lacks) > 0 {
			is.restoring = true
			is.tries++
			go d.give(tap, is, lacks)
		}
	}
}

func (d *Daemon) give(tap uint32, is *tapState, addresses []netip.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	machine, device, err := d.machineAt(ctx, is.machine)
	if err == nil {
		err = guest.Give(ctx, d.settings.API, machine, map[string][]netip.Addr{device: addresses})
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	is.restoring, is.restored = false, time.Now()
	if d.taps[tap] != is {
		return
	}
	if errors.Is(err, guest.ErrOwnSystem) {
		is.tries = restoreTries
	}
	if err != nil {
		d.log.Warn("cannot give a machine its addresses back", "machine", is.machine, "addresses", addresses, "try", is.tries, "why", err)
		return
	}
	if is.tries == 1 {
		for _, address := range addresses {
			d.tell(Happening{Kind: "restored", Network: d.name(is.network), Address: address.String(), Machine: is.machine.String()})
		}
	}
}

// machineAt finds the machine that has an address, and which of its devices has it.
func (d *Daemon) machineAt(ctx context.Context, address virtax.Address) (virtax.Machine, string, error) {
	machines, err := d.settings.API.Machines(ctx)
	if err != nil {
		return virtax.Machine{}, "", err
	}
	for _, machine := range machines {
		for _, device := range machine.Shape.Devices {
			if device.Address == address.String() {
				return machine, device.Name, nil
			}
		}
	}
	return virtax.Machine{}, "", fmt.Errorf("no machine has the address %s", address)
}

// remember keeps what machines held that are gone because they hibernate. One
// that was stopped starts anew, and its programs set their addresses.
func (d *Daemon) remember(left map[virtax.Address][]virtax.Address) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for machine, held := range left {
		is, _, err := d.machineAt(ctx, machine)
		if err != nil || !strings.HasPrefix(is.Phase, "hibernat") {
			continue
		}
		d.mutex.Lock()
		d.asleep[machine] = held
		d.mutex.Unlock()
	}
}
