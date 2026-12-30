// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Several standbys here may be updated at a time, and two networks may use the
// same address. Virtax is asked once for each.
func TestStandbysUpdatedAtATime(t *testing.T) {
	directory := t.TempDir()
	vx := filepath.Join(directory, "vx")
	script := `#!/bin/sh
echo >> "` + directory + `/asked"
echo '{"machines":[
{"id":"mch_a","labels":{"samewire.standby-of":"10.9.0.1"},"shape":{"devices":[{"kind":"net","network":"net_a"}]}},
{"id":"mch_b","labels":{"samewire.standby-of":"10.9.0.1"},"shape":{"devices":[{"kind":"net","network":"net_b"}]}},
{"id":"mch_c","labels":{"samewire.standby-of":"10.9.0.1"},"shape":{"devices":[{"kind":"net","network":"net_c"}]}},
{"id":"mch_d","shape":{"devices":[{"kind":"net","network":"net_a"}]}}]}'
`
	if err := os.WriteFile(vx, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	worker, address := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.9.0.1")
	label := policy.Standby{Address: address, Worker: worker, Made: 2, Before: 1}
	d := &Daemon{
		settings: Settings{API: virtax.API{Path: vx}}, log: slog.New(slog.DiscardHandler),
		state: &virtax.State{Config: virtax.Config{Underlay: virtax.AddressOf(worker)}},
		policies: map[uint64]policy.Policy{
			1: {ID: "net_a", Standbys: []policy.Standby{label}},
			2: {ID: "net_b", Standbys: []policy.Standby{label}},
		},
	}
	for _, id := range []string{"mch_a", "mch_b", "mch_a", "mch_b"} {
		machine, is := d.standbyHere(context.Background(), id)
		if !is || machine.ID != id {
			t.Fatalf("%s is not known as a standby: %+v", id, machine)
		}
		for number, network := range d.policies {
			if of := isStandbyOf(machine, network, label); of != ((id == "mch_a") == (number == 1)) {
				t.Errorf("%s is the standby on %s: %v", id, network.ID, of)
			}
		}
	}
	if asked, err := os.ReadFile(filepath.Join(directory, "asked")); err != nil || len(asked) != 1 {
		t.Errorf("virtax was asked %d times: %v", len(asked), err)
	}
	for _, id := range []string{"mch_c", "mch_d", "mch_e", ""} {
		if _, is := d.standbyHere(context.Background(), id); is {
			t.Errorf("%q is served as a standby", id)
		}
	}
}
