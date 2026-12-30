// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// The active machine's worker may lose virtax's control just as it says that the
// standby is updated. Whether that was heard it does not know, and the standby
// may have the address by the time it hears of it. So it is not to be removed.
func TestStandbyIsLeftWhenTheLabelIsNotKnown(t *testing.T) {
	address, active, standby := netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.9.0.3")
	was := policy.Standby{Address: address, Active: active, Standby: standby, Worker: netip.MustParseAddr("192.0.2.2"), Made: 5, Asks: true}
	back := policy.Standby{Address: address, Active: active}
	next := back
	next.Worker, next.Asks, next.Before = was.Worker, true, was.Made
	for name, test := range map[string]struct {
		label  policy.Standby // when it begins
		update string         // what comes of a change
		names  bool           // whether the label then has the update's beginning
	}{
		"it was written, and the answer was lost": {was, `written; exit 1`, true},
		"it was not written":                      {was, `exit 1`, false},
		"the standby has taken over":              {policy.Standby{Address: address, Active: standby}, `written`, false},
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			vx := filepath.Join(directory, "vx")
			script := `#!/bin/sh
cd "` + directory + `"
written() { for each; do case "$each" in samewire.standby=*) echo "${each#*=}" > label;; esac; done; }
if [ "$2" = update ]; then set -- "$@"; ` + strings.ReplaceAll(test.update, "written", `written "$@"`) + `; exit; fi
echo '{"networks":[{"id":"net_a","name":"a","labels":{"samewire.standby":"'$(cat label)'"}}]}'
`
			label := filepath.Join(directory, "label")
			for file, text := range map[string]string{vx: script, label: test.label.String()} {
				if err := os.WriteFile(file, []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			d := &Daemon{
				settings: Settings{API: virtax.API{Path: vx}}, log: slog.New(slog.DiscardHandler), problems: map[string]string{},
				tooSlow: map[string]slowness{}, standbys: map[holding]*standbyState{},
			}
			err := d.pairUp(context.Background(), policy.Policy{ID: "net_a", Number: 1}, was, back, next, virtax.Machine{ID: "mch_a"}, "eth0", virtax.Node{Name: "there"},
				func(ctx context.Context, before func(context.Context) error, _ func(virtax.Machine) error) (virtax.Machine, time.Duration, error) {
					err := before(ctx)
					if err == nil {
						t.Error("the update went on")
					}
					return virtax.Machine{}, 0, err
				})
			if !errors.Is(err, errLeft) {
				t.Errorf("the standby would be removed: %v", err)
			}
			text, _ := os.ReadFile(label)
			all, _ := policy.ParseStandbys(string(text))
			if len(all) != 1 || (all[0].Before == was.Made) != test.names || (!test.names && all[0] != test.label) {
				t.Errorf("the label is %q", text)
			}
		})
	}
}

// What a daemon had written down as to be removed may be needed by the time that is done.
func TestIsNeeded(t *testing.T) {
	address, worker := netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("192.0.2.1")
	active, standby := netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.9.0.3")
	machine := func(own string) (is virtax.Machine) {
		is.Labels = map[string]string{policy.StandbyOf: address.String()}
		is.Shape.Devices = []virtax.Device{{Kind: "net", Network: "net_a", Address: own}}
		return is
	}
	for _, test := range []struct {
		label  policy.Standby
		own    string
		needed bool
	}{
		{policy.Standby{Address: address, Active: active, Standby: standby, Worker: worker, Made: 2}, "10.9.0.2", true},
		{policy.Standby{Address: address, Active: active, Standby: standby, Worker: worker, Made: 2}, "10.9.0.3", true},
		{policy.Standby{Address: address, Active: active, Standby: standby, Worker: worker, Made: 2}, "10.9.0.4", false},
		{policy.Standby{Address: address, Active: active, Worker: worker, Made: 2, Before: 1}, "10.9.0.3", true},
		{policy.Standby{Address: address, Active: active, Worker: worker, Made: 2}, "10.9.0.3", false},
		{policy.Standby{Address: address, Active: active}, "10.9.0.3", false},
	} {
		d := &Daemon{policies: map[uint64]policy.Policy{1: {ID: "net_a", Standbys: []policy.Standby{test.label}}}}
		if is := d.isNeeded(machine(test.own)); is != test.needed {
			t.Errorf("with %s, %s is needed: %v", test.label, test.own, is)
		}
	}
}
