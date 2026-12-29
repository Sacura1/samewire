// SPDX-License-Identifier: Apache-2.0

// Package guest gives a running machine addresses beside the one it has, and
// the name of another.
package guest

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Sacura1/samewire/internal/virtax"
)

var (
	//go:embed guest-x86-64
	x86 []byte
	//go:embed guest-arm64
	arm []byte
)

// ErrOwnSystem says that the machine boots a system of its own, in which virtax runs nothing.
var ErrOwnSystem = errors.New("the machine boots a system of its own: nothing can be set in it from outside")

// Give adds the addresses, by the names of the devices, and has the machine
// announce them. Addresses that are there already stay.
func Give(ctx context.Context, api virtax.API, machine virtax.Machine, addresses map[string][]netip.Addr) error {
	var args []string
	for _, device := range slices.Sorted(maps.Keys(addresses)) {
		for _, address := range addresses[device] {
			args = append(args, device+"="+address.String())
		}
	}
	if len(args) == 0 {
		return nil
	}
	_, err := run(ctx, api, machine, args...)
	return err
}

// Keeps is for how long a machine can be copied after Keep.
const Keeps = 10 * time.Minute

// Keep gives the name the machine's programs know it by, and has a copy of the
// machine that is taken now keep it, and the address. Virtax calls the copy by
// its own name as it starts and gives it its own address, and without this its
// programs would be without theirs until Become.
func Keep(ctx context.Context, api virtax.API, machine virtax.Machine, copied, device string, address netip.Addr) (string, error) {
	out, err := run(ctx, api, machine, "@hostname", "@keep="+copied+"="+device+"="+address.String())
	return strings.TrimSpace(string(out)), err
}

// Become gives a machine an address and the name of the one it stands by for:
// what its programs say with it is then the same.
func Become(ctx context.Context, api virtax.API, machine virtax.Machine, name, device string, address netip.Addr) error {
	_, err := run(ctx, api, machine, "@hostname="+name, device+"="+address.String())
	return err
}

func run(ctx context.Context, api virtax.API, machine virtax.Machine, with ...string) ([]byte, error) {
	if machine.Shape.Kind != "oci" {
		return nil, ErrOwnSystem
	}
	program := x86
	if machine.Needs.Architecture == "arm64" {
		program = arm
	}
	// A name of its own: two may be at it at the same time.
	path := "/.samewire-" + rand.Text()
	var err error
	for try := range 5 {
		if try > 0 {
			// It has only just come, and does not answer yet.
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		if _, err = api.Run(ctx, program, "machine", "fs", "write", machine.ID, path, "--mode", "700"); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = api.Run(context.WithoutCancel(ctx), nil, "machine", "fs", "remove", machine.ID, path)
	}()
	return api.Run(ctx, nil, append([]string{"machine", "exec", "--user", "0", machine.ID, "--", path}, with...)...)
}
