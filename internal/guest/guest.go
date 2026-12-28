// SPDX-License-Identifier: Apache-2.0

// Package guest gives a running machine addresses beside the one it has.
package guest

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"maps"
	"net/netip"
	"slices"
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
	if len(addresses) == 0 {
		return nil
	}
	if machine.Shape.Kind != "oci" {
		return ErrOwnSystem
	}
	program := x86
	if machine.Needs.Architecture == "arm64" {
		program = arm
	}
	// A name of its own: two may be at it at the same time.
	path := "/.samewire-" + rand.Text()
	args := []string{"machine", "exec", "--user", "0", machine.ID, "--", path}
	for _, device := range slices.Sorted(maps.Keys(addresses)) {
		for _, address := range addresses[device] {
			args = append(args, device+"="+address.String())
		}
	}
	var err error
	for try := range 5 {
		if try > 0 {
			// It has only just come, and does not answer yet.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		if _, err = api.Run(ctx, program, "machine", "fs", "write", machine.ID, path, "--mode", "700"); err == nil {
			break
		}
	}
	if err != nil {
		return err
	}
	defer func() {
		_, _ = api.Run(context.WithoutCancel(ctx), nil, "machine", "fs", "remove", machine.ID, path)
	}()
	_, err = api.Run(ctx, nil, args...)
	return err
}
