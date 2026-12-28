// SPDX-License-Identifier: Apache-2.0

package virtax

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// API is virtax's API, reached through the vx command.
type API struct {
	Path string   // of vx
	Env  []string // beside this process's own
}

// Network is a network, as `vx network list` gives it.
type Network struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Range  string            `json:"range"`
}

// Device is a device of a machine.
type Device struct {
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Disk    string          `json:"disk"`
	Path    string          `json:"mountAt"`
	Network string          `json:"network"`
	Address string          `json:"address"`
	Names   []string        `json:"names"`
	Egress  json.RawMessage `json:"egress"`
}

// Machine is a machine, as `vx machine get` gives it.
type Machine struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Phase  string            `json:"phase"`
	Labels map[string]string `json:"labels"`
	Worker string            `json:"on"`
	Needs  struct {
		Architecture string `json:"architecture"`
	} `json:"needs"`
	Shape struct {
		Kind    string   `json:"kind"`
		Devices []Device `json:"devices"`
	} `json:"shape"`
}

// On are the machine's devices on the network.
func (m Machine) On(network string) []Device {
	var on []Device
	for _, device := range m.Shape.Devices {
		if device.Kind == "net" && device.Network == network {
			on = append(on, device)
		}
	}
	return on
}

// Run runs vx and gives what it wrote.
func (a API) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, a.Path, args...)
	command.Env = append(os.Environ(), a.Env...)
	if stdin != nil {
		command.Stdin = bytes.NewReader(stdin)
	}
	var out, said bytes.Buffer
	command.Stdout, command.Stderr = &out, &said
	if err := command.Run(); err != nil {
		why := strings.TrimSpace(said.String())
		if why == "" {
			why = strings.TrimSpace(out.String())
		}
		return out.Bytes(), fmt.Errorf("vx %s: %w: %s", strings.Join(args[:min(len(args), 2)], " "), err, why)
	}
	return out.Bytes(), nil
}

// Ask runs vx with --json and reads its answer into `into`.
func (a API) Ask(ctx context.Context, into any, args ...string) error {
	at := len(args)
	for i, arg := range args {
		if arg == "--" {
			at = i
			break
		}
	}
	all := append(append(append([]string{}, args[:at]...), "--json"), args[at:]...)
	out, err := a.Run(ctx, nil, all...)
	if err != nil {
		return err
	}
	if into == nil {
		return nil
	}
	if err := json.Unmarshal(out, into); err != nil {
		return fmt.Errorf("vx %s answered what is not the JSON expected: %w", strings.Join(args[:min(len(args), 2)], " "), err)
	}
	return nil
}

// Networks are the cluster's networks.
func (a API) Networks(ctx context.Context) ([]Network, error) {
	var answer struct{ Networks []Network }
	return answer.Networks, a.Ask(ctx, &answer, "network", "list")
}

// Machines are the cluster's machines.
func (a API) Machines(ctx context.Context) ([]Machine, error) {
	var answer struct{ Machines []Machine }
	return answer.Machines, a.Ask(ctx, &answer, "machine", "list")
}

// ErrNoSuchNetwork says that no network has the name or id.
var ErrNoSuchNetwork = errors.New("no such network")

// Network finds a network by its id or its name.
func (a API) Network(ctx context.Context, named string) (Network, error) {
	networks, err := a.Networks(ctx)
	if err != nil {
		return Network{}, err
	}
	var found []Network
	for _, network := range networks {
		if network.ID == named {
			return network, nil
		}
		if network.Name == named {
			found = append(found, network)
		}
	}
	switch len(found) {
	case 0:
		return Network{}, fmt.Errorf("%w: %s", ErrNoSuchNetwork, named)
	case 1:
		return found[0], nil
	}
	return Network{}, fmt.Errorf("%d networks are named %s: give the id of one", len(found), named)
}
