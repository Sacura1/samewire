// SPDX-License-Identifier: Apache-2.0

package virtax

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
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

const (
	askedAgain = 250 * time.Millisecond // an answer takes about 10
	askedMost  = 3
)

// soon asks again when an answer is late, and takes the first that comes.
// Clients may be waiting for it, and one that hangs is not to hold them. It is
// for questions only: what is asked for twice must change nothing.
func soon[T any](ctx context.Context, ask func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // those that are still asked
	type answer struct {
		is  T
		err error
	}
	answers := make(chan answer, askedMost)
	asked, open := 0, 0
	next := func() {
		asked++
		open++
		go func() {
			is, err := ask(ctx)
			answers <- answer{is, err}
		}()
	}
	next()
	again := time.NewTicker(askedAgain)
	defer again.Stop()
	for {
		select {
		case <-ctx.Done():
			var none T
			return none, ctx.Err()
		case one := <-answers:
			if open--; one.err == nil || open == 0 {
				return one.is, one.err
			}
		case <-again.C:
			if asked < askedMost {
				next()
			}
		}
	}
}

// Networks are the cluster's networks.
func (a API) Networks(ctx context.Context) ([]Network, error) {
	answer, err := soon(ctx, func(ctx context.Context) (is struct{ Networks []Network }, err error) {
		return is, a.Ask(ctx, &is, "network", "list")
	})
	return answer.Networks, err
}

// Machines are the cluster's machines.
func (a API) Machines(ctx context.Context) ([]Machine, error) {
	answer, err := soon(ctx, func(ctx context.Context) (is struct{ Machines []Machine }, err error) {
		return is, a.Ask(ctx, &is, "machine", "list")
	})
	return answer.Machines, err
}

// Node is a host of the cluster.
type Node struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	At         string `json:"at"`
	Health     string `json:"health"`
	Membership string `json:"membership"`
	Placement  string `json:"placement"`
	Memory     uint64 `json:"memoryTotal"`
	Given      uint64 `json:"memoryGiven"`
	Has        struct {
		Architecture string `json:"architecture"`
	} `json:"has"`
}

// Workers are the cluster's workers that take machines now.
func (a API) Workers(ctx context.Context) ([]Node, error) {
	var answer struct{ Members []Node }
	err := a.Ask(ctx, &answer, "node", "list")
	return slices.DeleteFunc(answer.Members, func(is Node) bool {
		return is.Kind != "worker" || is.Health != "alive" || is.Membership != "serving" || (is.Placement != "" && is.Placement != "included")
	}), err
}

// Get gives a setting that vx is run with.
func (a API) Get(name string) string {
	for _, each := range slices.Backward(a.Env) {
		if key, value, _ := strings.Cut(each, "="); key == name {
			return value
		}
	}
	return os.Getenv(name)
}

// LabelMachine sets one label of a machine, or takes it away when the value is empty.
func (a API) LabelMachine(ctx context.Context, is Machine, name, value string) error {
	labels := maps.Clone(is.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	if labels[name] = value; value == "" {
		delete(labels, name)
	}
	args := []string{"machine", "update", is.ID}
	if len(labels) == 0 {
		args = append(args, "--no-labels")
	}
	for _, each := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--label", each+"="+labels[each])
	}
	return a.Ask(ctx, nil, args...)
}

// ErrCrossed says that something else changed the labels at the same time.
var ErrCrossed = errors.New("something else changed the network's labels at the same time")

// Label changes some labels of a network, each to its value or, when that is
// empty, away, and leaves the others. Virtax takes them all at once and knows
// no condition, so they are read again afterwards.
func (a API) Label(ctx context.Context, id string, change func(Network) (map[string]string, error)) error {
	network, err := a.Network(ctx, id)
	if err != nil {
		return err
	}
	changes, err := change(network)
	if err != nil {
		return err
	}
	labels := maps.Clone(network.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	for name, value := range changes {
		if value == "" {
			delete(labels, name)
		} else {
			labels[name] = value
		}
	}
	if maps.Equal(labels, network.Labels) {
		return nil
	}
	args := []string{"network", "update", network.ID}
	if len(labels) == 0 {
		args = append(args, "--no-labels")
	}
	for _, each := range slices.Sorted(maps.Keys(labels)) {
		args = append(args, "--label", each+"="+labels[each])
	}
	if err := a.Ask(ctx, nil, args...); err != nil {
		if strings.Contains(err.Error(), "longer than it may be") {
			return errors.New("virtax keeps no more than this in one label: use blocks, such as 192.168.50.0/28, in place of single addresses")
		}
		return err
	}
	after, err := a.Network(ctx, network.ID)
	if err != nil {
		return err
	}
	for name, value := range changes {
		if after.Labels[name] != value {
			return ErrCrossed
		}
	}
	return nil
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
