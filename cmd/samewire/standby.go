// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/Sacura1/samewire/internal/daemon"
	"github.com/Sacura1/samewire/internal/fork"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

const bothAnswer = `warning: if the two servers lose each other while both live, both machines answer
until they meet again. Virtax's control settles which one goes on only when it
runs on a third server, or on three or more. A server's death is not
affected: the standby takes over as always.
`

func sayStandby(is daemon.StandbyStatus) string {
	switch is.State {
	case "ready":
		said := fmt.Sprintf("%s on %s", is.Standby, is.Worker)
		if is.Connections != nil {
			said += fmt.Sprintf(", with %d connections", *is.Connections)
		}
		if is.Differing != nil && *is.Differing > 0 {
			said += fmt.Sprintf(" (and not %d, on which the two differ)", *is.Differing)
		}
		if is.Behind != nil && *is.Behind > 0 {
			said += fmt.Sprintf(" (nor %d, on which it is behind)", *is.Behind)
		}
		if is.Both {
			said += "; if the two servers lose each other, both machines answer"
		}
		return said
	case "making":
		return "being made on " + is.Worker
	case "wanted":
		if is.Why != "" {
			return "none yet: " + is.Why
		}
		return "none yet"
	case "waiting":
		return fmt.Sprintf("%s, and the workers do not hear each other: %s", is.Standby, is.Why)
	}
	return fmt.Sprintf("%s, %s", is.Standby, is.State)
}

func standby(ctx context.Context, is config, args []string) error {
	set := flag.NewFlagSet("standby", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	words, err := flags(set, args)
	if err != nil {
		return err
	}
	switch {
	case len(words) > 0 && words[0] == "list" && len(words) < 3:
		return listStandbys(ctx, is, words[1:], *asJSON)
	case len(words) == 3 && words[0] == "remove":
		return removeStandby(ctx, is, words[1], words[2])
	case len(words) == 2 && words[0] != "remove":
		return makeStandby(ctx, is, words[0], words[1])
	}
	return usageError("give a network and an address, or list, or remove with both")
}

func fourOf(text string) (netip.Addr, error) {
	address, err := netip.ParseAddr(text)
	if err != nil || !address.Is4() {
		return address, fmt.Errorf("%q is not an IPv4 address", text)
	}
	return address, nil
}

// here is what this worker's daemon says of a network.
func here(ctx context.Context, is config, id string) (daemon.NetworkStatus, error) {
	now, err := daemon.Dial(is.socket).Status(ctx)
	if err != nil {
		return daemon.NetworkStatus{}, err
	}
	at := slices.IndexFunc(now.Networks, func(network daemon.NetworkStatus) bool { return network.ID == id })
	if at < 0 {
		return daemon.NetworkStatus{}, errors.New("the daemon does not know the network yet: try again in a moment")
	}
	return now.Networks[at], nil
}

func makeStandby(ctx context.Context, is config, named, text string) error {
	address, err := fourOf(text)
	if err != nil {
		return err
	}
	network, err := is.api.Network(ctx, named)
	if err != nil {
		return err
	}
	now, err := here(ctx, is, network.ID)
	if err != nil {
		return err
	}
	if !now.On {
		return fmt.Errorf("samewire is off for %s", network.Name)
	}
	at := slices.IndexFunc(now.Holders, func(holder daemon.HolderStatus) bool { return holder.Address == text })
	if at < 0 {
		return fmt.Errorf("no machine holds %s on %s: allow it with samewire vip add, and give it to the machine", text, network.Name)
	}
	if now.Holders[at].Kept {
		return fmt.Errorf("%s is a forked machine's own address: only an address that may move can have a standby", text)
	}
	active, err := netip.ParseAddr(now.Holders[at].Machine)
	if err != nil {
		return err
	}
	began := time.Now()
	err = label(ctx, is, network.ID, func(network virtax.Network) (map[string]string, error) {
		all, err := policy.ParseStandbys(network.Labels[policy.Standbys])
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(all, func(is policy.Standby) bool { return is.Address == address }) {
			return nil, fmt.Errorf("%s has a standby, or one is being made: see samewire standby list", text)
		}
		all = append(all, policy.Standby{Address: address, Active: active})
		return map[string]string{policy.Standbys: policy.StandbyText(all)}, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "copying %s, which holds %s\n", active, text)
	for time.Since(began) < 5*time.Minute {
		now, err := here(ctx, is, network.ID)
		if err != nil {
			return err
		}
		for _, each := range now.Standbys {
			if each.Address != text {
				continue
			}
			if each.State == "ready" {
				fmt.Printf("%s is ready to take %s over from %s, after %.1f s\n", each.Standby, text, each.Active, time.Since(began).Seconds())
				if each.Both {
					fmt.Fprint(os.Stderr, bothAnswer)
				}
				return nil
			}
			if each.State == "wanted" && each.Why != "" {
				return fmt.Errorf("no standby yet: %s\nSamewire goes on trying, until samewire standby remove %s %s", each.Why, named, text)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return errors.New("it is not ready after five minutes: see samewire status, on the worker of the machine too")
}

func removeStandby(ctx context.Context, is config, named, text string) error {
	address, err := fourOf(text)
	if err != nil {
		return err
	}
	network, err := is.api.Network(ctx, named)
	if err != nil {
		return err
	}
	if now, err := here(ctx, is, network.ID); err != nil {
		return err
	} else if slices.ContainsFunc(now.Standbys, func(is daemon.StandbyStatus) bool { return is.Address == text && is.State == "taking over" }) {
		return fmt.Errorf("the standby takes %s over at this moment: try again", text)
	}
	// Of a machine that has just died the standby is all there is.
	alive := func(had policy.Standby) error {
		if !had.Standby.IsValid() {
			return nil
		}
		machines, err := is.api.Machines(ctx)
		if err != nil {
			return err
		}
		for _, machine := range machines {
			for _, device := range machine.Shape.Devices {
				if device.Kind == "net" && device.Network == network.ID && device.Address == had.Active.String() && machine.Phase == "running" {
					return nil
				}
			}
		}
		return fmt.Errorf("%s does not run, so its standby %s is kept: it takes %s over", had.Active, had.Standby, text)
	}
	var had policy.Standby
	err = label(ctx, is, network.ID, func(network virtax.Network) (map[string]string, error) {
		all, err := policy.ParseStandbys(network.Labels[policy.Standbys])
		if err != nil {
			return nil, err
		}
		at := slices.IndexFunc(all, func(is policy.Standby) bool { return is.Address == address })
		if at < 0 {
			return nil, fmt.Errorf("%s has no standby on %s", text, network.Name)
		}
		had = all[at]
		if err := alive(had); err != nil {
			return nil, err
		}
		return map[string]string{policy.Standbys: policy.StandbyText(slices.Delete(all, at, at+1))}, nil
	})
	if err != nil {
		return err
	}
	if had.Standby.IsValid() {
		// Every worker has heard by then that it is not one of a pair any more.
		time.Sleep(2500 * time.Millisecond)
		if err := alive(had); err != nil {
			return err
		}
		forker := fork.Forker{API: is.api, Records: fork.Records, Say: func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }}
		id, err := forker.FindTwin(ctx, address, had.Standby)
		if err != nil {
			return err
		}
		if id != "" {
			trying, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := forker.Dismiss(trying, id); err != nil {
				fmt.Fprintf(os.Stderr, "%s could not be removed yet, which is tried again: %v\n", had.Standby, err)
			}
		}
	}
	fmt.Printf("%s has no standby any more; %s goes on\n", text, had.Active)
	return nil
}

func listStandbys(ctx context.Context, is config, named []string, asJSON bool) error {
	now, err := daemon.Dial(is.socket).Status(ctx)
	if err != nil {
		return err
	}
	type row struct {
		Network string `json:"network"`
		daemon.StandbyStatus
	}
	rows := []row{}
	for _, network := range now.Networks {
		if len(named) > 0 && named[0] != network.ID && named[0] != network.Name {
			continue
		}
		for _, each := range network.Standbys {
			rows = append(rows, row{network.Name, each})
		}
	}
	if asJSON {
		return printJSON(rows)
	}
	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(out, "NETWORK\tADDRESS\tACTIVE\tSTANDBY")
	for _, each := range rows {
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\n", each.Network, each.Address, each.Active, sayStandby(each.StandbyStatus))
	}
	return out.Flush()
}
