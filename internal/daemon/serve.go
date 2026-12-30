// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Status is what a daemon says of itself.
type Status struct {
	Version  string            `json:"version"`
	Running  bool              `json:"running"` // beside a virtax worker
	Worker   string            `json:"worker,omitempty"`
	APIRead  time.Time         `json:"apiRead"`
	Problems map[string]string `json:"problems,omitempty"`
	Networks []NetworkStatus   `json:"networks"`
}

// NetworkStatus is one network.
type NetworkStatus struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	On       bool              `json:"on"`
	ForkOf   string            `json:"forkOf,omitempty"`
	Limit    uint32            `json:"limit"`
	Moving   []string          `json:"moving"`
	Here     int               `json:"machinesHere"`
	Workers  []string          `json:"otherWorkers"`
	Holders  []HolderStatus    `json:"holders"`
	Groups   []GroupStatus     `json:"groups"`
	Standbys []StandbyStatus   `json:"standbys"`
	Counters map[string]uint64 `json:"counters"`
}

// HolderStatus is an address that moves and who has it.
type HolderStatus struct {
	Address string  `json:"address"`
	Machine string  `json:"machine"`
	Worker  string  `json:"worker"`
	Seconds float64 `json:"heldForSeconds"`
	Kept    bool    `json:"kept,omitempty"`
}

// GroupStatus is a multicast group and the machines here that joined it.
type GroupStatus struct {
	Group    string   `json:"group"`
	Machines []string `json:"machines"`
}

func (d *Daemon) status() Status {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	is := Status{Version: d.settings.Version, Running: d.engine != nil, APIRead: d.apiAt, Problems: map[string]string{}, Networks: []NetworkStatus{}}
	for what, why := range d.problems {
		is.Problems[what] = why
	}
	if d.state != nil {
		is.Worker = d.state.Config.Underlay.String()
	}
	for number, network := range d.policies {
		is.Networks = append(is.Networks, d.networkStatus(number, network))
	}
	slices.SortFunc(is.Networks, func(a, b NetworkStatus) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return is
}

func (d *Daemon) networkStatus(number uint64, network policy.Policy) NetworkStatus {
	is := NetworkStatus{
		ID: network.ID, Name: network.Name, On: network.On, ForkOf: network.ForkOf, Limit: network.Rate,
		Moving: []string{}, Workers: []string{}, Holders: []HolderStatus{}, Groups: []GroupStatus{}, Counters: map[string]uint64{},
		Standbys: d.standbyStatus(network),
	}
	for _, block := range network.Moving {
		is.Moving = append(is.Moving, policy.Short(block))
	}
	if d.engine == nil {
		return is
	}
	lan := d.lans[number]
	is.Here = int(lan.TapCount)
	for _, worker := range lan.Workers[:lan.WorkerCount] {
		is.Workers = append(is.Workers, virtax.Address(worker).String())
	}
	var counts []engine.Counts
	if d.engine.Counters.Lookup(number, &counts) == nil {
		for i, name := range engine.CounterNames {
			total := uint64(0)
			for _, each := range counts {
				total += each.Of[i]
			}
			is.Counters[name] = total
		}
	}
	var key engine.MovingKey
	var holder engine.Holder
	for entries := d.engine.Holders.Iterate(); entries.Next(&key, &holder); {
		if key.Network != number {
			continue
		}
		worker := "this one"
		if net := d.state.Nets[virtax.Address(holder.Machine)]; net.Kind == virtax.There {
			worker = net.Worker().String()
		}
		address := virtax.Address(key.Address)
		_, kept := network.Kept[address.Addr()]
		is.Holders = append(is.Holders, HolderStatus{
			Address: address.String(), Machine: virtax.Address(holder.Machine).String(), Worker: worker,
			Seconds: time.Duration(monotonic() - holder.Since).Seconds(), Kept: kept,
		})
	}
	slices.SortFunc(is.Holders, func(a, b HolderStatus) int {
		return netip.MustParseAddr(a.Address).Compare(netip.MustParseAddr(b.Address))
	})
	joined := map[uint32][]string{}
	var member engine.GroupKey
	var until uint64
	for entries := d.engine.Groups.Iterate(); entries.Next(&member, &until); {
		if tap := d.taps[member.Tap]; tap != nil && tap.network == number && until > monotonic() {
			joined[member.Group] = append(joined[member.Group], tap.machine.String())
		}
	}
	for group, machines := range joined {
		slices.Sort(machines)
		is.Groups = append(is.Groups, GroupStatus{virtax.Address(group).String(), machines})
	}
	slices.SortFunc(is.Groups, func(a, b GroupStatus) int {
		return netip.MustParseAddr(a.Group).Compare(netip.MustParseAddr(b.Group))
	})
	return is
}

func (d *Daemon) serve(ctx context.Context) (func(), error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.status())
	})
	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) {
		answer := make(chan error, 1)
		select {
		case d.refresh <- answer:
		case <-r.Context().Done():
			return
		}
		if err := <-answer; err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		// The next look puts it into the programs' maps. A daemon that has only
		// just started loads them first, and one without a worker never looks.
		looks := func() (uint64, bool) {
			d.mutex.Lock()
			defer d.mutex.Unlock()
			return d.looks, d.idle
		}
		before, _ := looks()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(lookEvery / 10) {
			if now, idle := looks(); now > before || idle {
				return
			}
		}
	})
	mux.HandleFunc("GET /events", d.serveEvents)
	if err := os.MkdirAll(filepath.Dir(d.settings.Socket), 0o755); err != nil {
		return nil, err
	}
	if other, err := net.Dial("unix", d.settings.Socket); err == nil {
		_ = other.Close()
		return nil, fmt.Errorf("another samewire daemon runs on this host (%s answers)", d.settings.Socket)
	}
	_ = os.Remove(d.settings.Socket)
	socket, err := net.Listen("unix", d.settings.Socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(d.settings.Socket, 0o600); err != nil {
		return nil, err
	}
	servers := []*http.Server{{Handler: mux, BaseContext: func(net.Listener) context.Context { return ctx }}}
	go func() { _ = servers[0].Serve(socket) }()
	if d.settings.Metrics != "" {
		listener, err := net.Listen("tcp", d.settings.Metrics)
		if err != nil {
			return nil, fmt.Errorf("serving metrics: %w", err)
		}
		metrics := http.NewServeMux()
		metrics.HandleFunc("GET /metrics", d.serveMetrics)
		servers = append(servers, &http.Server{Handler: metrics, ReadHeaderTimeout: 5 * time.Second})
		go func() { _ = servers[1].Serve(listener) }()
	}
	return func() {
		for _, server := range servers {
			_ = server.Close()
		}
	}, nil
}

func (d *Daemon) serveEvents(w http.ResponseWriter, r *http.Request) {
	events := make(chan Happening, 64)
	d.mutex.Lock()
	past := slices.Clone(d.history)
	d.watchers[events] = struct{}{}
	d.mutex.Unlock()
	defer func() {
		d.mutex.Lock()
		delete(d.watchers, events)
		d.mutex.Unlock()
	}()
	encoder := json.NewEncoder(w)
	for _, each := range past {
		_ = encoder.Encode(each)
	}
	follow := r.URL.Query().Get("follow") != ""
	for follow {
		_ = http.NewResponseController(w).Flush()
		select {
		case <-r.Context().Done():
			return
		case each := <-events:
			if err := encoder.Encode(each); err != nil {
				return
			}
		}
	}
}

func (d *Daemon) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	is := d.status()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	up := 0
	if is.Running {
		up = 1
	}
	fmt.Fprintf(w, "# HELP samewire_up Whether Samewire runs beside a virtax worker.\n# TYPE samewire_up gauge\nsamewire_up %d\n", up)
	fmt.Fprintf(w, "# HELP samewire_problems What is not in order now.\n# TYPE samewire_problems gauge\nsamewire_problems %d\n", len(is.Problems))
	fmt.Fprintf(w, "# HELP samewire_machines Machines of a network on this worker.\n# TYPE samewire_machines gauge\n")
	for _, network := range is.Networks {
		fmt.Fprintf(w, "samewire_machines{network=%q,name=%q} %d\n", network.ID, network.Name, network.Here)
	}
	fmt.Fprintf(w, "# HELP samewire_held_addresses Moving addresses a machine holds.\n# TYPE samewire_held_addresses gauge\n")
	for _, network := range is.Networks {
		fmt.Fprintf(w, "samewire_held_addresses{network=%q,name=%q} %d\n", network.ID, network.Name, len(network.Holders))
	}
	fmt.Fprintf(w, "# HELP samewire_standby_ready Whether an address that is to have a standby has one.\n# TYPE samewire_standby_ready gauge\n")
	for _, network := range is.Networks {
		for _, standby := range network.Standbys {
			ready := 0
			if standby.State == "ready" {
				ready = 1
			}
			fmt.Fprintf(w, "samewire_standby_ready{network=%q,name=%q,address=%q} %d\n", network.ID, network.Name, standby.Address, ready)
		}
	}
	fmt.Fprintf(w, "# HELP samewire_standby_connections Connections the standby on this worker would carry on.\n# TYPE samewire_standby_connections gauge\n")
	for _, network := range is.Networks {
		for _, standby := range network.Standbys {
			if standby.Connections != nil {
				fmt.Fprintf(w, "samewire_standby_connections{network=%q,name=%q,address=%q} %d\n", network.ID, network.Name, standby.Address, *standby.Connections)
			}
		}
	}
	fmt.Fprintf(w, "# HELP samewire_standby_differing Connections on which the two machines have not said the same.\n# TYPE samewire_standby_differing gauge\n")
	for _, network := range is.Networks {
		for _, standby := range network.Standbys {
			if standby.Differing != nil {
				fmt.Fprintf(w, "samewire_standby_differing{network=%q,name=%q,address=%q} %d\n", network.ID, network.Name, standby.Address, *standby.Differing)
			}
		}
	}
	fmt.Fprintf(w, "# HELP samewire_standby_behind Connections on which the standby has yet to say what the active machine has said.\n# TYPE samewire_standby_behind gauge\n")
	for _, network := range is.Networks {
		for _, standby := range network.Standbys {
			if standby.Behind != nil {
				fmt.Fprintf(w, "samewire_standby_behind{network=%q,name=%q,address=%q} %d\n", network.ID, network.Name, standby.Address, *standby.Behind)
			}
		}
	}
	for _, counter := range engine.CounterNames {
		fmt.Fprintf(w, "# TYPE samewire_%s_total counter\n", counter)
		for _, network := range is.Networks {
			if count, known := network.Counters[counter]; known {
				fmt.Fprintf(w, "samewire_%s_total{network=%q,name=%q} %d\n", counter, network.ID, network.Name, count)
			}
		}
	}
}

// ErrNoDaemon says that no daemon answers.
var ErrNoDaemon = errors.New("no samewire daemon answers here")

// Client asks a daemon.
type Client struct {
	http *http.Client
}

// Dial makes a client of the daemon at a socket.
func Dial(socket string) *Client {
	return &Client{&http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (c *Client) do(ctx context.Context, method, path string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, "http://samewire"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, errors.New("the daemon answers root alone: run this with sudo")
		}
		return nil, fmt.Errorf("%w: %v", ErrNoDaemon, err)
	}
	if response.StatusCode != http.StatusOK {
		defer response.Body.Close()
		why := make([]byte, 2000)
		n, _ := response.Body.Read(why)
		return nil, errors.New(string(why[:n]))
	}
	return response, nil
}

// Status asks for the daemon's status.
func (c *Client) Status(ctx context.Context) (is Status, err error) {
	response, err := c.do(ctx, http.MethodGet, "/status")
	if err != nil {
		return is, err
	}
	defer response.Body.Close()
	return is, json.NewDecoder(response.Body).Decode(&is)
}

// Holding gives the moving addresses each machine holds, by the machine's
// address, without those that are a forked machine's own.
func (c *Client) Holding(ctx context.Context) (map[string][]netip.Addr, error) {
	is, err := c.Status(ctx)
	if err != nil {
		return nil, err
	}
	holding := map[string][]netip.Addr{}
	for _, network := range is.Networks {
		for _, holder := range network.Holders {
			if address, err := netip.ParseAddr(holder.Address); err == nil && !holder.Kept {
				holding[holder.Machine] = append(holding[holder.Machine], address)
			}
		}
	}
	return holding, nil
}

// Refresh has the daemon read the networks' labels now.
func (c *Client) Refresh(ctx context.Context) error {
	response, err := c.do(ctx, http.MethodPost, "/refresh")
	if err != nil {
		return err
	}
	return response.Body.Close()
}

// Events gives each thing that has happened, and with follow each that does.
func (c *Client) Events(ctx context.Context, follow bool, each func(Happening)) error {
	path := "/events"
	if follow {
		path += "?follow=1"
	}
	response, err := c.do(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	for decoder := json.NewDecoder(response.Body); decoder.More(); {
		var is Happening
		if err := decoder.Decode(&is); err != nil {
			return err
		}
		each(is)
	}
	return nil
}
