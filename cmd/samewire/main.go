// SPDX-License-Identifier: Apache-2.0

// samewire makes virtax's networks behave like one wire: broadcast and
// multicast, addresses that move between machines, and copies of a whole
// running network.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Sacura1/samewire/internal/daemon"
	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/fork"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// version is set when a release is built.
var version = "dev"

const usage = `samewire makes virtax networks behave like one wire.

Look:
  samewire status [NETWORK]            what each network has, and who holds which address
  samewire watch                       follow addresses as they are claimed, moved and released
  samewire doctor                      check this worker, and say what is not in order

Change a network (by name or id; every worker follows):
  samewire on NETWORK                  carry broadcast, multicast and moving addresses
  samewire off NETWORK                 leave the network as virtax has it
  samewire limit NETWORK PACKETS       packets a second each machine may send to everyone
  samewire vip add NETWORK ADDRESS...  let addresses or blocks move between its machines
  samewire vip remove NETWORK ADDRESS...

Keep an address answering when its machine dies, with its connections open:
  samewire standby NETWORK ADDRESS     keep a running copy of the machine that holds it ready
  samewire standby list [NETWORK]
  samewire standby remove NETWORK ADDRESS

Copy a whole running network:
  samewire fork NETWORK [--name NAME] [--sealed]
  samewire fork list
  samewire fork remove FORK            remove a fork, its machines and their disks

Run it on each worker:
  samewire install [--api ADDRESS] [--api-key-file FILE] [--vx PATH] [--default on|off] [--metrics ADDRESS|off]
  samewire uninstall
  samewire daemon                      what the installed service runs

status, watch, standby list, fork and fork list take --json.
`

type config struct {
	api       virtax.API
	socket    string
	defaultOn bool
	metrics   string
	pins      string
	renew     time.Duration
}

const (
	configFile     = "/etc/samewire/samewire.env"
	defaultSocket  = "/run/samewire/samewire.sock"
	defaultMetrics = "127.0.0.1:9478"
	ownVX          = "/usr/local/lib/samewire/vx"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !(errors.Is(err, context.Canceled) && ctx.Err() != nil) {
		fmt.Fprintf(os.Stderr, "samewire: %v\n", err)
		var wrong usageError
		if errors.As(err, &wrong) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

type usageError string

func (e usageError) Error() string { return string(e) + " (see samewire help)" }

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	command, rest := args[0], args[1:]
	switch command {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version":
		fmt.Println("samewire", version)
		return nil
	case "install":
		return install(ctx, rest)
	case "uninstall":
		return uninstall(ctx)
	}
	is, err := readConfig()
	if err != nil {
		return err
	}
	switch command {
	case "daemon":
		return daemon.Run(ctx, daemon.Settings{
			Pins: is.pins, OwnPins: engine.Pins, API: is.api, DefaultOn: is.defaultOn,
			Socket: is.socket, Metrics: is.metrics, Version: version, Records: fork.Records, Renew: is.renew,
		}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	case "status":
		return status(ctx, is, rest)
	case "watch":
		return watch(ctx, is, rest)
	case "doctor":
		return doctor(ctx, is)
	case "on", "off":
		if len(rest) != 1 {
			return usageError("give one network")
		}
		return label(ctx, is, rest[0], one(policy.Switch, command))
	case "limit":
		if len(rest) != 2 {
			return usageError("give a network and a number of packets a second")
		}
		if _, err := policy.ParseRate(rest[1]); err != nil {
			return err
		}
		return label(ctx, is, rest[0], one(policy.Limit, rest[1]))
	case "vip":
		return vip(ctx, is, rest)
	case "standby":
		return standby(ctx, is, rest)
	case "fork":
		return forks(ctx, is, rest)
	}
	return usageError(fmt.Sprintf("%q is not a command", command))
}

// readConfig reads the installed settings, over which the environment goes.
func readConfig() (config, error) {
	settings := map[string]string{}
	file, err := os.Open(configFile)
	switch {
	case err == nil:
		defer file.Close()
		for lines := bufio.NewScanner(file); lines.Scan(); {
			if name, value, is := strings.Cut(lines.Text(), "="); is && !strings.HasPrefix(name, "#") {
				settings[name] = value
			}
		}
	case errors.Is(err, os.ErrPermission) && os.Getenv("VIRTAX_API_KEY") == "":
		return config{}, fmt.Errorf("%s is root's: run this with sudo", configFile)
	}
	get := func(name, otherwise string) string {
		if value, is := os.LookupEnv(name); is {
			return value
		}
		if value, is := settings[name]; is {
			return value
		}
		return otherwise
	}
	is := config{
		socket: get("SAMEWIRE_SOCKET", defaultSocket), defaultOn: get("SAMEWIRE_DEFAULT", "on") != "off",
		metrics: get("SAMEWIRE_METRICS", defaultMetrics), pins: get("SAMEWIRE_VIRTAX_PINS", virtax.Pins),
	}
	if every := get("SAMEWIRE_RENEW", "1m"); every != "off" {
		var err error
		if is.renew, err = time.ParseDuration(every); err != nil || is.renew < 10*time.Second {
			return is, fmt.Errorf("SAMEWIRE_RENEW is %q: it is off, or a time of 10s or more, such as 5m", every)
		}
	}
	if is.metrics == "off" {
		is.metrics = ""
	}
	is.api.Path = get("SAMEWIRE_VX", "")
	if is.api.Path == "" {
		is.api.Path = "vx"
		if _, err := os.Stat(ownVX); err == nil {
			is.api.Path = ownVX
		}
	}
	for _, name := range []string{"VIRTAX_API", "VIRTAX_API_KEY", "SAMEWIRE_REFEREE"} {
		if value := get(name, ""); value != "" {
			is.api.Env = append(is.api.Env, name+"="+value)
		}
	}
	return is, nil
}

// flags reads a command's flags wherever they stand among its words.
func flags(set *flag.FlagSet, args []string) ([]string, error) {
	set.SetOutput(io.Discard)
	var words []string
	for {
		if err := set.Parse(args); err != nil {
			return nil, usageError(err.Error())
		}
		if set.NArg() == 0 {
			return words, nil
		}
		words = append(words, set.Arg(0))
		args = set.Args()[1:]
	}
}

func printJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func status(ctx context.Context, is config, args []string) error {
	set := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	words, err := flags(set, args)
	if err != nil {
		return err
	}
	now, err := daemon.Dial(is.socket).Status(ctx)
	if err != nil {
		return err
	}
	if len(words) > 0 {
		now.Networks = slices.DeleteFunc(now.Networks, func(network daemon.NetworkStatus) bool {
			return !slices.Contains(words, network.ID) && !slices.Contains(words, network.Name)
		})
		if len(now.Networks) == 0 {
			return fmt.Errorf("%w: %s", virtax.ErrNoSuchNetwork, strings.Join(words, ", "))
		}
	}
	if *asJSON {
		return printJSON(now)
	}
	if !now.Running {
		fmt.Println("Samewire waits for virtax's worker on this host.")
	}
	for _, network := range now.Networks {
		printNetwork(network)
	}
	if len(now.Networks) == 0 && now.Running {
		fmt.Println("The cluster has no networks yet.")
	}
	for _, what := range slices.Sorted(maps.Keys(now.Problems)) {
		fmt.Printf("Not in order: %s: %s\n", what, now.Problems[what])
	}
	return nil
}

func printNetwork(network daemon.NetworkStatus) {
	state := "on"
	if !network.On {
		state = "off"
	}
	fmt.Printf("%s  %s  %s\n", network.Name, network.ID, state)
	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	defer func() {
		_ = out.Flush()
		fmt.Println()
	}()
	if network.ForkOf != "" {
		fmt.Fprintf(out, "  fork of\t%s\n", network.ForkOf)
	}
	if !network.On {
		return
	}
	where := fmt.Sprintf("%d here", network.Here)
	if len(network.Workers) > 0 {
		where += ", others on " + strings.Join(network.Workers, ", ")
	}
	fmt.Fprintf(out, "  machines\t%s\n", where)
	if len(network.Moving) > 0 {
		fmt.Fprintf(out, "  may move\t%s\n", strings.Join(network.Moving, ", "))
	}
	for _, holder := range network.Holders {
		what := "held by"
		if holder.Kept {
			what = "kept by"
		}
		fmt.Fprintf(out, "  %s\t%s %s on %s, for %s\n", holder.Address, what, holder.Machine, holder.Worker,
			(time.Duration(holder.Seconds) * time.Second).String())
	}
	for _, each := range network.Standbys {
		fmt.Fprintf(out, "  standby for %s\t%s\n", each.Address, sayStandby(each))
	}
	for _, group := range network.Groups {
		fmt.Fprintf(out, "  group %s\t%s\n", group.Group, strings.Join(group.Machines, ", "))
	}
	c := network.Counters
	fmt.Fprintf(out, "  sent to everyone\t%d broadcast, %d multicast, %d held back by the limit of %d/s\n",
		c["broadcast"], c["multicast"], c["limited"], network.Limit)
	fmt.Fprintf(out, "  delivered\t%d copies here, %d packets to other workers, %d from them, %d by moving addresses\n",
		c["copies"], c["to_workers"], c["from_workers"], c["moving"])
	if c["refused"] > 0 {
		fmt.Fprintf(out, "  refused\t%d claims of addresses that may not move there\n", c["refused"])
	}
}

func watch(ctx context.Context, is config, args []string) error {
	set := flag.NewFlagSet("watch", flag.ContinueOnError)
	asJSON := set.Bool("json", false, "")
	once := set.Bool("once", false, "")
	if _, err := flags(set, args); err != nil {
		return err
	}
	return daemon.Dial(is.socket).Events(ctx, !*once, func(each daemon.Happening) {
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(each)
			return
		}
		at := each.At.Local().Format("15:04:05.000")
		switch each.Kind {
		case "claimed":
			fmt.Printf("%s  %s: %s is now at %s\n", at, each.Network, each.Address, each.Machine)
		case "moved":
			fmt.Printf("%s  %s: %s moved from %s to %s\n", at, each.Network, each.Address, each.Before, each.Machine)
		case "released":
			fmt.Printf("%s  %s: %s is nowhere now (%s had it)\n", at, each.Network, each.Address, each.Machine)
		case "restored":
			fmt.Printf("%s  %s: gave %s its address %s back\n", at, each.Network, each.Machine, each.Address)
		case "ready":
			fmt.Printf("%s  %s: %s is ready to take %s over from %s\n", at, each.Network, each.Machine, each.Address, each.Before)
		case "standby updated":
			fmt.Printf("%s  %s: %s is the same as %s again, and has all the connections of %s\n", at, each.Network, each.Machine, each.Before, each.Address)
		case "took over":
			fmt.Printf("%s  %s: %s took %s over from %s, connections and all\n", at, each.Network, each.Machine, each.Address, each.Before)
		case "standby lost":
			fmt.Printf("%s  %s: the standby %s for %s is gone\n", at, each.Network, each.Machine, each.Address)
		case "standby renewed":
			fmt.Printf("%s  %s: a new standby is made for %s, with the connections that %s does not have\n", at, each.Network, each.Address, each.Machine)
		case "differs":
			fmt.Printf("%s  %s: the two machines of %s answer %s differently: that connection has no standby\n", at, each.Network, each.Address, each.Machine)
		case "refused":
			fmt.Printf("%s  %s: %s wanted %s, which may not move there\n", at, each.Network, each.Machine, each.Address)
		}
	})
}

// label changes Samewire's labels of a network and leaves the others.
func label(ctx context.Context, is config, named string, change func(virtax.Network) (map[string]string, error)) error {
	network, err := is.api.Network(ctx, named)
	if err != nil {
		return err
	}
	if err := is.api.Label(ctx, network.ID, change); err != nil {
		return err
	}
	refresh(ctx, is)
	return nil
}

func one(name, value string) func(virtax.Network) (map[string]string, error) {
	return func(virtax.Network) (map[string]string, error) { return map[string]string{name: value}, nil }
}

// refresh has this worker follow at once. The others, and this one when no daemon answers, follow within seconds.
func refresh(ctx context.Context, is config) {
	_ = daemon.Dial(is.socket).Refresh(ctx)
}

func vip(ctx context.Context, is config, args []string) error {
	if len(args) < 3 || (args[0] != "add" && args[0] != "remove") {
		return usageError("give vip add or vip remove, a network and addresses")
	}
	blocks, err := policy.ParseMoving(strings.Join(args[2:], ","))
	if err != nil {
		return err
	}
	return label(ctx, is, args[1], func(network virtax.Network) (map[string]string, error) {
		now, err := policy.ParseMoving(network.Labels[policy.Moving])
		if err != nil {
			return nil, fmt.Errorf("label %s of the network: %w", policy.Moving, err)
		}
		if args[0] == "add" {
			now, err = policy.ParseMoving(policy.Text(append(now, blocks...)))
			return map[string]string{policy.Moving: policy.Text(now)}, err
		}
		for _, block := range blocks {
			at := slices.Index(now, block)
			if at < 0 {
				return nil, fmt.Errorf("%s is not one of the network's: it has %s", policy.Short(block), policy.Text(now))
			}
			now = slices.Delete(now, at, at+1)
		}
		left, _ := policy.ParseStandbys(network.Labels[policy.Standbys])
		for _, is := range left {
			if !slices.ContainsFunc(now, func(block netip.Prefix) bool { return block.Contains(is.Address) }) {
				return nil, fmt.Errorf("%s has a standby: remove that first, with samewire standby remove", is.Address)
			}
		}
		return map[string]string{policy.Moving: policy.Text(now)}, nil
	})
}

func forks(ctx context.Context, is config, args []string) error {
	set := flag.NewFlagSet("fork", flag.ContinueOnError)
	name := set.String("name", "", "")
	sealed := set.Bool("sealed", false, "")
	asJSON := set.Bool("json", false, "")
	words, err := flags(set, args)
	if err != nil {
		return err
	}
	forker := fork.Forker{
		API: is.api, Refresh: daemon.Dial(is.socket).Refresh, Holding: daemon.Dial(is.socket).Holding,
		Say: func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }, Records: fork.Records,
	}
	if len(words) == 0 {
		return usageError("give the network to fork")
	}
	switch words[0] {
	case "list":
		return listForks(ctx, is, *asJSON)
	case "remove":
		if len(words) != 2 {
			return usageError("give one fork")
		}
		network, err := is.api.Network(ctx, words[1])
		if err != nil {
			return err
		}
		count, err := forker.Remove(ctx, network)
		if err == nil {
			fmt.Printf("removed %s and its %d machines\n", network.Name, count)
		}
		return err
	}
	if len(words) != 1 {
		return usageError("give one network to fork")
	}
	network, err := is.api.Network(ctx, words[0])
	if err != nil {
		return err
	}
	if _, err := daemon.Dial(is.socket).Status(ctx); err != nil {
		return err
	}
	made, err := forker.Make(ctx, network, fork.Options{Name: *name, Sealed: *sealed})
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(made)
	}
	fmt.Printf("%s  %s\n", made.Name, made.Network)
	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(out, "  MACHINE\tID\tADDRESS\tSTILL REACHED AT\n")
	for _, machine := range made.Machines {
		fmt.Fprintf(out, "  %s\t%s\t%s\t%s\n", machine.Name, machine.ID, machine.Address, strings.Join(machine.Kept, ", "))
	}
	_ = out.Flush()
	fmt.Printf("%d machines in %.1f s; the original stood still for %.2f s\n", len(made.Machines), made.Took, made.HeldFor)
	return nil
}

func listForks(ctx context.Context, is config, asJSON bool) error {
	networks, err := is.api.Networks(ctx)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, network := range networks {
		names[network.ID] = network.Name
	}
	type row struct{ ID, Name, Of string }
	rows := []row{}
	for _, network := range networks {
		if of := network.Labels[policy.ForkOf]; of != "" {
			if name := names[of]; name != "" {
				of = name
			}
			rows = append(rows, row{network.ID, network.Name, of})
		}
	}
	if asJSON {
		return printJSON(rows)
	}
	out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(out, "NAME\tID\tFORK OF")
	for _, each := range rows {
		fmt.Fprintf(out, "%s\t%s\t%s\n", each.Name, each.ID, each.Of)
	}
	return out.Flush()
}

const unit = `[Unit]
Description=Samewire: broadcast, multicast and moving addresses for virtax networks
After=network-online.target virtax-worker.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/samewire daemon
Restart=always
RestartSec=1
RuntimeDirectory=samewire
RuntimeDirectoryMode=0755
UMask=0077
LimitMEMLOCK=infinity
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=full
ReadWritePaths=/sys/fs/bpf
PrivateTmp=yes
CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_PERFMON CAP_SYS_RESOURCE CAP_DAC_OVERRIDE

[Install]
WantedBy=multi-user.target
`

func install(ctx context.Context, args []string) error {
	set := flag.NewFlagSet("install", flag.ContinueOnError)
	api := set.String("api", os.Getenv("VIRTAX_API"), "")
	keyFile := set.String("api-key-file", "", "")
	vx := set.String("vx", "", "")
	byDefault := set.String("default", "on", "")
	metrics := set.String("metrics", defaultMetrics, "")
	if words, err := flags(set, args); err != nil {
		return err
	} else if len(words) > 0 {
		return usageError("install takes only flags")
	}
	if os.Geteuid() != 0 {
		return errors.New("installing needs root: run this with sudo")
	}
	if *byDefault != "on" && *byDefault != "off" {
		return usageError("--default is on or off")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		return fmt.Errorf("this host has no /sys/fs/bpf: %w", err)
	}
	key := os.Getenv("VIRTAX_API_KEY")
	if *keyFile != "" {
		text, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		key = strings.TrimSpace(string(text))
	}
	if *api == "" || key == "" {
		// An upgrade keeps the settings that are there.
		if _, err := os.Stat(configFile); err != nil {
			return usageError("give --api and --api-key-file, or set VIRTAX_API and VIRTAX_API_KEY")
		}
	} else if strings.ContainsAny(*api+key+*metrics, "\n\r") {
		return usageError("a setting holds a line break")
	}
	if *vx == "" {
		found, err := exec.LookPath("vx")
		if err != nil {
			if _, have := os.Stat(ownVX); have != nil {
				return errors.New("vx, virtax's command, is not on root's PATH: give its place with --vx")
			}
			found = ownVX
		}
		*vx = found
	}
	if err := copyProgram(*vx, ownVX); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := copyProgram(self, "/usr/local/bin/samewire"); err != nil {
		return err
	}
	if *api != "" && key != "" {
		text := fmt.Sprintf("VIRTAX_API=%s\nVIRTAX_API_KEY=%s\nSAMEWIRE_DEFAULT=%s\nSAMEWIRE_METRICS=%s\n", *api, key, *byDefault, *metrics)
		if err := os.MkdirAll(filepath.Dir(configFile), 0o700); err != nil {
			return err
		}
		if err := replaceFile(configFile, []byte(text), 0o600); err != nil {
			return err
		}
	}
	is, err := readConfig()
	if err != nil {
		return err
	}
	if _, err := is.api.Networks(ctx); err != nil {
		return fmt.Errorf("the settings do not reach virtax's API: %w", err)
	}
	if err := replaceFile("/etc/systemd/system/samewire.service", []byte(unit), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "samewire"}, {"restart", "samewire"}} {
		if out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, out)
		}
	}
	for range 50 {
		if now, err := daemon.Dial(is.socket).Status(ctx); err == nil && now.Running {
			fmt.Printf("Samewire %s runs beside virtax's worker %s.\n", version, now.Worker)
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the service was started and does not run beside a virtax worker yet: see journalctl -u samewire")
}

func uninstall(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstalling needs root: run this with sudo")
	}
	_ = exec.CommandContext(ctx, "systemctl", "disable", "--now", "samewire").Run()
	if err := engine.Remove(engine.Pins); err != nil {
		return err
	}
	for _, path := range []string{"/etc/systemd/system/samewire.service", "/etc/samewire", "/usr/local/lib/samewire", "/usr/local/bin/samewire", "/var/lib/samewire"} {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	fmt.Println("Samewire is gone from this host. The networks' labels stay in virtax.")
	return nil
}

func copyProgram(from, to string) error {
	if from, err := filepath.EvalSymlinks(from); err == nil && from == to {
		return nil
	}
	bytes, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	return replaceFile(to, bytes, 0o755)
}

// replaceFile puts a file in place whole, also over a program that runs.
func replaceFile(path string, bytes []byte, mode os.FileMode) error {
	beside := path + ".new"
	if err := os.WriteFile(beside, bytes, mode); err != nil {
		return err
	}
	if err := os.Chmod(beside, mode); err != nil {
		return err
	}
	return os.Rename(beside, path)
}

func doctor(ctx context.Context, is config) error {
	bad := 0
	check := func(what string, err error, fine string) {
		if err != nil {
			bad++
			fmt.Printf("✗ %s: %v\n", what, err)
			return
		}
		fmt.Printf("✓ %s: %s\n", what, fine)
	}
	if os.Geteuid() != 0 {
		return errors.New("the checks need root: run this with sudo")
	}
	var name syscall.Utsname
	_ = syscall.Uname(&name)
	release := ""
	for _, c := range name.Release {
		if c == 0 {
			break
		}
		release += string(rune(c))
	}
	check("kernel", kernelFits(release), release)
	theirs, err := virtax.OpenMaps(is.pins)
	check("virtax's worker", err, "its maps are of the shape this samewire knows")
	if err == nil {
		state, err := theirs.Read()
		check("virtax's maps", err, "read")
		if err == nil {
			missing := 0
			for tap := range state.Taps {
				if on, err := exists(filepath.Join(engine.Pins, "links", strconv.FormatUint(uint64(tap), 10))); err != nil || !on {
					missing++
				}
			}
			fmt.Printf("  %d machines here, %d of them on networks Samewire is off for or not yet on\n", len(state.Taps), missing)
			if others := len(state.Workers) - 1; others > 0 {
				fmt.Printf("  %d other workers: each must take UDP port %d from this one\n", others, engine.Port)
			}
		}
		theirs.Close()
	}
	_, err = is.api.Networks(ctx)
	check("virtax's API", err, "answers")
	now, err := daemon.Dial(is.socket).Status(ctx)
	check("samewire's daemon", err, "version "+now.Version)
	if err == nil {
		if !now.Running {
			check("the packet programs", errors.New("not loaded: see journalctl -u samewire"), "")
		} else {
			check("the packet programs", nil, "loaded")
		}
		for _, what := range slices.Sorted(maps.Keys(now.Problems)) {
			check(what, errors.New(now.Problems[what]), "")
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d checks failed", bad)
	}
	return nil
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func kernelFits(release string) error {
	var major, minor int
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		return fmt.Errorf("%q is not a kernel release", release)
	}
	if major < 6 || (major == 6 && minor < 17) {
		return fmt.Errorf("%s is older than 6.17, which virtax's workers need", release)
	}
	return nil
}
