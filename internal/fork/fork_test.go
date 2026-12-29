// SPDX-License-Identifier: Apache-2.0

package fork

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// This program is its own stand-in for vx: called with standInFor set, it
// answers as vx does, from a cluster kept in a file. It can be told to kill
// the process that called it, before or after it does the nth thing asked.
const (
	standInFor = "SAMEWIRE_TEST_CLUSTER"
	makeHere   = "SAMEWIRE_TEST_MAKE"
	killAt     = "SAMEWIRE_TEST_KILL_AT"
	stopOnly   = "SAMEWIRE_TEST_STOP" // the caller is asked to stop, and not killed
)

type thing struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Labels  map[string]string `json:"labels"`
	Phase   string            `json:"phase,omitempty"`
	Ready   bool              `json:"ready"`
	Shape   any               `json:"shape,omitempty"`
	Disks   any               `json:"disks,omitempty"`
	Paused  int               `json:"timesPaused"`
	AllHeld bool              `json:"allHeld"` // a point: taken while every machine was paused
}

type cluster struct {
	Calls  int
	Next   int
	Away   string // a machine whose worker does not answer
	Things map[string][]*thing
}

func TestMain(m *testing.M) {
	switch {
	case os.Getenv(makeHere) != "":
		directory := os.Getenv(makeHere)
		settles = 200 * time.Millisecond
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGUSR1)
		defer cancel()
		_, err := forkerFor(directory).Make(ctx, virtax.Network{ID: "net_web", Name: "web"}, Options{Name: "copy"})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	case os.Getenv(standInFor) != "" && len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-test."):
		standIn(os.Getenv(standInFor), os.Args[1:])
	}
	settles = 200 * time.Millisecond
	os.Exit(m.Run())
}

func standIn(path string, args []string) {
	lock, err := os.Open(filepath.Dir(path))
	must(err)
	must(unix.Flock(int(lock.Fd()), unix.LOCK_EX))
	is := readCluster(path)
	is.Calls++
	at, _ := strconv.Atoi(os.Getenv(killAt))
	kill := func() {
		if os.Getenv(stopOnly) == "" {
			must(syscall.Kill(syscall.Getppid(), syscall.SIGKILL))
			return
		}
		must(syscall.Kill(syscall.Getppid(), syscall.SIGUSR1))
		time.Sleep(100 * time.Millisecond) // the caller does not wait for the answer
	}
	if at == -is.Calls {
		kill() // it is killed, and what it asked for is not done
		if os.Getenv(stopOnly) == "" {
			writeCluster(path, is)
			os.Exit(1)
		}
	}
	if is.Away != "" && slices.Contains(args, is.Away) {
		fmt.Fprintln(os.Stderr, "error: its worker does not answer")
		os.Exit(3)
	}
	answer := is.do(args)
	writeCluster(path, is)
	if at == is.Calls {
		kill() // it is killed, and what it asked for is done
	}
	must(json.NewEncoder(os.Stdout).Encode(answer))
	os.Exit(0)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "stand-in:", err)
		os.Exit(1)
	}
}

func readCluster(path string) *cluster {
	is := new(cluster)
	text, err := os.ReadFile(path)
	must(err)
	must(json.Unmarshal(text, is))
	return is
}

func writeCluster(path string, is *cluster) {
	text, err := json.Marshal(is)
	must(err)
	// Whoever is stopped here leaves the old one or the new one.
	must(os.WriteFile(path+".new", text, 0o600))
	must(os.Rename(path+".new", path))
}

func (c *cluster) find(kind, id string) *thing {
	for _, is := range c.Things[kind] {
		if is.ID == id {
			return is
		}
	}
	must(fmt.Errorf("no %s %s", kind, id))
	return nil
}

func (c *cluster) make(kind string, args []string) *thing {
	c.Next++
	is := &thing{ID: fmt.Sprintf("%s_%d", kind, c.Next), Labels: map[string]string{}, Ready: true}
	for i := range len(args) - 1 {
		switch args[i] {
		case "--name":
			is.Name = args[i+1]
		case "--label":
			name, value, _ := strings.Cut(args[i+1], "=")
			is.Labels[name] = value
		}
	}
	c.Things[kind] = append(c.Things[kind], is)
	return is
}

func (c *cluster) do(args []string) any {
	kind, verb := args[0], args[1]
	switch kind + " " + verb {
	case "machine list", "network list", "disk list", "point list":
		return map[string]any{kind + "s": c.Things[kind]}
	case "machine pause":
		is := c.find(kind, args[2])
		is.Phase = "paused"
		is.Paused++
	case "machine resume":
		c.find(kind, args[2]).Phase = "running"
	case "machine stop":
		c.find(kind, args[2]).Phase = "stopped"
	case "machine capture":
		is := c.make("point", args)
		disk := c.make("disk", nil)
		is.Disks = []map[string]string{{"name": "boot", "disk": disk.ID}}
		is.AllHeld = !slices.ContainsFunc(c.Things["machine"], func(is *thing) bool { return is.Phase != "paused" })
		return is
	case "point get", "machine get":
		return c.find(kind, args[2])
	case "disk copy", "network create":
		return c.make(kind, args)
	case "machine create":
		is := c.make(kind, args)
		network := ""
		for i := range args {
			if args[i] == "--net" {
				_, network, _ = strings.Cut(args[i+1], "=")
			}
		}
		is.Phase = "running"
		is.Shape = shape(network, fmt.Sprintf("10.64.0.%d", c.Next), args[2])
		return is
	case "point remove":
		// Its own disk goes with it.
		disks, _ := c.find(kind, args[2]).Disks.([]any)
		for _, disk := range disks {
			c.remove("disk", disk.(map[string]any)["disk"].(string))
		}
		c.remove(kind, args[2])
	case "machine remove":
		c.remove("disk", c.find(kind, args[2]).Shape.(map[string]any)["devices"].([]any)[1].(map[string]any)["disk"].(string))
		c.remove(kind, args[2])
	case "disk remove", "network remove":
		c.remove(kind, args[2])
	}
	return map[string]any{}
}

func (c *cluster) remove(kind, id string) {
	c.find(kind, id)
	c.Things[kind] = slices.DeleteFunc(c.Things[kind], func(is *thing) bool { return is.ID == id })
}

func shape(network, address, disk string) any {
	return map[string]any{"kind": "oci", "devices": []map[string]any{
		{"name": "eth0", "kind": "net", "network": network, "address": address},
		{"name": "boot", "kind": "block", "disk": disk},
	}}
}

func newCluster(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	is := &cluster{Things: map[string][]*thing{"network": {{ID: "net_web", Name: "web"}}}}
	for i := range 3 {
		disk := fmt.Sprintf("disk_own%d", i)
		is.Things["disk"] = append(is.Things["disk"], &thing{ID: disk})
		is.Things["machine"] = append(is.Things["machine"], &thing{
			ID: fmt.Sprintf("mch_%d", i), Name: fmt.Sprintf("m%d", i), Phase: "running",
			Shape: shape("net_web", fmt.Sprintf("10.64.0.%d", 200+i), disk),
		})
	}
	writeCluster(filepath.Join(directory, "cluster"), is)
	return directory
}

func forkerFor(directory string) Forker {
	self, err := os.Executable()
	must(err)
	return Forker{
		API:     virtax.API{Path: self, Env: []string{standInFor + "=" + filepath.Join(directory, "cluster"), makeHere + "="}},
		Refresh: func(context.Context) error { return nil },
		Holding: func(context.Context) (map[string][]netip.Addr, error) {
			return map[string][]netip.Addr{"10.64.0.200": {netip.MustParseAddr("192.168.1.10")}}, nil
		},
		Say:     func(string, ...any) {},
		Records: filepath.Join(directory, "forks"),
	}
}

func count(is *cluster) string {
	return fmt.Sprintf("%d machines, %d disks, %d networks, %d points",
		len(is.Things["machine"]), len(is.Things["disk"]), len(is.Things["network"]), len(is.Things["point"]))
}

func records(t *testing.T, directory string) int {
	entries, err := os.ReadDir(filepath.Join(directory, "forks"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return len(entries)
}

func TestForkCopiesAtOneInstant(t *testing.T) {
	directory := newCluster(t)
	made, err := forkerFor(directory).Make(t.Context(), virtax.Network{ID: "net_web", Name: "web"}, Options{Name: "copy"})
	if err != nil {
		t.Fatal(err)
	}
	is := readCluster(filepath.Join(directory, "cluster"))
	if got := count(is); got != "6 machines, 6 disks, 2 networks, 0 points" {
		t.Errorf("the cluster has %s", got)
	}
	for _, machine := range is.Things["machine"] {
		if machine.Phase != "running" {
			t.Errorf("%s is %s", machine.Name, machine.Phase)
		}
		if strings.HasPrefix(machine.Name, "copy-") && machine.Labels[policy.Kept] == "" {
			t.Errorf("%s does not know its former address", machine.Name)
		}
	}
	if len(made.Machines) != 3 || !slices.Equal(made.Machines[0].Kept, []string{"10.64.0.200", "192.168.1.10"}) {
		t.Errorf("made %+v", made.Machines)
	}
	if left := records(t, directory); left != 0 {
		t.Errorf("%d records are left", left)
	}
	if _, err := forkerFor(directory).Make(t.Context(), virtax.Network{ID: "net_web", Name: "web"}, Options{Name: "copy"}); err == nil {
		t.Error("a second fork got the same name")
	}
}

func TestPointsAreTakenWhileAllAreHeld(t *testing.T) {
	directory := newCluster(t)
	forker := forkerFor(directory)
	seen := 0
	forker.Say = func(format string, _ ...any) {
		if strings.HasPrefix(format, "captured") {
			for _, point := range readCluster(filepath.Join(directory, "cluster")).Things["point"] {
				if !strings.Contains(point.Name, warmName) && point.AllHeld {
					seen++
				}
			}
		}
	}
	if _, err := forker.Make(t.Context(), virtax.Network{ID: "net_web", Name: "web"}, Options{Name: "copy"}); err != nil {
		t.Fatal(err)
	}
	if seen != 3 {
		t.Errorf("%d of 3 points were taken while every machine was held", seen)
	}
}

// Kills the maker at every thing it asks virtax for, once before it is done
// and once after. Whatever the moment, the machines go on and nothing is left.
func TestKilledAtEveryStep(t *testing.T) {
	directory := newCluster(t)
	if err := maker(directory, 0).Run(); err != nil {
		t.Fatal(err)
	}
	steps := readCluster(filepath.Join(directory, "cluster")).Calls
	if steps < 30 {
		t.Fatalf("a fork asks for %d things: the stand-in misses some", steps)
	}
	for step := 1; step <= steps; step++ {
		for _, at := range []int{-step, step} {
			t.Run(strconv.Itoa(at), func(t *testing.T) {
				t.Parallel()
				directory := newCluster(t)
				_ = maker(directory, at).Run()
				if records(t, directory) == 0 {
					return // it was done, or had not begun
				}
				forker := forkerFor(directory)
				// As the daemon does: a program the maker was just starting
				// may have the lock a moment longer.
				for try := 0; records(t, directory) > 0; try++ {
					if _, err := forker.Recover(t.Context(), forker.Records); err != nil || try == 100 {
						t.Fatalf("not taken back after %d tries: %v", try, err)
					}
					time.Sleep(10 * time.Millisecond)
				}
				is := readCluster(filepath.Join(directory, "cluster"))
				for _, machine := range is.Things["machine"] {
					if machine.Phase != "running" {
						t.Errorf("%s is left %s", machine.Name, machine.Phase)
					}
				}
				if got := count(is); got != "3 machines, 3 disks, 1 networks, 0 points" {
					t.Errorf("left: %s", got)
				}
			})
		}
	}
}

// Asks the maker to stop at every thing it asks virtax for. It removes what was
// made itself, also when it did not wait for the answer that tells what it was.
func TestStoppedAtEveryStep(t *testing.T) {
	directory := newCluster(t)
	if err := maker(directory, 0).Run(); err != nil {
		t.Fatal(err)
	}
	steps := readCluster(filepath.Join(directory, "cluster")).Calls
	for step := 1; step <= steps; step++ {
		for _, at := range []int{-step, step} {
			t.Run(strconv.Itoa(at), func(t *testing.T) {
				t.Parallel()
				directory := newCluster(t)
				stopped := maker(directory, at)
				stopped.Env = append(stopped.Env, stopOnly+"=1")
				if stopped.Run() == nil {
					return // it was done
				}
				is := readCluster(filepath.Join(directory, "cluster"))
				for _, machine := range is.Things["machine"] {
					if machine.Phase != "running" {
						t.Errorf("%s is left %s", machine.Name, machine.Phase)
					}
				}
				if got := count(is); got != "3 machines, 3 disks, 1 networks, 0 points" {
					t.Errorf("left: %s", got)
				}
			})
		}
	}
}

func maker(directory string, at int) *exec.Cmd {
	self, err := os.Executable()
	must(err)
	command := exec.Command(self)
	command.Env = append(os.Environ(), makeHere+"="+directory, killAt+"="+strconv.Itoa(at))
	return command
}

func TestRecordOfALivingMakerIsLeftAlone(t *testing.T) {
	directory := newCluster(t)
	forker := forkerFor(directory)
	is, err := newRecord(forker.Records)
	if err != nil {
		t.Fatal(err)
	}
	if err := is.note("holding", "mch_0"); err != nil {
		t.Fatal(err)
	}
	if count, err := forker.Recover(t.Context(), forker.Records); count != 0 || err != nil {
		t.Errorf("recovered %d (%v) from a fork that is being made", count, err)
	}
	is.done()
}

func TestRecordCutOffInTheMiddle(t *testing.T) {
	left := readRecord([]byte(`{"do":"name","id":"copy"}
{"do":"holding","id":"a"}
{"do":"holding","id":"b"}
{"do":"letGo","id":"a"}
{"do":"disk","id":"d1"}
{"do":"disk","i`))
	if left.name != "copy" || !slices.Equal(left.held, []string{"b"}) || !slices.Equal(left.made["disk"], []string{"d1"}) {
		t.Errorf("read %+v", left)
	}
}

// A standby whose worker has failed is removed when that is back, and not forgotten.
func TestDismissedWhileItsWorkerIsAway(t *testing.T) {
	directory := newCluster(t)
	path := filepath.Join(directory, "cluster")
	is := readCluster(path)
	id := is.Things["machine"][0].ID
	is.Away = id
	writeCluster(path, is)
	forker := forkerFor(directory)
	if err := forker.Dismiss(t.Context(), id); err == nil {
		t.Fatal("it was removed from a worker that does not answer")
	}
	dismissed := Dismissed(forker.Records)
	if count, err := forker.Recover(t.Context(), dismissed); count != 0 || err == nil {
		t.Errorf("%d were removed (%v)", count, err)
	}
	is = readCluster(path)
	is.Away = ""
	writeCluster(path, is)
	if count, err := forker.Recover(t.Context(), dismissed); count != 1 || err != nil {
		t.Errorf("%d were removed (%v) once the worker was back", count, err)
	}
	if got := count(readCluster(path)); !strings.HasPrefix(got, "2 machines, 2 disks") {
		t.Errorf("left: %s", got)
	}
	if count, err := forker.Recover(t.Context(), dismissed); count != 0 || err != nil {
		t.Errorf("%d were removed again (%v)", count, err)
	}
}
