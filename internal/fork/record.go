// SPDX-License-Identifier: Apache-2.0

package fork

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Records is where a fork in the making is written down.
const Records = "/var/lib/samewire/forks"

const recordEnds = ".fork"

// How long what a killed maker had asked for may still take.
var settles = time.Second

// A record says what a fork in the making has done, one step a line, and is
// locked for as long as its maker lives. However the maker ends, the kernel
// lets go of the lock: a record that nobody has locked is of a fork that will
// not be finished, and the daemon takes back what it did.
type record struct {
	mutex sync.Mutex
	file  *os.File
	path  string
}

type step struct {
	Do string `json:"do"` // holding, letGo, name, or what was made: point, disk, network, machine
	ID string `json:"id"`
}

func newRecord(directory string) (*record, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	// It gets the name the daemon looks for once it is locked.
	file, err := os.CreateTemp(directory, "new-*")
	if err != nil {
		return nil, err
	}
	path := file.Name() + recordEnds
	err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		_ = os.Remove(file.Name())
		_ = file.Close()
		return nil, err
	}
	return &record{file: file, path: path}, nil
}

func (r *record) note(do, id string) error {
	if r == nil {
		return nil
	}
	line, err := json.Marshal(step{do, id})
	if err != nil {
		return err
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if _, err := r.file.Write(append(line, '\n')); err != nil {
		return err
	}
	return r.file.Sync()
}

// done removes the record: there is nothing to take back any more.
func (r *record) done() {
	_ = os.Remove(r.path)
	_ = r.file.Close()
}

// unfinished is what a record's steps leave to be taken back.
type unfinished struct {
	name string
	of   []string // the names of the machines it copied, which may be gone since
	held []string
	made map[string][]string
}

func readRecord(bytesOf []byte) unfinished {
	left := unfinished{made: map[string][]string{}}
	for lines := bufio.NewScanner(bytes.NewReader(bytesOf)); lines.Scan(); {
		var is step
		// The last line may have been cut off with its writer.
		if json.Unmarshal(lines.Bytes(), &is) != nil || is.ID == "" {
			continue
		}
		switch is.Do {
		case "name":
			left.name = is.ID
		case "holding":
			left.held = append(left.held, is.ID)
		case "letGo":
			left.held = slices.DeleteFunc(left.held, func(id string) bool { return id == is.ID })
		default:
			left.made[is.Do] = append(left.made[is.Do], is.ID)
		}
	}
	return left
}

// Recover takes back every fork whose maker ended before it was done, and
// gives how many there were. What fails stays recorded, for the next time.
func (f Forker) Recover(ctx context.Context, directory string) (int, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	recovered := 0
	var failures []error
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), recordEnds) {
			continue
		}
		file, err := os.Open(filepath.Join(directory, entry.Name()))
		if err != nil {
			continue
		}
		if unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			if err := f.takeBack(ctx, file.Name()); err != nil {
				failures = append(failures, err)
			} else {
				recovered++
			}
		}
		_ = file.Close()
	}
	return recovered, errors.Join(failures...)
}

func (f Forker) takeBack(ctx context.Context, path string) error {
	read, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // finished between the listing and now
	}
	if err != nil {
		return err
	}
	left := readRecord(read)
	// Twice: what the maker had asked for last may still be under way.
	for range 2 {
		if err := f.letGo(ctx, left.held); err != nil {
			return err
		}
		time.Sleep(settles)
	}
	if err := f.findMade(ctx, &left); err != nil {
		return err
	}
	if ids := left.made["machine"]; f.Stays != nil && len(ids) > 0 {
		machines, err := f.API.Machines(ctx)
		if err != nil {
			return err
		}
		left.made["machine"] = slices.DeleteFunc(ids, func(id string) bool {
			return slices.ContainsFunc(machines, func(is virtax.Machine) bool { return is.ID == id && f.Stays(is) })
		})
	}
	undo := &undoing{made: left.made}
	undo.all(ctx, f)
	if len(left.made["machine"]) > 0 {
		machines, err := f.API.Machines(ctx)
		if err != nil {
			return err
		}
		for _, is := range machines {
			if slices.Contains(left.made["machine"], is.ID) {
				return fmt.Errorf("%s could not be removed yet: it is %s on %s", is.Name, is.Phase, cmp.Or(is.Worker, "no worker"))
			}
		}
	}
	return os.Remove(path)
}

// letGo resumes those of the machines that are paused.
func (f Forker) letGo(ctx context.Context, held []string) error {
	if len(held) == 0 {
		return nil
	}
	machines, err := f.API.Machines(ctx)
	if err != nil {
		return err
	}
	machines = slices.DeleteFunc(machines, func(is virtax.Machine) bool {
		return is.Phase != "paused" || !slices.Contains(held, is.ID)
	})
	return all(machines, func(is virtax.Machine) error {
		_, err := f.API.Run(ctx, nil, "machine", "resume", is.ID, "--wait")
		if err == nil {
			f.Say("%s was held still by a fork that was not finished: it goes on", is.Name)
		}
		return err
	})
}

// takeAllBack removes what was made, and what virtax made and could not tell
// of: a maker that is stopped, or whose machine dies, does not wait for the
// answer to what it asked for last, and virtax finishes it all the same.
func (f Forker) takeAllBack(ctx context.Context, undo *undoing, name string, forked []*one) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	left := unfinished{name: name, made: undo.made}
	if left.made == nil {
		left.made = map[string][]string{}
	}
	for _, each := range forked {
		left.of = append(left.of, each.machine.Name)
	}
	// Twice: it may still be under way.
	for range 2 {
		time.Sleep(settles)
		if err := f.findMade(ctx, &left); err != nil {
			f.Say("some of what was made for %s may be left behind (%v)", name, err)
		}
		(&undoing{made: left.made}).all(ctx, f)
		left.made = map[string][]string{}
	}
}

// findMade adds what was asked for and not written down any more. No two
// forks have the same name, so all that has the name is this one's.
func (f Forker) findMade(ctx context.Context, left *unfinished) error {
	if left.name == "" {
		return nil
	}
	add := func(kind, id string) {
		if !slices.Contains(left.made[kind], id) {
			left.made[kind] = append(left.made[kind], id)
		}
	}
	machines, err := f.API.Machines(ctx)
	if err != nil {
		return err
	}
	of := slices.Clone(left.of)
	for _, is := range machines {
		of = append(of, is.Name)
		if is.Labels[made] == left.name {
			add("machine", is.ID)
		}
	}
	var points struct {
		Points []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"points"`
	}
	if err := f.API.Ask(ctx, &points, "point", "list"); err != nil {
		return err
	}
	for _, point := range points.Points {
		if slices.ContainsFunc(of, func(name string) bool {
			return point.Name == left.name+"-"+name || point.Name == left.name+warmName+name
		}) {
			add("point", point.ID)
		}
	}
	networks, err := f.API.Networks(ctx)
	if err != nil {
		return err
	}
	for _, is := range networks {
		if is.Labels[policy.ForkOf] != "" && is.Name == left.name {
			add("network", is.ID)
		}
	}
	var disks struct {
		Disks []struct {
			ID     string            `json:"id"`
			Labels map[string]string `json:"labels"`
		} `json:"disks"`
	}
	if err := f.API.Ask(ctx, &disks, "disk", "list"); err != nil {
		return err
	}
	for _, is := range disks.Disks {
		if is.Labels[made] == left.name {
			add("disk", is.ID)
		}
	}
	return nil
}

// nameIsFree says whether a fork may have the name.
func (f Forker) nameIsFree(ctx context.Context, name string) error {
	networks, err := f.API.Networks(ctx)
	if err != nil {
		return err
	}
	for _, is := range networks {
		if is.Name == name {
			return fmt.Errorf("there is a network named %s already: give the fork another name with --name", name)
		}
	}
	return nil
}
