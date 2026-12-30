// SPDX-License-Identifier: Apache-2.0

// Command twins has a machine and its copy the same again, some times, and
// compares all of their memory and disks afterwards, byte for byte.
//
//	twins [-times N] [-compare] MACHINE COPY
//
// With -late it only looks that a copy which was told to go on is not held still
// by an order from before that, which comes later. The copy is none any more then.
// With -pid it prints the process of MACHINE's monitor, for test/kills.sh to kill.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/Sacura1/samewire/internal/twin"
)

const page = 4096

func main() {
	log.SetFlags(0)
	times := flag.Int("times", 1, "how often")
	wait := flag.Duration("wait", time.Second, "how long to wait before each")
	compare := flag.Bool("compare", false, "pause both on it at the last and compare all they have")
	size := flag.Uint64("memory", 512<<20, "the machine's memory, for -compare")
	disk := flag.Uint64("disk", 1<<30, "how much of the boot disk to compare")
	late := flag.Bool("late", false, "look that a copy that goes on refuses to be held still")
	only := flag.Bool("mark", false, "only mark MACHINE, which is paused right after its point was taken, and print the mark")
	pid := flag.Bool("pid", false, "print the process id of MACHINE's monitor")
	since := flag.Uint64("since", 0, "the mark that -mark printed")
	flag.Parse()
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	if *pid {
		fmt.Println(processOf(ctx, flag.Arg(0)))
		return
	}
	find := func(id string) *twin.Monitor {
		is, err := twin.Find(ctx, twin.Sockets, id)
		if err != nil {
			log.Fatal(err)
		}
		return is
	}
	machine := find(flag.Arg(0))
	if *only {
		of, err := machine.Mark(ctx, &twin.MarkRequest{SinceMade: false})
		if err != nil {
			log.Fatal("marking the machine: ", twin.Plain(err))
		}
		fmt.Println(of.Mark)
		return
	}
	copied := find(flag.Arg(1))
	at, err := copied.Mark(ctx, &twin.MarkRequest{SinceMade: true})
	if err != nil {
		log.Fatal("marking the copy: ", twin.Plain(err))
	}
	if *late {
		// One whose caller gives up at once, and the word to go on right behind it.
		short, stop := context.WithTimeout(ctx, 3*time.Millisecond)
		_, halts := copied.Halt(short, &twin.HaltRequest{Mark: at.Mark})
		stop()
		if _, err := copied.GoOn(ctx, &twin.GoOnRequest{}); err != nil {
			log.Fatal("having the copy go on: ", err)
		}
		again, err := copied.Halt(ctx, &twin.HaltRequest{Mark: at.Mark})
		if status.Code(err) != codes.FailedPrecondition {
			log.Fatalf("it was held still after it had been told to go on: %v %v", again, err)
		}
		fmt.Printf("the first order: %v; the late one was refused: %v\n", halts, err)
		return
	}
	marks := [2]uint64{*since, at.Mark}
	for i := range *times {
		time.Sleep(*wait)
		last := *compare && i == *times-1
		began := time.Now()
		halted, err := copied.Halt(ctx, &twin.HaltRequest{Mark: marks[1]})
		if err != nil {
			log.Fatal("halting the copy: ", err)
		}
		halting := time.Since(began)
		from, err := machine.Capture(ctx, &twin.CaptureRequest{Mark: marks[0], Memory: halted.Memory, Disks: halted.Disks})
		if err != nil {
			log.Fatal("capturing: ", err)
		}
		to, err := copied.Renew(ctx)
		if err != nil {
			log.Fatal("renewing: ", err)
		}
		var still, bytes, zeros uint64
		renewed, err := twin.Copy(from, to, func(is *twin.Captured) {
			if state := is.GetState(); state != nil {
				still, marks[0] = state.StillUs, state.Mark
				state.Paused = last
			}
			bytes += uint64(len(is.GetPiece().GetData()))
			for _, run := range is.GetPiece().GetZeros() {
				zeros += run.Size
			}
		})
		if err != nil {
			log.Fatal("copying: ", err)
		}
		marks[1] = renewed.Mark
		fmt.Printf("all=%.1fms halted=%.1fms still=%.1fms laid=%.1fms started=%.1fms sent=%.1fMB zeros=%.1fMB\n",
			float64(time.Since(began).Microseconds())/1000, float64(halting.Microseconds())/1000, float64(still)/1000,
			float64(renewed.LaidUs)/1000, float64(renewed.StartedUs)/1000, float64(bytes)/1e6, float64(zeros)/1e6)
	}
	if !*compare {
		return
	}
	// Both went on after the last capture: virtax does not leave the copy
	// paused. What they wrote since is told by their marks, and may differ.
	// All else may not.
	for _, id := range flag.Args() {
		if said, err := exec.Command("vx", "machine", "pause", id, "--wait").CombinedOutput(); err != nil {
			log.Fatalf("pausing %s: %v: %s", id, err, said)
		}
	}
	one, wrote := all(ctx, machine, marks[0], *size, *disk)
	two, wroteToo := all(ctx, copied, marks[1], *size, *disk)
	differ := map[string][]uint64{}
	compared := 0
	for name, sums := range one {
		if len(sums) != len(two[name]) {
			log.Fatalf("%q: %d pages and %d", name, len(sums), len(two[name]))
		}
		for at := range sums {
			if wrote[name][uint64(at)] || wroteToo[name][uint64(at)] {
				continue
			}
			compared++
			if sums[at] != two[name][at] {
				differ[name] = append(differ[name], uint64(at))
			}
		}
	}
	fmt.Printf("compared %d of the pages of 4 KiB, %d of memory and %d of disk the same but for what differs below; written since and left out: %d and %d by the machine, %d and %d by the copy\n",
		compared, len(one[""]), len(one["boot"]), len(wrote[""]), len(wrote["boot"]), len(wroteToo[""]), len(wroteToo["boot"]))
	for _, name := range slices.Sorted(maps.Keys(differ)) {
		fmt.Printf("differ in %q: %d, the first at %#x\n", name, len(differ[name]), differ[name][:min(12, len(differ[name]))])
	}
}

// processOf gives the process that serves the socket of a machine's monitor.
func processOf(ctx context.Context, id string) int32 {
	sockets, _ := filepath.Glob(filepath.Join(twin.Sockets, "*.sock"))
	for _, socket := range sockets {
		link, err := grpc.NewClient("unix:"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			log.Fatal(err)
		}
		asking, stop := context.WithTimeout(ctx, time.Second)
		answer, err := twin.NewVmmClient(link).Holding(asking, &twin.HoldingRequest{})
		stop()
		_ = link.Close()
		if err != nil || answer.GetBusy().GetHolding().GetId() != id {
			continue
		}
		conn, err := net.Dial("unix", socket)
		if err != nil {
			log.Fatal(err)
		}
		defer conn.Close()
		raw, err := conn.(*net.UnixConn).SyscallConn()
		if err != nil {
			log.Fatal(err)
		}
		var peer *unix.Ucred
		if ctl := raw.Control(func(fd uintptr) { peer, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); ctl != nil || err != nil {
			log.Fatal("whose socket that is: ", ctl, err)
		}
		return peer.Pid
	}
	log.Fatalf("%s: no monitor here has it", id)
	return 0
}

// all sums up every page a machine has, and says which it wrote since the mark.
func all(ctx context.Context, of *twin.Monitor, mark, size, disk uint64) (map[string][][32]byte, map[string]map[uint64]bool) {
	read := func(memory []*twin.Run, disks []*twin.DiskRuns, each func(string, uint64, []byte)) uint64 {
		from, err := of.Capture(ctx, &twin.CaptureRequest{Mark: mark, Memory: memory, Disks: disks})
		if err != nil {
			log.Fatal(err)
		}
		next := uint64(0)
		zeros := make([]byte, page)
		for {
			is, err := from.Recv()
			if errors.Is(err, io.EOF) {
				return next
			}
			if err != nil {
				log.Fatal(err)
			}
			if state := is.GetState(); state != nil {
				next = state.Mark
			}
			piece, at := is.GetPiece(), uint64(0)
			for _, run := range piece.GetRuns() {
				for i := uint64(0); i < run.Size; i += page {
					each(piece.Block, (run.At+i)/page, piece.Data[at+i:min(at+i+page, uint64(len(piece.Data)))])
				}
				at += run.Size
			}
			for _, run := range piece.GetZeros() {
				for i := uint64(0); i < run.Size; i += page {
					each(piece.Block, (run.At+i)/page, zeros)
				}
			}
		}
	}
	wrote := map[string]map[uint64]bool{"": {}, "boot": {}}
	read(nil, nil, func(name string, at uint64, _ []byte) { wrote[name][at] = true })
	sums := map[string][][32]byte{"": make([][32]byte, size/page), "boot": make([][32]byte, disk/page)}
	read([]*twin.Run{{At: 0, Size: size}}, []*twin.DiskRuns{{Block: "boot", Runs: []*twin.Run{{At: 0, Size: disk}}}},
		func(name string, at uint64, bytes []byte) {
			if at < uint64(len(sums[name])) {
				sums[name][at] = sha256.Sum256(bytes)
			}
		})
	return sums, wrote
}
