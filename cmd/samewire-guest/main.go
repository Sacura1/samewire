// SPDX-License-Identifier: Apache-2.0

// samewire-guest runs once inside a machine: it gives a network device one more
// address, such as the one a forked machine had where it was forked, and says
// so to the network. With @hostname it writes the machine's own name out, and
// with @hostname=NAME it sets it. With @keep=OTHER it stays for a while, and
// when the machine is suddenly called OTHER, it is given the name it had. It
// needs nothing of the machine's image.
package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: samewire-guest [@hostname[=NAME]] [@keep=OTHER] DEVICE=ADDRESS...")
		os.Exit(2)
	}
	for _, arg := range os.Args[1:] {
		if err := keep(arg); err != nil {
			fmt.Fprintf(os.Stderr, "samewire-guest: %s: %v\n", arg, err)
			os.Exit(1)
		}
	}
}

func keep(arg string) error {
	name, text, set := strings.Cut(arg, "=")
	if name == "@hostname" && set {
		return unix.Sethostname([]byte(text))
	}
	if name == "@hostname" {
		is, err := os.Hostname()
		fmt.Println(is)
		return err
	}
	if name == "@keep" {
		return stay(text)
	}
	if name == "@staying" {
		is, other, _ := strings.Cut(text, "=")
		return watch(is, other)
	}
	address, err := netip.ParseAddr(text)
	if err != nil || !address.Is4() {
		return fmt.Errorf("%q is not an IPv4 address", text)
	}
	device, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	bytes := address.As4()
	err = netlink.AddrReplace(device, &netlink.Addr{
		IPNet: &net.IPNet{IP: net.IP(bytes[:]), Mask: net.CIDRMask(32, 32)},
		Flags: unix.IFA_F_NOPREFIXROUTE,
	})
	if err != nil {
		return fmt.Errorf("adding the address: %w", err)
	}
	return announce(device.Attrs().Index, device.Attrs().HardwareAddr, bytes)
}

// staying is for how long the name is kept: until the copy is taken and runs.
// A copy's clock goes on from where it was taken. There it goes soon after it
// has given the name back.
const (
	staying = 2 * time.Minute
	after   = 5 * time.Second
)

// stay leaves a process that keeps the name, and returns once it watches. It
// runs from memory: the file it came from can go at once, and nothing is left to
// be written to the machine's disk, or to that of the copy, when it ends.
func stay(other string) error {
	is, err := os.Hostname()
	if err != nil {
		return err
	}
	program, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	memory, err := unix.MemfdCreate("samewire-guest", unix.MFD_CLOEXEC)
	if err != nil {
		return fmt.Errorf("making room in memory: %w", err)
	}
	file := os.NewFile(uintptr(memory), "samewire-guest")
	defer file.Close()
	if _, err := file.Write(program); err != nil {
		return err
	}
	stays := &exec.Cmd{
		Path: "/proc/self/fd/3", Args: []string{"samewire-guest", "@staying=" + is + "=" + other},
		ExtraFiles: []*os.File{file}, SysProcAttr: &syscall.SysProcAttr{Setsid: true},
	}
	watches, err := stays.StdoutPipe()
	if err != nil {
		return err
	}
	if err := stays.Start(); err != nil {
		return err
	}
	if _, err := watches.Read(make([]byte, 1)); err != nil {
		return fmt.Errorf("the name is not kept: %w", errors.Join(err, stays.Wait()))
	}
	relieve(stays.Args, stays.Process.Pid)
	return nil
}

// relieve ends those that were left earlier for a copy of the same name.
func relieve(args []string, but int) {
	same := strings.Join(args, "\x00") + "\x00"
	processes, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, each := range processes {
		is, err := os.ReadFile(each)
		number, _ := strconv.Atoi(filepath.Base(filepath.Dir(each)))
		if err == nil && string(is) == same && number > 0 && number != but {
			_ = unix.Kill(number, unix.SIGKILL)
		}
	}
}

// watch gives the machine its name back as soon as it is called the other. The
// kernel wakes it for that, before all that has no hurry: hardly anything the
// machine's programs do comes between.
func watch(is, other string) error {
	runtime.LockOSThread()
	_ = unix.SchedSetAttr(0, &unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: unix.SCHED_FIFO, Priority: 50}, 0)
	name, err := unix.Open("/proc/sys/kernel/hostname", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write([]byte{'\n'}); err != nil {
		return err
	}
	_ = os.Stdout.Close()
	for until := time.Now().Add(staying); ; {
		// Looked at before each wait too, as it may have changed by then.
		if now, err := os.Hostname(); err == nil && now == other {
			if err := unix.Sethostname([]byte(is)); err != nil {
				return err
			}
			until = time.Now().Add(after)
		}
		left := time.Until(until)
		if left <= 0 {
			return nil
		}
		waits := []unix.PollFd{{Fd: int32(name), Events: unix.POLLPRI}}
		if _, err := unix.Poll(waits, int(left.Milliseconds())+1); err != nil && err != unix.EINTR {
			return err
		}
	}
}

func announce(index int, hardware net.HardwareAddr, address [4]byte) error {
	socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening a packet socket: %w", err)
	}
	defer unix.Close(socket)
	frame := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	frame = append(frame, hardware...)
	frame = append(frame, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1)
	frame = append(frame, hardware...)
	frame = append(frame, address[:]...)
	frame = append(frame, 0, 0, 0, 0, 0, 0)
	frame = append(frame, address[:]...)
	for range 3 {
		if err := unix.Sendto(socket, frame, 0, &unix.SockaddrLinklayer{Ifindex: index, Halen: 6}); err != nil {
			return fmt.Errorf("announcing the address: %w", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}
