// SPDX-License-Identifier: Apache-2.0

// samewire-guest runs once inside a machine: it gives a network device one more
// address, such as the one a forked machine had where it was forked, and says
// so to the network. With @hostname it writes the machine's own name out, and
// with @hostname=NAME it sets it. It needs nothing of the machine's image.
package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: samewire-guest [@hostname[=NAME]] DEVICE=ADDRESS...")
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
