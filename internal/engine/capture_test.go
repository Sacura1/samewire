// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// capture keeps the TCP headers that a machine has sent and been sent, for when
// a test has failed.
type capture struct {
	name  string
	mutex sync.Mutex
	lines map[uint16][]string // by the client's port
}

func (b *box) capture(t *testing.T) *capture {
	c := &capture{name: b.name, lines: map[uint16][]string{}}
	var fd int
	if err := in(b.space, func() (err error) {
		fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(binary.NativeEndian.Uint16([]byte{0, 3})))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200000})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		defer unix.Close(fd)
		packet := make([]byte, 200)
		for {
			select {
			case <-done:
				return
			default:
			}
			n, from, err := unix.Recvfrom(fd, packet, unix.MSG_TRUNC)
			if err != nil || n < 54 || packet[12] != 8 || packet[13] != 0 || packet[23] != 6 {
				continue
			}
			way := "in "
			if at, is := from.(*unix.SockaddrLinklayer); is && at.Pkttype == unix.PACKET_OUTGOING {
				way = "out"
			}
			tcp := packet[34:]
			port := binary.BigEndian.Uint16(tcp)
			if port == 80 {
				port = binary.BigEndian.Uint16(tcp[2:])
			}
			head := int(tcp[12]>>4) * 4
			line := fmt.Sprintf("%s %s seq %d+%d ack %d window %d flags %#x options %x", time.Now().Format("05.000"), way, binary.BigEndian.Uint32(tcp[4:]),
				int(binary.BigEndian.Uint16(packet[16:]))-20-head, binary.BigEndian.Uint32(tcp[8:]), binary.BigEndian.Uint16(tcp[14:]), tcp[13], tcp[20:min(head, 60)])
			c.mutex.Lock()
			if c.lines[port] = append(c.lines[port], line); len(c.lines[port]) > 400 {
				c.lines[port] = c.lines[port][200:]
			}
			c.mutex.Unlock()
		}
	}()
	return c
}

func (c *capture) tell(t *testing.T, port, last int) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	all := c.lines[uint16(port)]
	for _, line := range all[max(0, len(all)-last):] {
		t.Logf("   %s %s", c.name, line)
	}
}
