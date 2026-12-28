// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/virtax"
)

var everyone = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// whoHas is the question who has `address`, asked as the gateway asks it.
func whoHas(gateway, address virtax.Address) []byte {
	from, own, asked := gateway.Hardware(), gateway.Bytes(), address.Bytes()
	frame := make([]byte, 0, 42)
	frame = append(frame, everyone[:]...)
	frame = append(frame, from[:]...)
	frame = append(frame, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1)
	frame = append(frame, from[:]...)
	frame = append(frame, own[:]...)
	frame = append(frame, 0, 0, 0, 0, 0, 0)
	return append(frame, asked[:]...)
}

// whichGroups is IGMPv3's general question which groups a machine has joined,
// to be answered within a second.
func whichGroups(gateway virtax.Address) []byte {
	from, own := gateway.Hardware(), gateway.Bytes()
	frame := make([]byte, 14+24+12)
	copy(frame, []byte{0x01, 0x00, 0x5e, 0, 0, 1})
	copy(frame[6:], from[:])
	copy(frame[12:], []byte{0x08, 0x00})
	ip := frame[14:38]
	ip[0], ip[1] = 0x46, 0xc0
	binary.BigEndian.PutUint16(ip[2:], 24+12)
	ip[8], ip[9] = 1, unix.IPPROTO_IGMP
	copy(ip[12:], own[:])
	copy(ip[16:], []byte{224, 0, 0, 1})
	copy(ip[20:], []byte{0x94, 0x04, 0, 0}) // the router alert option
	binary.BigEndian.PutUint16(ip[10:], sum(ip))
	igmp := frame[38:]
	igmp[0], igmp[1] = 0x11, 10
	igmp[8], igmp[9] = 2, 60
	binary.BigEndian.PutUint16(igmp[2:], sum(igmp))
	return frame
}

// whereAreYou has a machine say how far it is in a TCP connection: it is sent
// a byte's place that it has long passed, to which every TCP answers.
func whereAreYou(gateway, machine virtax.Address, of engine.FlowKey, passed uint32) []byte {
	to, from := machine.Hardware(), gateway.Hardware()
	frame := make([]byte, 14+20+20)
	copy(frame, to[:])
	copy(frame[6:], from[:])
	copy(frame[12:], []byte{0x08, 0x00})
	ip, tcp := frame[14:34], frame[34:]
	ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 64, unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(ip[2:], 40)
	binary.NativeEndian.PutUint32(ip[12:], of.Client)
	binary.NativeEndian.PutUint32(ip[16:], of.Address)
	binary.BigEndian.PutUint16(ip[10:], sum(ip))
	binary.NativeEndian.PutUint16(tcp, of.ClientPort)
	binary.NativeEndian.PutUint16(tcp[2:], of.Port)
	binary.BigEndian.PutUint32(tcp[4:], passed-1)
	tcp[12], tcp[13] = 5<<4, 0x10
	// The sum is also over the addresses, the protocol and the length.
	over := append([]byte{0, unix.IPPROTO_TCP, 0, 20}, ip[12:20]...)
	binary.BigEndian.PutUint16(tcp[16:], sum(append(over, tcp...)))
	return frame
}

func sum(bytes []byte) uint16 {
	var total uint32
	for i := 0; i+1 < len(bytes); i += 2 {
		total += uint32(binary.BigEndian.Uint16(bytes[i:]))
	}
	for total>>16 != 0 {
		total = total&0xffff + total>>16
	}
	return ^uint16(total)
}

// membership is a group a machine has joined, or left.
type membership struct {
	group  virtax.Address
	joined bool
}

// memberships reads what a machine says of its groups, in any version of IGMP.
func memberships(message []byte) []membership {
	if len(message) < 8 {
		return nil
	}
	group := func(at []byte) virtax.Address { return virtax.Address(binary.LittleEndian.Uint32(at)) }
	switch message[0] {
	case 0x12, 0x16:
		return []membership{{group(message[4:]), true}}
	case 0x17:
		return []membership{{group(message[4:]), false}}
	case 0x22:
	default:
		return nil
	}
	var all []membership
	records := int(binary.BigEndian.Uint16(message[6:]))
	rest := message[8:]
	for ; records > 0 && len(rest) >= 8; records-- {
		sources := int(binary.BigEndian.Uint16(rest[2:]))
		length := 8 + 4*sources + 4*int(rest[1])
		is := group(rest[4:])
		switch kind := rest[0]; kind {
		case 2, 4, 5: // everything but some sources, or new sources
			all = append(all, membership{is, true})
		case 1, 3: // some sources only, and none means it has left
			all = append(all, membership{is, sources > 0})
		}
		if length > len(rest) {
			break
		}
		rest = rest[length:]
	}
	return all
}

// wire sends frames to machines, as if they came from the network.
type wire struct{ socket int }

func openWire() (*wire, error) {
	socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening a packet socket: %w", err)
	}
	return &wire{socket}, nil
}

func (w *wire) send(tap uint32, frame []byte) error {
	return unix.Sendto(w.socket, frame, unix.MSG_DONTWAIT, &unix.SockaddrLinklayer{Ifindex: int(tap), Halen: 6})
}
