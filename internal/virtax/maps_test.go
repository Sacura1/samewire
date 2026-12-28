// SPDX-License-Identifier: Apache-2.0

package virtax

import (
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestTheNumberOfANetworkIsVirtaxs(t *testing.T) {
	// The published test vectors of 64-bit FNV-1a.
	for text, want := range map[string]uint64{"": 0xcbf29ce484222325, "a": 0xaf63dc4c8601ec8c, "foobar": 0x85944171f73967e8} {
		if got := Number(text); got != want {
			t.Errorf("Number(%q) = %#x, want %#x", text, got, want)
		}
	}
}

func TestAnAddressIsHeldInPacketOrder(t *testing.T) {
	a := AddressOf(netip.MustParseAddr("10.200.0.5"))
	if a.Bytes() != [4]byte{10, 200, 0, 5} || a.String() != "10.200.0.5" {
		t.Fatalf("got %v %s", a.Bytes(), a)
	}
	if a.Hardware() != [6]byte{2, 0, 10, 200, 0, 5} {
		t.Fatalf("got %x", a.Hardware())
	}
	config := Config{Gateway: AddressOf(netip.MustParseAddr("10.200.0.1")), Mask: AddressOf(netip.MustParseAddr("255.255.0.0"))}
	if got := config.Broadcast().String(); got != "10.200.255.255" {
		t.Fatalf("broadcast %s", got)
	}
}

func TestTheShapesAreThoseOfTheMaps(t *testing.T) {
	if unsafe.Sizeof(Net{}) != 24 || unsafe.Sizeof(host{}) != 8 || unsafe.Sizeof(Config{}) != 44 {
		t.Fatal("a type does not have the size of virtax's value")
	}
}

func TestNoAddressIsZero(t *testing.T) {
	for _, none := range []netip.Addr{{}, netip.MustParseAddr("fd00::1")} {
		if is := AddressOf(none); is != 0 {
			t.Errorf("%v is %v", none, is)
		}
	}
}

// What is in a map all along is in each reading of it, also while it is set
// again and again, as virtax does with its nets.
func TestNothingIsMissed(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 256})
	if err != nil {
		t.Skip("needs root: ", err)
	}
	defer m.Close()
	const all = 40
	set := func() {
		for i := range uint32(all) {
			_ = m.Put(i, i)
		}
	}
	set()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				set()
			}
		}
	}()
	readings, short := 0, 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); readings++ {
		into := map[uint32]uint32{}
		if err := each(m, into); err != nil {
			t.Fatal(err)
		}
		if len(into) != all {
			short++
		}
	}
	close(stop)
	<-stopped
	if short > 0 {
		t.Errorf("%d of %d readings lack something", short, readings)
	}
	t.Logf("%d readings", readings)
}
