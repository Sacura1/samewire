// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/Sacura1/samewire/internal/virtax"
)

func at(text string) virtax.Address { return virtax.AddressOf(netip.MustParseAddr(text)) }

func TestWhatAMachineSaysOfItsGroupsIsRead(t *testing.T) {
	g := []byte{239, 1, 2, 3}
	cat := func(parts ...[]byte) (all []byte) {
		for _, part := range parts {
			all = append(all, part...)
		}
		return
	}
	for name, test := range map[string]struct {
		message []byte
		want    []membership
	}{
		"v1 report": {cat([]byte{0x12, 0, 0, 0}, g), []membership{{at("239.1.2.3"), true}}},
		"v2 report": {cat([]byte{0x16, 0, 0, 0}, g), []membership{{at("239.1.2.3"), true}}},
		"v2 leave":  {cat([]byte{0x17, 0, 0, 0}, g), []membership{{at("239.1.2.3"), false}}},
		"v3 join and leave": {cat([]byte{0x22, 0, 0, 0, 0, 0, 0, 2}, []byte{4, 0, 0, 0}, g, []byte{3, 0, 0, 0, 239, 9, 9, 9}),
			[]membership{{at("239.1.2.3"), true}, {at("239.9.9.9"), false}}},
		"v3 one source": {cat([]byte{0x22, 0, 0, 0, 0, 0, 0, 2}, []byte{3, 0, 0, 1}, g, []byte{10, 0, 0, 1}, []byte{2, 0, 0, 0, 239, 9, 9, 9}),
			[]membership{{at("239.1.2.3"), true}, {at("239.9.9.9"), true}}},
		"v3 cut short": {cat([]byte{0x22, 0, 0, 0, 0, 0, 0xff, 0xff}, []byte{4, 0, 0xff, 0xff}, g), []membership{{at("239.1.2.3"), true}}},
		"a question":   {cat([]byte{0x11, 0, 0, 0}, g), nil},
		"too short":    {[]byte{0x16, 0, 0}, nil},
	} {
		if got := memberships(test.message); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: got %v, want %v", name, got, test.want)
		}
	}
}

func FuzzMemberships(f *testing.F) {
	f.Add([]byte{0x22, 0, 0, 0, 0, 0, 0, 2, 4, 0, 0, 0, 239, 1, 2, 3})
	f.Fuzz(func(_ *testing.T, message []byte) { memberships(message) })
}

func TestTheQuestionsAreWellFormed(t *testing.T) {
	groups := whichGroups(at("10.200.0.1"))
	if sum(groups[14:38]) != 0 || sum(groups[38:]) != 0 || len(groups) != 50 {
		t.Fatalf("a checksum is wrong in %x", groups)
	}
	who := whoHas(at("10.200.0.1"), at("192.168.50.1"))
	if len(who) != 42 || !reflect.DeepEqual(who[38:], []byte{192, 168, 50, 1}) || !reflect.DeepEqual(who[28:32], []byte{10, 200, 0, 1}) {
		t.Fatalf("got %x", who)
	}
}
