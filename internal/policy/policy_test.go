// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/Sacura1/samewire/internal/virtax"
)

func TestLabelsAreRead(t *testing.T) {
	p := Of(virtax.Network{ID: "net_1", Range: "10.200.50.0/24", Labels: map[string]string{
		Switch: "off", Moving: "192.168.50.7/28, 10.9.0.1,10.9.0.1", Limit: "250"}}, true)
	if p.On || p.Rate != 250 || len(p.Problems) != 0 {
		t.Fatalf("%+v", p)
	}
	if got := Text(p.Moving); got != "192.168.50.0/28,10.9.0.1" {
		t.Fatalf("moving %s", got)
	}
	if p.Broadcast.String() != "10.200.50.255" {
		t.Fatalf("broadcast %s", p.Broadcast)
	}
}

func TestALabelThatSaysNothingSensibleOpensNothing(t *testing.T) {
	p := Of(virtax.Network{ID: "n", Labels: map[string]string{Switch: "maybe", Moving: "10.0.0.1,nonsense", Limit: "0"}}, false)
	if p.On || len(p.Moving) != 0 || p.Rate != DefaultRate || len(p.Problems) != 3 {
		t.Fatalf("%+v", p)
	}
}

func TestBlocksNoMachineCanHoldAreRefused(t *testing.T) {
	for _, bad := range []string{"", "x", "10.0.0.0/8", "127.0.0.1", "224.0.0.18", "255.255.255.255", "0.0.0.0", "fd00::1", "10.0.0.1/33"} {
		if got, err := ParseBlock(bad); err == nil {
			t.Errorf("%q was read as %s", bad, got)
		}
	}
	if _, err := ParseMoving("10.0.0.0/20,10.1.0.0/20"); err == nil {
		t.Error("more addresses than a network may have were taken")
	}
}

func TestKeptAddressesAreReadByDevice(t *testing.T) {
	kept := ParseKept("eth0=10.64.0.2, eth1=10.64.0.9,junk,eth2=x,=1.2.3.4")
	if len(kept) != 2 || kept["eth0"].String() != "10.64.0.2" || kept["eth1"].String() != "10.64.0.9" {
		t.Fatalf("%v", kept)
	}
}

func TestStandbysAreReadAsWritten(t *testing.T) {
	text := "192.168.90.10=10.200.0.3,192.168.90.11=10.200.0.4/@172.16.0.2/lk3j,192.168.90.12=10.200.0.5/10.200.0.6@172.16.0.1/zz9/asks,192.168.90.13=10.200.0.7/@172.16.0.1/zza.zz9/asks"
	all, err := ParseStandbys(text)
	if err != nil || len(all) != 4 {
		t.Fatalf("%v %v", all, err)
	}
	if wanted := all[0]; wanted.Made != 0 || wanted.Standby.IsValid() || wanted.Worker.IsValid() {
		t.Errorf("one that is only wanted: %+v", wanted)
	}
	if making := all[1]; making.Made == 0 || making.Standby.IsValid() || making.Worker.String() != "172.16.0.2" {
		t.Errorf("one that is being made: %+v", making)
	}
	if ready := all[2]; ready.Standby.String() != "10.200.0.6" || ready.Active.String() != "10.200.0.5" || ready.Worker.String() != "172.16.0.1" || !ready.Asks {
		t.Errorf("one that is ready: %+v", ready)
	}
	if again := all[3]; again.Before != all[2].Made || again.Made != all[2].Made+1 || !again.Asks || again.Standby.IsValid() {
		t.Errorf("one that is made the same again: %+v", again)
	}
	if again := StandbyText(all); again != text {
		t.Errorf("written as %s", again)
	}
}

func TestStandbysThatMakeNoSenseAreRefused(t *testing.T) {
	for _, text := range []string{"192.168.90.10", "192.168.90.10=", "fd00::1=10.0.0.1", "192.168.90.10=10.0.0.1/10.0.0.2",
		"192.168.90.10=10.0.0.1/10.0.0.2@172.16.0.1/", "192.168.90.10=10.0.0.1/10.0.0.2/zz9", "192.168.90.10=10.0.0.1/x@172.16.0.1/zz9"} {
		if all, err := ParseStandbys(text); err == nil {
			t.Errorf("%q was read as %+v", text, all)
		}
	}
	if all, err := ParseStandbys("192.168.90.10=10.0.0.1, 192.168.90.10=10.0.0.2"); err != nil || len(all) != 1 {
		t.Errorf("an address said twice: %+v %v", all, err)
	}
}
