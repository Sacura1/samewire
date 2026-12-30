// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Sacura1/samewire/internal/engine"
	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// made gives the seconds at which standbys are made anew in `length`, when
// there is a connection that differs whenever `need` says so.
func made(length int, need func(second int) bool) (at []int) {
	const making = 2
	var p pace
	start := time.Now()
	when := func(second int) time.Time { return start.Add(time.Duration(second) * time.Second) }
	live, first := 0, -1
	for now := range length {
		if now < live {
			continue
		}
		if !need(now) {
			first = -1
			continue
		}
		if first < 0 {
			first = now
		}
		if when(now).Sub(when(first)) >= apartLasts && p.isTime(when(live), when(first), when(now), renewSoonest, time.Minute) {
			at = append(at, now)
			live, first = now+making, -1
		}
	}
	return at
}

func TestPace(t *testing.T) {
	for _, each := range []struct {
		name string
		need func(int) bool
		want []int
	}{
		{"never", func(int) bool { return false }, nil},
		{"one, long after the last", func(now int) bool { return now >= 100 && now < 104 }, []int{103}},
		{"one at once", func(now int) bool { return now < 6 }, []int{5}},
		{"always", func(int) bool { return true }, []int{5, 17, 39, 81, 143, 205, 267}},
		{"always, then one after calm", func(now int) bool { return now < 145 || (now >= 230 && now < 234) }, []int{5, 17, 39, 81, 143, 233}},
	} {
		if got := made(300, each.need); !slices.Equal(got, each.want) {
			t.Errorf("%s: made anew at %v, not at %v", each.name, got, each.want)
		}
	}
}

// What a pair leaves behind is a connection that goes on: the next pair takes
// it over in place, and with it go the numbers that the client knows it by.
func TestWhereAStandbyIsTried(t *testing.T) {
	now := time.Now()
	for _, is := range []struct {
		slow  slowness
		own   bool
		place int
		holds time.Duration
	}{
		{slowness{}, false, 0, 5 * time.Second},
		{slowness{}, true, 2, 5 * time.Second},
		{slowness{1, now}, false, 0, 10 * time.Second},
		{slowness{2, now}, false, 1, 20 * time.Second},
		{slowness{4, now}, false, 3, 20 * time.Second},
		{slowness{5, now.Add(-time.Hour)}, false, 0, 20 * time.Second},
	} {
		if got := is.slow.place(is.own, now); got != is.place {
			t.Errorf("%d times, %v ago: place %d", is.slow.times, now.Sub(is.slow.last), got)
		}
		if got := is.slow.holds(); got != is.holds {
			t.Errorf("%d times: holds for %v", is.slow.times, got)
		}
	}
}

func TestWhatIsOver(t *testing.T) {
	open, ended := engine.Flow{}, engine.Flow{Is: engine.FlowOver}
	for _, is := range []struct {
		what    string
		flow    engine.Flow
		hasPair bool
		silent  time.Duration
		over    bool
	}{
		{"at work", open, true, 0, false},
		{"quiet for an hour", open, true, time.Hour, false},
		{"quiet for two days", open, true, 48 * time.Hour, true},
		{"just ended", ended, true, time.Second, false},
		{"ended long ago", ended, true, 3 * time.Minute, true},
		{"at work as its pair ends", open, false, 100 * time.Millisecond, false},
		{"left behind", open, false, time.Minute, true},
	} {
		if got := isOver(is.flow, is.hasPair, is.silent); got != is.over {
			t.Errorf("%s: over is %v", is.what, got)
		}
	}
}

func TestIsBehind(t *testing.T) {
	clock := uint64(time.Hour)
	for _, is := range []struct {
		since uint64
		want  bool
	}{{0, false}, {clock, false}, {clock + 1, false}, {clock - uint64(20*time.Millisecond), false}, {clock - uint64(time.Second), true}} {
		if got := isBehind(engine.Flow{Behind: is.since}, clock); got != is.want {
			t.Errorf("behind since %d at %d: %v", is.since, clock, got)
		}
	}
}

func TestBothMayAnswer(t *testing.T) {
	at := netip.MustParseAddr
	here, there, third := at("10.9.0.1"), at("10.9.0.2"), at("10.9.0.3")
	mine, theirs := at("10.200.0.2"), at("10.200.0.3")
	state := &virtax.State{Nets: map[virtax.Address]virtax.Net{
		virtax.AddressOf(mine):   {},
		virtax.AddressOf(theirs): {Kind: virtax.There, Place: uint32(virtax.AddressOf(there))},
	}}
	state.Config.Underlay = virtax.AddressOf(here)
	ready := at("10.200.0.9")
	for _, is := range []struct {
		what  string
		label policy.Standby
		want  bool
	}{
		{"active here, standby there", policy.Standby{Active: mine, Standby: ready, Worker: there}, true},
		{"active there, standby here", policy.Standby{Active: theirs, Standby: ready, Worker: here}, true},
		{"seen from a third", policy.Standby{Active: theirs, Standby: ready, Worker: third}, true},
		{"both here", policy.Standby{Active: mine, Standby: ready, Worker: here}, false},
		{"both there", policy.Standby{Active: theirs, Standby: ready, Worker: there}, false},
		{"the control settles it", policy.Standby{Active: mine, Standby: ready, Worker: there, Asks: true}, false},
		{"not there yet", policy.Standby{Active: mine, Worker: there}, false},
		{"active unknown", policy.Standby{Active: at("10.200.0.7"), Standby: ready, Worker: there}, false},
	} {
		if got := bothMayAnswer(is.label, state); got != is.want {
			t.Errorf("%s: %v", is.what, got)
		}
	}
}

// A standby that has become the active machine speaks with that one's numbers.
func TestNumbersOfTheDeadOne(t *testing.T) {
	label := policy.Standby{Made: 6, Before: 5}
	known := engine.Flow{}
	known.Side[0].Is, known.Side[0].Start, known.Side[0].Sent = engine.SideKnown, 70, 900
	known.Side[1].Start, known.Side[1].Sent = 40, 500
	for name, each := range map[string]struct {
		flow      engine.Flow
		seq, sent uint32
		is        bool
	}{
		"silent since, from before the pair": {engine.Flow{Made: 5}, 70, 900, true},
		"silent since, opened in it":         {engine.Flow{Made: 5, Is: engine.FlowOpened}, 0, 900, true},
		"has gone on":                        {engine.Flow{Made: 6, Is: engine.FlowNumbered}, 40, 500, true},
		"heard for the first time":           {engine.Flow{Made: 6}, 70, 900, true},
		"the client alone is heard":          {engine.Flow{Made: 6}, 0, 0, false},
		"another pair's":                     {engine.Flow{Made: 4}, 0, 0, false},
	} {
		if name != "the client alone is heard" {
			each.flow.Side = known.Side
		}
		if skew, is := numbersOf(each.flow, label); is != each.is || skew.Seq != each.seq || skew.Sent != each.sent {
			t.Errorf("%s: %+v %v", name, skew, is)
		}
	}
}
