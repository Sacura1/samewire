// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"slices"
	"testing"
	"time"

	"github.com/Sacura1/samewire/internal/engine"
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
		if when(now).Sub(when(first)) >= apartLasts && p.isTime(when(live), when(first), when(now), time.Minute) {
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
