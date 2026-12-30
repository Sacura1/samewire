// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Sacura1/samewire/internal/virtax"
)

// A cluster without virtax: each worker and each machine is a network
// namespace, with Linux's own TCP in it. The packet programs are the real ones,
// at the machines' devices, beside maps as virtax has them.

const (
	theNetwork = 77
	theGateway = "10.64.0.1"
	theVIP     = "192.168.9.9"
)

type worker struct {
	name     string
	space    netns.NsHandle
	underlay virtax.Address
	maps     *virtax.Maps
	engine   *Engine
}

type box struct {
	name    string
	space   netns.NsHandle
	on      *worker
	address virtax.Address
	tap     uint32
}

type world struct {
	t       *testing.T
	workers []*worker
	boxes   []*box
	held    atomic.Int64 // the longest that the machines were not asked whether they are there
}

func in(space netns.NsHandle, do func() error) error {
	answer := make(chan error)
	go func() {
		runtime.LockOSThread() // and never unlocked: the thread ends with this
		if err := netns.Set(space); err != nil {
			answer <- err
			return
		}
		answer <- do()
	}()
	return <-answer
}

func newSpace(t *testing.T) netns.NsHandle {
	t.Helper()
	made := make(chan netns.NsHandle)
	go func() {
		runtime.LockOSThread()
		space, err := netns.New()
		if err != nil {
			t.Error(err)
		}
		made <- space
	}()
	space := <-made
	t.Cleanup(func() { _ = space.Close() })
	return space
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func address(text string) virtax.Address { return virtax.AddressOf(netip.MustParseAddr(text)) }

func newWorld(t *testing.T, workers int) *world {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root, for network namespaces and packet programs")
	}
	w := &world{t: t}
	for i := range workers {
		is := &worker{name: fmt.Sprintf("w%d", i), space: newSpace(t), underlay: address(fmt.Sprintf("172.16.0.%d", i+1)), maps: new(virtax.Maps)}
		for _, each := range []struct {
			to         **ebpf.Map
			kind       ebpf.MapType
			value, max uint32
		}{{&is.maps.Taps, ebpf.Hash, 4, 1024}, {&is.maps.Nets, ebpf.Hash, 24, 1024}, {&is.maps.Under, ebpf.Hash, 8, 64}, {&is.maps.Config, ebpf.Array, 44, 1}} {
			m, err := ebpf.NewMap(&ebpf.MapSpec{Type: each.kind, KeySize: 4, ValueSize: each.value, MaxEntries: each.max})
			w.must(err)
			*each.to = m
		}
		t.Cleanup(is.maps.Close)
		w.must(is.maps.Config.Put(uint32(0), virtax.Config{Gateway: address(theGateway), Mask: address("255.192.0.0"), Underlay: is.underlay}))
		pins := filepath.Join("/sys/fs/bpf", fmt.Sprintf("samewire-test-%d-%s-%d", os.Getpid(), strings.ReplaceAll(t.Name(), "/", "-"), i))
		w.must(in(is.space, func() (err error) {
			if lo, err := netlink.LinkByName("lo"); err == nil {
				_ = netlink.LinkSetUp(lo)
			}
			if is.engine, err = Load(is.maps, pins); err != nil {
				return err
			}
			_, err = is.engine.MakeTunnel()
			return err
		}))
		t.Cleanup(func() { _ = is.engine.Close(); _ = os.RemoveAll(filepath.Join(pins, "links")); _ = os.RemoveAll(pins) })
		w.workers = append(w.workers, is)
	}
	if workers == 2 {
		a, b := w.workers[0], w.workers[1]
		w.must(in(a.space, func() error {
			return netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "under", MTU: 9000}, PeerName: "under", PeerNamespace: netlink.NsFd(b.space)})
		}))
		for _, is := range w.workers {
			w.must(in(is.space, func() error {
				under, err := netlink.LinkByName("under")
				if err != nil {
					return err
				}
				if err := netlink.AddrAdd(under, &netlink.Addr{IPNet: &net.IPNet{IP: is.underlay.Addr().AsSlice(), Mask: net.CIDRMask(24, 32)}}); err != nil {
					return err
				}
				return netlink.LinkSetUp(under)
			}))
			for _, other := range w.workers {
				if other != is {
					host := make([]byte, 8)
					binary.NativeEndian.PutUint32(host, uint32(other.underlay))
					host[4] = 2
					w.must(is.maps.Under.Put(uint32(other.underlay), host))
				}
			}
		}
	}
	return w
}

func (w *world) box(name string, on int, own string) *box {
	w.t.Helper()
	is := &box{name: name, space: newSpace(w.t), on: w.workers[on], address: address(own)}
	hardware, gateway := is.address.Hardware(), address(theGateway).Hardware()
	w.must(in(is.on.space, func() error {
		attributes := netlink.NewLinkAttrs()
		attributes.Name, attributes.MTU = "tap-"+name, 1450
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attributes, PeerName: "eth0", PeerMTU: 1450, PeerHardwareAddr: hardware[:], PeerNamespace: netlink.NsFd(is.space)}); err != nil {
			return err
		}
		tap, err := netlink.LinkByName("tap-" + name)
		if err != nil {
			return err
		}
		is.tap = uint32(tap.Attrs().Index)
		return netlink.LinkSetUp(tap)
	}))
	w.must(in(is.space, func() error {
		for _, each := range []string{"lo", "eth0"} {
			device, err := netlink.LinkByName(each)
			if err != nil {
				return err
			}
			if err := netlink.LinkSetUp(device); err != nil {
				return err
			}
		}
		device, _ := netlink.LinkByName("eth0")
		at := net.IP(address(theGateway).Addr().AsSlice())
		if err := netlink.NeighAdd(&netlink.Neigh{LinkIndex: device.Attrs().Index, IP: at, HardwareAddr: gateway[:], State: netlink.NUD_PERMANENT}); err != nil {
			return err
		}
		if err := give(own); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: device.Attrs().Index, Gw: at, Flags: int(netlink.FLAG_ONLINK)})
	}))
	w.must(is.on.maps.Taps.Put(is.tap, uint32(is.address)))
	for _, each := range w.workers {
		if each == is.on {
			w.must(each.maps.Nets.Put(uint32(is.address), virtax.Net{Network: theNetwork, Place: is.tap, Kind: virtax.Here}))
		} else {
			w.must(each.maps.Nets.Put(uint32(is.address), virtax.Net{Network: theNetwork, Place: uint32(is.on.underlay), Kind: virtax.There}))
		}
	}
	w.must(in(is.on.space, func() error { return is.on.engine.AttachTap(is.tap) }))
	w.boxes = append(w.boxes, is)
	w.tellLans()
	return is
}

func give(own string) error {
	device, err := netlink.LinkByName("eth0")
	if err != nil {
		return err
	}
	return netlink.AddrReplace(device, &netlink.Addr{IPNet: &net.IPNet{IP: address(own).Addr().AsSlice(), Mask: net.CIDRMask(32, 32)}, Flags: unix.IFA_F_NOPREFIXROUTE})
}

func (w *world) tellLans() {
	for _, is := range w.workers {
		lan, all := &Lan{Rate: 10000, Burst: 10000}, &Lan{}
		for _, each := range w.boxes {
			if each.on == is {
				lan.Taps[lan.TapCount] = each.tap
				lan.TapCount++
			}
		}
		for _, other := range w.workers {
			if other != is {
				lan.Workers[lan.WorkerCount], all.Workers[lan.WorkerCount] = uint32(other.underlay), uint32(other.underlay)
				lan.WorkerCount++
				all.WorkerCount++
			}
		}
		w.must(is.engine.Lans.Put(uint64(theNetwork), lan))
		w.must(is.engine.Lans.Put(uint64(0), all))
		rule := AllowKey{Prefix: 96, Address: uint32(address(theVIP))}
		binary.NativeEndian.PutUint64(rule.Network[:], theNetwork)
		w.must(is.engine.Allow.Put(rule, Allowed{}))
	}
}

// hold has the machines hold the address, the first of them answering.
func (w *world) hold(first *box, others ...*box) {
	for _, each := range append([]*box{first}, others...) {
		w.must(in(each.space, func() error {
			if err := give(theVIP); err != nil {
				return err
			}
			// It has to find the gateway as a machine does, from the address it holds.
			device, err := netlink.LinkByName("eth0")
			if err != nil {
				return err
			}
			return netlink.NeighDel(&netlink.Neigh{LinkIndex: device.Attrs().Index, IP: address(theGateway).Addr().AsSlice()})
		}))
	}
	for _, is := range w.workers {
		w.must(is.engine.Holders.Put(MovingKey{Network: theNetwork, Address: uint32(address(theVIP))}, Holder{Machine: uint32(first.address), Since: monotonic(), Seen: monotonic()}))
	}
}

func monotonic() uint64 {
	var now unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &now)
	return uint64(now.Nano())
}

var pairKey = MovingKey{Network: theNetwork, Address: uint32(address(theVIP))}

func (w *world) pair(active, standby *box, mode uint32) {
	for _, is := range w.workers {
		w.must(is.engine.Pairs.Put(pairKey, Pair{
			Machine: [2]uint32{uint32(active.address), uint32(standby.address)}, Mode: mode,
			Keeper: uint32(standby.on.underlay), Made: 5, Heard: monotonic(),
			Spoke: [2]uint64{monotonic(), monotonic()},
		}))
	}
}

func (w *world) pairNow(on *worker) (is Pair) {
	w.must(on.engine.Pairs.Lookup(pairKey, &is))
	return is
}

// ask asks a machine who has the address, as the daemon beside it does.
func (is *box) ask() error {
	from, own, asked := address(theGateway).Hardware(), address(theGateway).Bytes(), address(theVIP).Bytes()
	frame := append(bytes.Repeat([]byte{0xff}, 6), from[:]...)
	frame = append(frame, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1)
	frame = append(append(frame, from[:]...), own[:]...)
	frame = append(append(frame, 0, 0, 0, 0, 0, 0), asked[:]...)
	return in(is.on.space, func() error {
		socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(socket)
		return unix.Sendto(socket, frame, 0, &unix.SockaddrLinklayer{Ifindex: int(is.tap), Halen: 6})
	})
}

// beat has the keeper say that it is there, and the pair be asked whether it
// is, as the daemons do.
func (w *world) beat(keeper *worker) {
	stop := make(chan struct{})
	w.t.Cleanup(func() { close(stop) })
	var pair []*box
	for _, each := range w.boxes {
		if now := w.pairNow(keeper); uint32(each.address) == now.Machine[0] || uint32(each.address) == now.Machine[1] {
			pair = append(pair, each)
		}
	}
	last := time.Now()
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				w.held.Store(max(w.held.Load(), int64(time.Since(last))))
				last = time.Now()
				_ = in(keeper.space, func() error { return keeper.engine.Say(SaysKeeper, theNetwork, pairKey.Address, 5) })
				for _, each := range pair {
					_ = each.ask() // one that has died does not answer
				}
			}
		}
	}()
}

// tell writes out all that is known of the connections.
func (w *world) tell(on *worker, port int) {
	var key FlowKey
	var flow Flow
	now := monotonic()
	for entries := on.engine.Flows.Iterate(); entries.Next(&key, &flow); {
		if at := int(key.ClientPort>>8 | key.ClientPort<<8); at != port {
			continue
		}
		a, b := flow.Side[0], flow.Side[1]
		zero := a.Start
		w.t.Logf("port %d is %d seen %dms ago; client sent %d got %d window %d; confirmed %d told %d", port, flow.Is, (now-flow.Seen)/1e6,
			flow.ClientSent-flow.Opened, flow.ClientGot-zero, flow.ClientWindow, flow.Confirmed-flow.Opened, flow.Told-zero)
		for i, is := range []*struct{ is, sent, got, tries, window uint32 }{{a.Is, a.Sent, a.Got, a.Tries, a.Window}, {b.Is, b.Sent, b.Got, b.Tries, b.Window}} {
			w.t.Logf("   side %d is %d sent %d got %d tries %d window %d", i, is.is, is.sent-zero, is.got-flow.Opened, is.tries, is.window)
		}
		for _, machine := range w.pairNow(on).Machine {
			var skew Skew
			key.Machine = machine
			if on.engine.Skews.Lookup(key, &skew) == nil {
				w.t.Logf("   skew seq %d clock %d sent %d seen %dms ago", skew.Seq, int32(skew.Clock), skew.Sent-zero, (now-skew.Seen)/1e6)
			}
		}
	}
}

func (w *world) flowsApart(on *worker) (apart, all int) {
	var key FlowKey
	var flow Flow
	for entries := on.engine.Flows.Iterate(); entries.Next(&key, &flow); all++ {
		if flow.Is&FlowApart != 0 {
			apart++
		}
	}
	return apart, all
}

// die cuts a machine off at once, as a kill of its monitor does.
func (w *world) die(is *box) {
	w.must(in(is.on.space, func() error {
		tap, err := netlink.LinkByIndex(int(is.tap))
		if err != nil {
			return err
		}
		return netlink.LinkDel(tap)
	}))
}

func (is *box) listen(t *testing.T, at string) net.Listener {
	t.Helper()
	var listener net.Listener
	err := in(is.space, func() (err error) {
		listener, err = net.Listen("tcp4", at)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func (is *box) dial(at string, wait time.Duration) (net.Conn, error) {
	var connection net.Conn
	err := in(is.space, func() (err error) {
		dialer := net.Dialer{Timeout: wait, Control: func(_, _ string, raw syscall.RawConn) error { return nil }}
		connection, err = dialer.Dial("tcp4", at)
		return err
	})
	return connection, err
}

// A server that does the same with the same: it answers each message with a
// digest of all it has been told on the connection, and as many bytes as asked.
func serve(listener net.Listener, spoil *sync.Map) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			all := sha256.New()
			head := make([]byte, 8)
			for count := 0; ; count++ {
				if _, err := io.ReadFull(connection, head); err != nil {
					return
				}
				all.Write(head)
				if _, err := io.CopyN(all, connection, int64(binary.BigEndian.Uint32(head))); err != nil {
					return
				}
				seed := all.Sum(nil)
				if spoil != nil {
					if at, is := spoil.Load("at"); is && at == count {
						seed[0]++
						switch then, _ := spoil.Load("then"); then {
						case "stall":
							time.Sleep(time.Minute)
						case "shorter":
							binary.BigEndian.PutUint32(head[4:], binary.BigEndian.Uint32(head[4:])/2)
						case "break":
							_ = connection.(*net.TCPConn).SetLinger(0)
							return
						}
					}
				}
				if _, err := connection.Write(answerOf(seed, int(binary.BigEndian.Uint32(head[4:])))); err != nil {
					return
				}
			}
		}()
	}
}

func answerOf(seed []byte, length int) []byte {
	start := sha256.Sum256(seed)
	answer := start[:]
	for len(answer) < length+32 {
		next := sha256.Sum256(answer[len(answer)-32:])
		answer = append(answer, next[:]...)
	}
	return answer[:length+32]
}

// talk sends messages and checks every byte of every answer.
type talker struct {
	connection net.Conn
	patience   time.Duration
	all        interface {
		io.Writer
		Sum([]byte) []byte
	}
	said, longest int
	slowest       time.Duration
}

func newTalker(connection net.Conn) *talker {
	return &talker{connection: connection, all: sha256.New()}
}

func (t *talker) ask(send, want int) error {
	message := make([]byte, 8+send)
	binary.BigEndian.PutUint32(message, uint32(send))
	binary.BigEndian.PutUint32(message[4:], uint32(want))
	for i := range send {
		message[8+i] = byte(i*7 + t.said)
	}
	began := time.Now()
	_ = t.connection.SetDeadline(began.Add(max(t.patience, 8*time.Second)))
	failed := make(chan error, 1)
	go func() {
		_, err := t.connection.Write(message)
		failed <- err
	}()
	t.all.Write(message)
	expect := answerOf(t.all.Sum(nil), want)
	got := make([]byte, len(expect))
	if _, err := io.ReadFull(t.connection, got); err != nil {
		return fmt.Errorf("message %d: %w", t.said, err)
	}
	if err := <-failed; err != nil {
		return err
	}
	if !bytes.Equal(got, expect) {
		return fmt.Errorf("message %d: %w", t.said, errWrong)
	}
	t.slowest = max(t.slowest, time.Since(began))
	t.said++
	return nil
}

var errWrong = errors.New("the answer is not the one expected")

func TestStandby(t *testing.T) {
	for _, setup := range []struct {
		name                  string
		workers, client, p, s int
	}{{"one worker", 1, 0, 0, 0}, {"standby elsewhere", 2, 0, 0, 1}, {"client beside the standby", 2, 1, 0, 1}} {
		t.Run(setup.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, setup.workers)
			c, p, s := w.box("c", setup.client, "10.64.0.2"), w.box("p", setup.p, "10.64.0.3"), w.box("s", setup.s, "10.64.0.4")
			w.hold(p, s)
			w.pair(p, s, PairLive)
			go serve(p.listen(t, ":80"), nil)
			go serve(s.listen(t, ":80"), nil)
			keeper := s.on
			w.beat(keeper)

			stop := make(chan struct{})
			var group sync.WaitGroup
			talkers := make([]*talker, 12)
			for i := range talkers {
				connection, err := c.dial(theVIP+":80", 5*time.Second)
				if err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
				t.Cleanup(func() { _ = connection.Close() })
				talkers[i] = newTalker(connection)
			}
			for i, each := range talkers {
				group.Go(func() {
					sizes := [][2]int{{10, 20}, {100000, 10}, {10, 300000}, {3001, 4097}}[i%4]
					for {
						select {
						case <-stop:
							return
						default:
						}
						if err := each.ask(sizes[0], sizes[1]); err != nil {
							t.Errorf("connection %d: %v", i, err)
							w.tell(keeper, each.connection.LocalAddr().(*net.TCPAddr).Port)
							return
						}
					}
				})
			}
			time.Sleep(time.Second)
			before := 0
			slowest := time.Duration(0)
			for _, each := range talkers {
				before += each.said
				slowest = max(slowest, each.slowest)
			}
			if is := w.pairNow(keeper); is.Mode != PairLive || is.Active != 0 {
				t.Errorf("the pair is %+v before anything has died", is)
			}
			if apart, all := w.flowsApart(keeper); apart != 0 || all < len(talkers) {
				t.Errorf("%d of %d connections differ", apart, all)
			}
			w.die(p)
			time.Sleep(2500 * time.Millisecond)
			close(stop)
			group.Wait()
			after, gap := 0, time.Duration(0)
			for _, each := range talkers {
				after += each.said
				gap = max(gap, each.slowest)
			}
			if is := w.pairNow(keeper); is.Mode != PairAlone || is.Active != 1 {
				t.Errorf("the pair is %+v after the active one has died", is)
			}
			t.Logf("%d messages (slowest %v), then the active one died, then %d more; longest wait %v", before, slowest, after-before, gap)
			if after-before < len(talkers) {
				t.Errorf("only %d messages after it died", after-before)
			}
			if apart, _ := w.flowsApart(keeper); apart != 0 {
				t.Errorf("%d connections differ after all", apart)
			}
			if fresh, err := c.dial(theVIP+":80", 3*time.Second); err != nil {
				t.Errorf("a new connection to the one that took over: %v", err)
			} else if err := newTalker(fresh).ask(10, 10); err != nil {
				t.Error(err)
			}
		})
	}
}

// setup makes a client, an active machine and its standby.
func setup(t *testing.T, workers, client, active, standby int) (w *world, c, p, s *box) {
	t.Parallel()
	w = newWorld(t, workers)
	c, p, s = w.box("c", client, "10.64.0.2"), w.box("p", active, "10.64.0.3"), w.box("s", standby, "10.64.0.4")
	w.hold(p, s)
	w.pair(p, s, PairLive)
	w.beat(s.on)
	return w, c, p, s
}

func (w *world) dialAsk(c *box) *talker {
	w.t.Helper()
	return w.dialAskAt(c, theVIP+":80")
}

func (w *world) dialAskAt(c *box, at string) *talker {
	w.t.Helper()
	connection, err := c.dial(at, 5*time.Second)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = connection.Close() })
	is := newTalker(connection)
	w.must(is.ask(100, 5000))
	return is
}

func (w *world) expect(on *worker, active, mode uint32) {
	w.t.Helper()
	if is := w.pairNow(on); is.Active != active || is.Mode != mode {
		w.t.Errorf("the pair is %+v, not active %d, mode %d", is, active, mode)
	}
}

func TestStandbyDies(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.die(s)
	for range 20 {
		w.must(is.ask(2000, 9000))
	}
	w.expect(s.on, 0, PairAlone)
	t.Logf("longest wait %v", is.slowest)
	w.must(w.dialAsk(c).ask(10, 100000))
}

// The active machine dies while its standby is held still to be made the same
// again. That goes on as it was: what the client was told had arrived it has,
// and a connection on which it differs ends instead of going wrong.
func TestStandbyTakesOverAsItWas(t *testing.T) {
	for _, on := range []int{0, 1} {
		t.Run(fmt.Sprintf("worker%d", on), func(t *testing.T) {
			w, c, p, s := setup(t, on+1, 0, 0, on)
			go serve(p.listen(t, ":80"), nil)
			go serve(s.listen(t, ":80"), nil)
			var spoil sync.Map
			spoil.Store("at", 2)
			go serve(p.listen(t, ":81"), nil)
			go serve(s.listen(t, ":81"), &spoil)
			var later sync.Map // these differ only in what is said during the update
			later.Store("at", 3)
			go serve(p.listen(t, ":82"), nil)
			go serve(s.listen(t, ":82"), &later)
			var same []*talker
			for range 6 {
				same = append(same, w.dialAsk(c))
			}
			differs, quiet, late := w.dialAskAt(c, theVIP+":81"), w.dialAskAt(c, theVIP+":81"), w.dialAskAt(c, theVIP+":82")
			for _, is := range same {
				w.must(is.ask(3000, 9000))
			}
			for _, is := range []*talker{differs, quiet} {
				w.must(is.ask(10, 3000))
				w.must(is.ask(10, 3000))
			}
			w.must(late.ask(10, 100))
			w.must(late.ask(10, 100))
			for i := 0; ; i++ {
				if apart, _ := w.flowsApart(s.on); apart == 2 {
					break
				}
				if i > 100 {
					t.Fatal("the two do not differ")
				}
				time.Sleep(20 * time.Millisecond)
			}
			for _, is := range w.workers {
				pair := w.pairNow(is)
				pair.Mode, pair.Before, pair.Made = PairReady, 5, 6
				w.must(is.engine.Pairs.Put(pairKey, pair))
			}
			// Everybody is said something new to, and has answers of the active one's.
			asked := make(chan error, 4)
			for _, is := range same[:3] {
				is.patience = 20 * time.Second
				go func() { asked <- is.ask(20000, 20000) }()
			}
			late.patience = 20 * time.Second
			go func() { asked <- late.ask(10, 100) }()
			w.must(differs.ask(10, 3000))
			time.Sleep(300 * time.Millisecond)
			w.die(p)
			for _, is := range w.workers {
				pair := w.pairNow(is)
				pair.Mode, pair.Active = PairAlone, 1
				w.must(is.engine.Pairs.Put(pairKey, pair))
			}
			for range 4 {
				if err := <-asked; errors.Is(err, errWrong) {
					t.Error(err)
				}
			}
			for i, is := range same {
				is.patience = 20 * time.Second
				for range 5 {
					if err := is.ask(2000, 9000); err != nil {
						w.tell(s.on, is.connection.LocalAddr().(*net.TCPAddr).Port)
						t.Fatalf("connection %d: %v", i, err)
					}
				}
			}
			for name, is := range map[string]*talker{"one that differs": differs, "one that differed and was silent": quiet, "one that came to differ": late} {
				is.patience = 20 * time.Second
				if err := is.ask(10, 3000); err == nil || errors.Is(err, errWrong) || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("%s was carried on, or left hanging: %v", name, err)
				}
			}
			w.must(w.dialAsk(c).ask(10, 100000))
		})
	}
}

func TestServiceDies(t *testing.T) {
	w, c, p, s := setup(t, 1, 0, 0, 0)
	listener := p.listen(t, ":80")
	go serve(listener, nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	_ = listener.Close()
	began := time.Now()
	fresh := w.dialAsk(c) // which the active one refuses
	t.Logf("a new connection after %v", time.Since(began))
	w.expect(s.on, 1, PairAlone)
	for range 5 {
		w.must(is.ask(2000, 9000))
		w.must(fresh.ask(2000, 9000))
	}
}

func TestStandbyRefuses(t *testing.T) {
	w, c, p, s := setup(t, 1, 0, 0, 0)
	go serve(p.listen(t, ":80"), nil)
	w.must(w.dialAsk(c).ask(2000, 9000))
	w.expect(s.on, 0, PairAlone)
}

func TestRefusedByBoth(t *testing.T) {
	w, c, _, s := setup(t, 1, 0, 0, 0)
	began := time.Now()
	_, err := c.dial(theVIP+":80", 5*time.Second)
	if !errors.Is(err, unix.ECONNREFUSED) || time.Since(began) > 2*time.Second {
		t.Errorf("%v after %v", err, time.Since(began))
	}
	w.expect(s.on, 0, PairLive)
}

func TestDrift(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	var spoil sync.Map
	spoil.Store("at", 3)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), &spoil)
	is := w.dialAsk(c) // message 0
	w.must(is.ask(10, 20000))
	w.must(is.ask(10, 20000))
	w.must(is.ask(10, 20000)) // the standby says something else now
	for range 100 {           // and may be late to
		if apart, _ := w.flowsApart(s.on); apart == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for range 9 {
		w.must(is.ask(10, 20000))
	}
	if apart, _ := w.flowsApart(s.on); apart != 1 {
		t.Errorf("%d connections differ, not 1", apart)
	}
	w.expect(s.on, 0, PairLive)
	w.die(p)
	// That one can not be saved, and is told so. What it must not be given is
	// the standby's own story.
	if err := is.ask(10, 20000); err == nil || errors.Is(err, errWrong) {
		t.Errorf("a connection that differs was carried on: %v", err)
	}
}

// What the standby's side of a connection does after it has come to differ, or
// before it has said how, is no reason to be without a standby altogether.
func TestDriftIsOneConnectionsAlone(t *testing.T) {
	for _, then := range []string{"goes on", "shorter", "stall", "break"} {
		t.Run(then, func(t *testing.T) {
			w, c, p, s := setup(t, 2, 0, 0, 1)
			var spoil sync.Map
			spoil.Store("at", 3)
			spoil.Store("then", then)
			go serve(p.listen(t, ":80"), nil)
			go serve(s.listen(t, ":80"), &spoil)
			go serve(p.listen(t, ":81"), nil)
			go serve(s.listen(t, ":81"), nil)
			same := w.dialAskAt(c, theVIP+":81")
			for range 3 {
				differs := w.dialAskAt(c, theVIP+":80")
				for range 60 { // longer than any patience there is
					w.must(differs.ask(10, 500))
					w.must(same.ask(10, 500))
					time.Sleep(25 * time.Millisecond)
				}
				w.expect(s.on, 0, PairLive)
			}
			w.die(p)
			for range 20 {
				w.must(same.ask(10, 500))
			}
		})
	}
}

// The standby reads two messages at once that the active one read one by one,
// and so says something else, and less. The active one dies before enough has
// been said to see it in the sums. The client is not to hear a wrong byte.
func TestDriftInLittle(t *testing.T) {
	for _, how := range []string{"in the pair", "after the pair"} {
		t.Run(how, func(t *testing.T) {
			w, c, p, s := setup(t, 2, 1, 0, 1)
			byReads := func(listener net.Listener, slow bool) {
				for {
					connection, err := listener.Accept()
					if err != nil {
						return
					}
					go func() {
						said := make([]byte, 1000)
						for count := 1; ; count++ {
							if slow && count == 5 {
								time.Sleep(2500 * time.Millisecond)
							}
							n, err := connection.Read(said)
							if err != nil {
								return
							}
							_, _ = fmt.Fprintf(connection, "the server %d %s", count, said[:n])
						}
					}()
				}
			}
			go byReads(p.listen(t, ":80"), false)
			go byReads(s.listen(t, ":80"), true)
			connection, err := c.dial(theVIP+":80", 5*time.Second)
			w.must(err)
			defer connection.Close()
			ask := func(n int) error {
				_ = connection.SetDeadline(time.Now().Add(9 * time.Second))
				_, _ = fmt.Fprintf(connection, "%d", n)
				got := make([]byte, 100)
				k, err := connection.Read(got)
				if err != nil {
					return err
				}
				if want := fmt.Sprintf("the server %d %d", n, n); string(got[:k]) != want {
					return fmt.Errorf("%w: %q and not %q", errWrong, got[:k], want)
				}
				return nil
			}
			for n := 1; n <= 7; n++ {
				w.must(ask(n))
			}
			time.Sleep(100 * time.Millisecond)
			w.expect(s.on, 0, PairLive)
			if apart, _ := w.flowsApart(s.on); apart != 0 {
				t.Log("the standby has read two at once by itself, and it is known already")
			}
			w.die(p)
			if how == "after the pair" {
				var of FlowKey
				var flow Flow
				for entries := s.on.engine.Flows.Iterate(); entries.Next(&of, &flow); {
					of.Machine = uint32(s.address)
					w.must(s.on.engine.Owed.Put(of, uint32(p.address)))
					if flow.Is&FlowApart != 0 { // the daemon does so too
						w.must(s.on.engine.Skews.Put(of, Skew{Is: SkewLost, Seen: monotonic()}))
					}
				}
				for _, each := range w.workers {
					w.must(each.engine.Holders.Put(pairKey, Holder{Machine: uint32(s.address), Since: monotonic(), Seen: monotonic()}))
					w.must(each.engine.Pairs.Delete(pairKey))
				}
			}
			began := time.Now()
			for n := 8; n < 12 && err == nil; n++ {
				err = ask(n)
			}
			if err == nil || errors.Is(err, errWrong) || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("a connection that differs was not ended: %v", err)
			}
			t.Logf("after %v: %v", time.Since(began), err)
		})
	}
}

func TestClosing(t *testing.T) {
	for _, first := range []string{"client", "server"} {
		t.Run(first, func(t *testing.T) {
			w, c, p, s := setup(t, 2, 0, 0, 1)
			for _, each := range []*box{p, s} {
				listener := each.listen(t, ":80")
				go func() {
					for {
						connection, err := listener.Accept()
						if err != nil {
							return
						}
						go func() {
							if first == "client" {
								all, _ := io.ReadAll(connection) // until the client has ended
								_, _ = connection.Write(answerOf(all, 30000))
							} else {
								head := make([]byte, 5)
								_, _ = io.ReadFull(connection, head)
								_, _ = connection.Write(answerOf(head, 30000))
							}
							_ = connection.Close()
						}()
					}
				}()
			}
			began := time.Now()
			for i := range 40 {
				connection, err := c.dial(theVIP+":80", 5*time.Second)
				w.must(err)
				_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
				_, err = connection.Write([]byte("hello"))
				w.must(err)
				if first == "client" {
					w.must(connection.(*net.TCPConn).CloseWrite())
				}
				got, err := io.ReadAll(connection)
				if err != nil || !bytes.Equal(got, answerOf([]byte("hello"), 30000)) {
					t.Fatalf("connection %d: %d bytes, %v", i, len(got), err)
				}
				_ = connection.Close()
			}
			t.Logf("40 connections in %v", time.Since(began))
			time.Sleep(300 * time.Millisecond)
			w.expect(s.on, 0, PairLive)
			for _, each := range []*box{c, p, s} {
				if left := each.sockets(t); len(left) > 0 {
					t.Errorf("%s still has %v", each.name, left)
				}
			}
			if apart, _ := w.flowsApart(s.on); apart != 0 {
				t.Errorf("%d differ", apart)
			}
		})
	}
}

// sockets gives the states of the connections that are not over.
func (is *box) sockets(t *testing.T) (states []string) {
	err := in(is.space, func() error {
		data, err := os.ReadFile("/proc/thread-self/net/tcp")
		for _, line := range strings.Split(string(data), "\n")[1:] {
			if fields := strings.Fields(line); len(fields) > 3 && fields[3] != "0A" && fields[3] != "06" {
				states = append(states, fields[3])
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return states
}

// The active one has heard, and answered, what the standby has not, and dies.
func TestStandbyIsBehind(t *testing.T) { standbyIsBehind(t, "") }

// The same when nothing is left of the pair as the standby hears again.
func TestLeftoverIsBehind(t *testing.T) { standbyIsBehind(t, "leftover") }

// And when it is the active one of the next pair by then.
func TestNextActiveIsBehind(t *testing.T) { standbyIsBehind(t, "next") }

func standbyIsBehind(t *testing.T, then string) {
	workers := 2
	if then == "next" {
		workers = 1 // what keeps the pair known to a second one is for the first pair only
	}
	w, c, p, s := setup(t, workers, 0, 0, workers-1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	deaf, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{
		asm.Mov.Imm(asm.R0, 2), // TCX_DROP
		asm.Return(),
	}})
	w.must(err)
	defer deaf.Close()
	var all []*talker
	for range 4 {
		all = append(all, w.dialAsk(c))
	}
	time.Sleep(100 * time.Millisecond)
	var at link.Link
	w.must(in(s.space, func() error {
		device, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		at, err = link.AttachTCX(link.TCXOptions{Interface: device.Attrs().Index, Program: deaf, Attach: ebpf.AttachTCXIngress})
		return err
	}))
	for range 5 {
		for _, is := range all {
			w.must(is.ask(500, 700))
		}
	}
	w.expect(s.on, 0, PairLive)
	w.die(p)
	for _, each := range w.workers {
		switch then {
		case "leftover":
			w.must(each.engine.Holders.Put(pairKey, Holder{Machine: uint32(s.address), Since: monotonic(), Seen: monotonic()}))
			w.must(each.engine.Pairs.Delete(pairKey))
		case "next":
			is := w.pairNow(each)
			is.Machine = [2]uint32{uint32(s.address), uint32(p.address)}
			is.Active, is.Mode, is.Made = 0, PairAlone, is.Made+1
			w.must(each.engine.Pairs.Put(pairKey, is))
		}
	}
	if then != "" {
		// By then the client sends again only once in a while: it is to need that once.
		time.Sleep(1500 * time.Millisecond)
	}
	captures := []*capture{c.capture(t), s.capture(t)}
	w.must(at.Close())
	for range 10 {
		for _, is := range all {
			if err := is.ask(500, 700); err != nil {
				for _, each := range captures {
					each.tell(t, is.connection.LocalAddr().(*net.TCPAddr).Port, 40)
				}
				w.tell(s.on, is.connection.LocalAddr().(*net.TCPAddr).Port)
				t.Fatal(err)
			}
		}
	}
	for _, is := range all {
		t.Logf("longest wait %v", is.slowest)
		if is.slowest > 3*time.Second {
			t.Errorf("a wait of %v", is.slowest)
		}
	}
}

// A standby that has lost something as the connection was opened may send less at
// once. It is not behind while the client has not got even that.
func TestStandbyWaitsForTheClient(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	w.must(in(s.space, func() error {
		routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
		for _, each := range routes {
			if each.Gw != nil {
				each.InitCwnd = 1
				err = errors.Join(err, netlink.RouteReplace(&each))
			}
		}
		return err
	}))
	deaf, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{
		asm.Mov.Imm(asm.R0, 2), // TCX_DROP
		asm.Return(),
	}})
	w.must(err)
	defer deaf.Close()
	connection, err := c.dial(theVIP+":80", 5*time.Second)
	w.must(err)
	defer connection.Close()
	is := newTalker(connection)
	is.patience = 20 * time.Second
	time.Sleep(100 * time.Millisecond)
	var at link.Link
	w.must(in(c.space, func() error {
		device, err := netlink.LinkByName("eth0")
		if err != nil {
			return err
		}
		at, err = link.AttachTCX(link.TCXOptions{Interface: device.Attrs().Index, Program: deaf, Attach: ebpf.AttachTCXIngress})
		return err
	}))
	time.AfterFunc(4*time.Second, func() { _ = at.Close() })
	w.must(is.ask(100, 9000))
	time.Sleep(300 * time.Millisecond)
	if apart, _ := w.flowsApart(s.on); apart != 0 {
		t.Errorf("%d without a standby", apart)
	}
	w.die(p)
	w.must(is.ask(100, 9000))
}

// What the client confirms is lost on its way to the active machine, which then
// says again what the client has. It is to be told so, wherever the client is.
func TestConfirmationsAreLost(t *testing.T) {
	for client, name := range []string{"beside the active one", "beside the standby"} {
		t.Run(name, func(t *testing.T) {
			w, c, p, s := setup(t, 2, client, 0, 1)
			go serve(p.listen(t, ":80"), nil)
			go serve(s.listen(t, ":80"), nil)
			deaf, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{
				asm.LoadMem(asm.R2, asm.R1, 0, asm.Word), // its length
				asm.Mov.Imm(asm.R0, 2),                   // TCX_DROP
				asm.JLT.Imm(asm.R2, 100, "small"),
				asm.Mov.Imm(asm.R0, -1), // TCX_NEXT
				asm.Return().WithSymbol("small"),
			}})
			w.must(err)
			defer deaf.Close()
			connection, err := c.dial(theVIP+":80", 5*time.Second)
			w.must(err)
			defer connection.Close()
			is := newTalker(connection)
			is.patience = 30 * time.Second
			time.Sleep(100 * time.Millisecond)
			var at link.Link
			w.must(in(p.space, func() error {
				device, err := netlink.LinkByName("eth0")
				if err != nil {
					return err
				}
				at, err = link.AttachTCX(link.TCXOptions{Interface: device.Attrs().Index, Program: deaf, Attach: ebpf.AttachTCXIngress})
				return err
			}))
			time.AfterFunc(300*time.Millisecond, func() { _ = at.Close() })
			w.must(is.ask(300, 200000))
			if is.slowest > 3*time.Second {
				t.Errorf("it took %v", is.slowest)
			}
			w.expect(s.on, 0, PairLive)
			if apart, _ := w.flowsApart(s.on); apart != 0 {
				t.Errorf("%d without a standby", apart)
			}
			t.Logf("longest wait %v", is.slowest)
		})
	}
}

// Neither machine has got what the client says when the active one dies. Once
// virtax has told that it is gone the standby answers the next time the client
// says it. Without that it is known only by what the client says again, thrice at
// most, and more and more seldom: that takes longer, and nothing is lost by it.
func TestDiesWhileBothMiss(t *testing.T) {
	for name, test := range map[string]struct {
		client int
		told   bool
		most   time.Duration
	}{
		"told, client beside the active one":   {0, true, 2500 * time.Millisecond},
		"told, client beside the standby":      {1, true, 2500 * time.Millisecond},
		"silent, client beside the active one": {0, false, 15 * time.Second},
		"silent, client beside the standby":    {1, false, 15 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			w, c, p, s := setup(t, 2, test.client, 0, 1)
			go serve(p.listen(t, ":80"), nil)
			go serve(s.listen(t, ":80"), nil)
			deaf, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{
				asm.LoadMem(asm.R2, asm.R1, 0, asm.Word), // its length
				asm.Mov.Imm(asm.R0, 2),                   // TCX_DROP
				asm.JGT.Imm(asm.R2, 1000, "large"),
				asm.Mov.Imm(asm.R0, -1), // TCX_NEXT
				asm.Return().WithSymbol("large"),
			}})
			w.must(err)
			defer deaf.Close()
			connection, err := c.dial(theVIP+":80", 5*time.Second)
			w.must(err)
			defer connection.Close()
			is := newTalker(connection)
			is.patience = 30 * time.Second
			w.must(is.ask(20000, 100))
			time.Sleep(100 * time.Millisecond)
			captures := []*capture{c.capture(t), p.capture(t), s.capture(t)}
			var all []link.Link
			for _, each := range []*box{p, s} {
				w.must(in(each.space, func() error {
					device, err := netlink.LinkByName("eth0")
					if err != nil {
						return err
					}
					at, err := link.AttachTCX(link.TCXOptions{Interface: device.Attrs().Index, Program: deaf, Attach: ebpf.AttachTCXIngress, Anchor: link.Head()})
					all = append(all, at)
					return err
				}))
			}
			heard := make(chan time.Time, 1)
			go func() {
				time.Sleep(200 * time.Millisecond)
				w.die(p)
				time.Sleep(500 * time.Millisecond)
				if test.told { // as the daemon does
					now := w.pairNow(s.on)
					now.Active, now.Mode = 1, PairAlone
					w.must(s.on.engine.Pairs.Put(pairKey, now))
				}
				time.Sleep(700 * time.Millisecond)
				for _, each := range all {
					_ = each.Close()
				}
				heard <- time.Now()
			}()
			w.must(is.ask(20000, 100))
			if took := time.Since(<-heard); took > test.most {
				t.Errorf("answered %v after the standby could hear it", took)
				w.tell(s.on, connection.LocalAddr().(*net.TCPAddr).Port)
				for _, each := range captures {
					each.tell(t, connection.LocalAddr().(*net.TCPAddr).Port, 60)
				}
			} else {
				t.Logf("answered %v after the standby could hear it", took)
			}
			w.must(is.ask(20000, 20000))
		})
	}
}

func TestLoss(t *testing.T) { withLoss(t, 0) }

func TestLossBesideTheStandby(t *testing.T) { withLoss(t, 1) }

func withLoss(t *testing.T, client int) {
	w, c, p, s := setup(t, 2, client, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	loser, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{
		asm.FnGetPrandomU32.Call(),
		asm.Mod.Imm(asm.R0, 100),
		asm.JEq.Imm(asm.R0, 0, "lose"),
		asm.Mov.Imm(asm.R0, -1), // TCX_NEXT
		asm.Return(),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("lose"), // TCX_DROP
		asm.Return(),
	}})
	w.must(err)
	defer loser.Close()
	// On the wire, on both ways: a sender that is told of it does something else.
	lose := func(space netns.NsHandle, device int) {
		w.must(in(space, func() error {
			at, err := link.AttachTCX(link.TCXOptions{Interface: device, Program: loser, Attach: ebpf.AttachTCXIngress, Anchor: link.Head()})
			if err == nil {
				t.Cleanup(func() { _ = at.Close() })
			}
			return err
		}))
	}
	for _, each := range []*box{c, p, s} {
		lose(each.on.space, int(each.tap))
		var own int
		w.must(in(each.space, func() error {
			device, err := netlink.LinkByName("eth0")
			if err == nil {
				own = device.Attrs().Index
			}
			return err
		}))
		lose(each.space, own)
	}
	captures := []*capture{c.capture(t), p.capture(t), s.capture(t)}
	var group sync.WaitGroup
	died := make(chan struct{})
	for i := range 8 {
		is := w.dialAsk(c)
		is.patience = 60 * time.Second // TCP's own, when what it sends again is lost too: see TestDiesWhileBothMiss
		group.Go(func() {
			for round := range 30 {
				if round == 15 {
					<-died
				}
				if err := is.ask(20000*(i%2), 60000*((i+1)%2)); err != nil {
					t.Errorf("connection %d: %v", i, err)
					w.tell(s.on, is.connection.LocalAddr().(*net.TCPAddr).Port)
					for _, each := range captures {
						each.tell(t, is.connection.LocalAddr().(*net.TCPAddr).Port, 60)
					}
					if raw, err := is.connection.(*net.TCPConn).SyscallConn(); err == nil {
						_ = raw.Control(func(fd uintptr) {
							if own, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
								t.Logf("   the client's own: %+v", *own)
							}
						})
					}
					return
				}
			}
		})
	}
	time.Sleep(2 * time.Second)
	if is := w.pairNow(s.on); is.Mode != PairLive {
		t.Errorf("loss alone ended the pair, or that the two were not asked for %v: %+v", time.Duration(w.held.Load()), is)
		var key FlowKey
		var flow Flow
		for all := s.on.engine.Flows.Iterate(); all.Next(&key, &flow); {
			if flow.Side[0].Tries+flow.Side[1].Tries > 0 {
				w.tell(s.on, int(key.ClientPort>>8|key.ClientPort<<8))
				t.Logf("    first try %d ms before the active one last spoke, last %d ms", (int64(is.Spoke[0])-int64(flow.Side[0].Since))/1e6, (int64(is.Spoke[0])-int64(flow.Side[0].Tried))/1e6)
			}
		}
	}
	w.die(p)
	close(died)
	group.Wait()
	if apart, _ := w.flowsApart(s.on); apart != 0 {
		t.Errorf("%d differ", apart)
	}
}

// After a takeover the pair is removed, and what remains is an ordinary holder
// that numbers its older connections in its own way.
func TestPairIsRemoved(t *testing.T) {
	for _, client := range []int{0, 1} {
		t.Run(fmt.Sprintf("client on w%d", client), func(t *testing.T) {
			w, c, p, s := setup(t, 2, client, 0, 1)
			go serve(p.listen(t, ":80"), nil)
			go serve(s.listen(t, ":80"), nil)
			is := w.dialAsk(c)
			w.die(p)
			w.must(is.ask(3000, 9000))
			w.expect(s.on, 1, PairAlone)
			for _, each := range w.workers {
				w.must(each.engine.Holders.Put(pairKey, Holder{Machine: uint32(s.address), Since: monotonic(), Seen: monotonic()}))
				w.must(each.engine.Pairs.Delete(pairKey))
			}
			for range 50 {
				w.must(is.ask(3000, 30000))
			}
			if is.slowest > 3*time.Second {
				t.Errorf("a wait of %v", is.slowest)
			}
			w.must(w.dialAsk(c).ask(10, 9000))
		})
	}
}

// A machine that has taken over is given an address whose numbers another
// worker still has from the machine before it. Those are not to be used.
func TestLeftoverNumbers(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.die(p)
	w.must(is.ask(3000, 9000))
	var of FlowKey
	var skew Skew
	left := 0
	for entries := s.on.engine.Skews.Iterate(); entries.Next(&of, &skew); left++ {
		skew.Clock += 5000
		skew.Seq += 100000
		w.must(c.on.engine.Skews.Put(of, skew))
	}
	if left == 0 {
		t.Fatal("the one that took over has no numbers of its own")
	}
	for _, each := range w.workers {
		w.must(each.engine.Holders.Put(pairKey, Holder{Machine: uint32(s.address), Since: monotonic(), Seen: monotonic()}))
		w.must(each.engine.Pairs.Delete(pairKey))
	}
	is.slowest = 0
	for range 50 {
		w.must(is.ask(3000, 30000))
	}
	if is.slowest > time.Second {
		t.Errorf("a wait of %v", is.slowest)
	}
}

// The answer to a SYN from before the pair passes when there is one. The standby
// is a copy with this connection in it, and numbers as the active machine does.
func TestOpensAsThePairBegins(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	for _, each := range w.workers {
		w.must(each.engine.Pairs.Delete(pairKey))
	}
	go serve(p.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.pair(p, s, PairReady)
	from, to := is.connection.RemoteAddr().(*net.TCPAddr), is.connection.LocalAddr().(*net.TCPAddr)
	own, gateway := p.address.Hardware(), address(theGateway).Hardware()
	frame := append(append(gateway[:], own[:]...), 0x08, 0x00, 0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0)
	frame = append(append(frame, from.IP.To4()...), to.IP.To4()...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(from.Port))
	frame = binary.BigEndian.AppendUint16(frame, uint16(to.Port))
	frame = append(frame, 1, 2, 3, 4, 5, 6, 7, 8, 5<<4, 0x12, 0xff, 0xff, 0, 0, 0, 0) // a SYN and an ACK
	w.must(in(p.space, func() error {
		device, err := net.InterfaceByName("eth0")
		if err != nil {
			return err
		}
		socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(socket)
		return unix.Sendto(socket, frame, 0, &unix.SockaddrLinklayer{Ifindex: device.Index, Halen: 6})
	}))
	time.Sleep(100 * time.Millisecond)
	w.must(is.ask(100, 5000))
	var of FlowKey
	var flow Flow
	heard := false
	for entries := s.on.engine.Flows.Iterate(); entries.Next(&of, &flow); {
		if of.ClientPort != uint16(to.Port)>>8|uint16(to.Port)<<8 {
			continue
		}
		heard = flow.Side[0].Is&2 != 0
		if flow.Side[0].Start != 0 {
			t.Errorf("the standby would be taken to number from %d on, not from 0", flow.Side[0].Start)
		}
	}
	if !heard {
		t.Error("the answer to the SYN has not passed")
	}
}

// The client says one thing after a standby has come, and waits. The standby's
// worker may hear the standby first, and can use what it says only once it has
// heard the active one too: were it not asked then, the client would hear of
// nothing before it says the same once more, which may be many seconds later.
func TestStandbyIsMet(t *testing.T) { standbyIsMet(t, false) }

// The numbers of the machine it was copied from are given up for its own.
func TestCopiedNumbersAreReplaced(t *testing.T) { standbyIsMet(t, true) }

func standbyIsMet(t *testing.T, copied bool) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.must(is.ask(100, 100))
	time.Sleep(200 * time.Millisecond)
	var of FlowKey
	var flow Flow
	if !s.on.engine.Flows.Iterate().Next(&of, &flow) {
		t.Fatal("no connection")
	}
	// As in a new pair, in which neither has been heard yet.
	w.must(s.on.engine.Flows.Delete(of))
	own := of
	own.Machine = uint32(s.address)
	var numbers Skew
	w.must(s.on.engine.Skews.Lookup(own, &numbers))
	w.must(s.on.engine.Skews.Delete(own))
	if copied {
		w.must(s.on.engine.Skews.Put(own, Skew{Seq: numbers.Seq + 1000, Is: SkewCopied}))
	}
	// The client says a byte again that both have: each answers how far it is.
	from, to, theirs, gateway := c.address.Bytes(), address(theVIP).Bytes(), c.address.Hardware(), address(theGateway).Hardware()
	frame := append(append(gateway[:], theirs[:]...), 0x08, 0x00, 0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0)
	frame = append(append(frame, from[:]...), to[:]...)
	frame = binary.NativeEndian.AppendUint16(frame, of.ClientPort)
	frame = binary.NativeEndian.AppendUint16(frame, of.Port)
	frame = binary.BigEndian.AppendUint32(frame, flow.ClientSent-1)
	frame = binary.BigEndian.AppendUint32(frame, flow.ClientGot)
	frame = append(frame, 5<<4, 0x10, 0xff, 0xff, 0, 0, 0, 0)
	sum := func(bytes []byte, all uint32) uint16 {
		for i := 0; i < len(bytes); i += 2 {
			all += uint32(binary.BigEndian.Uint16(bytes[i:]))
		}
		for all>>16 != 0 {
			all = all&0xffff + all>>16
		}
		return ^uint16(all)
	}
	binary.BigEndian.PutUint16(frame[24:], sum(frame[14:34], 0))
	binary.BigEndian.PutUint16(frame[50:], sum(frame[26:], unix.IPPROTO_TCP+20))
	w.must(in(c.space, func() error {
		device, err := net.InterfaceByName("eth0")
		if err != nil {
			return err
		}
		socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(socket)
		return unix.Sendto(socket, frame, 0, &unix.SockaddrLinklayer{Ifindex: device.Index, Halen: 6})
	}))
	flow = Flow{}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && flow.Side[0].Is&flow.Side[1].Is&1 == 0; {
		time.Sleep(20 * time.Millisecond)
		_ = s.on.engine.Flows.Lookup(of, &flow)
	}
	if flow.Side[0].Is&1 == 0 || flow.Side[1].Is&1 == 0 {
		t.Errorf("known after one question: the active one %v, the standby %v", flow.Side[0].Is&1 != 0, flow.Side[1].Is&1 != 0)
	}
	if err := s.on.engine.Skews.Lookup(own, &numbers); err != nil || numbers.Is&SkewCopied != 0 {
		t.Errorf("the standby's numbers are %+v, %v", numbers, err)
	}
}

// asks has neither side of the pair go on alone before that is settled.
func (w *world) asks() {
	for _, each := range w.workers {
		is := w.pairNow(each)
		is.Asks = 1
		w.must(each.engine.Pairs.Put(pairKey, is))
	}
}

// The active machine and its worker fall silent: that may be the way to them.
func TestStandbyAsks(t *testing.T) {
	w, c, p, s := setup(t, 2, 1, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.asks()
	w.die(p)
	answered := make(chan error, 1)
	go func() { answered <- is.ask(3000, 9000) }()
	time.Sleep(2500 * time.Millisecond)
	select {
	case err := <-answered:
		t.Errorf("answered before anything was settled: %v", err)
	default:
	}
	now := w.pairNow(s.on)
	if now.Active != 0 || now.Mode != PairLive || now.Wants != 1 {
		t.Errorf("the pair is %+v", now)
	}
	now.Active, now.Mode = 1, PairAlone
	w.must(s.on.engine.Pairs.Put(pairKey, now))
	w.must(<-answered)
	for range 20 {
		w.must(is.ask(3000, 9000))
	}
}

// Its worker is there, so it is the machine that has died: nothing is asked.
// The keeper's daemon has died, and its programs keep the pair all the same.
func TestKeepersDaemonDies(t *testing.T) {
	w := newWorld(t, 2)
	c, p, s := w.box("c", 0, "10.64.0.2"), w.box("p", 0, "10.64.0.3"), w.box("s", 1, "10.64.0.4")
	w.hold(p, s)
	w.pair(p, s, PairLive)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() { // the other worker's daemon lives, and asks all along
		for {
			select {
			case <-stop:
				return
			case <-time.After(150 * time.Millisecond):
				_ = in(p.on.space, func() error { return p.on.engine.Say(SaysAsk, theNetwork, pairKey.Address, 5) })
			}
		}
	}()
	for range 20 {
		time.Sleep(150 * time.Millisecond)
		w.must(is.ask(2000, 9000))
		if silent := time.Duration(monotonic() - w.pairNow(p.on).Heard); silent > 500*time.Millisecond {
			t.Fatalf("the keeper's programs were last heard %v ago", silent)
		}
	}
	if w.pairNow(p.on).Lost != 0 {
		t.Error("the keeper was given up")
	}
	w.expect(s.on, 0, PairLive)
	w.die(p)
	w.must(is.ask(2000, 9000))
	w.expect(s.on, 1, PairAlone)
}

func TestStandbyNeedNotAsk(t *testing.T) {
	w, c, p, s := setup(t, 2, 1, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.asks()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				_ = in(p.on.space, func() error { return p.on.engine.Say(SaysHere, theNetwork, pairKey.Address, 5) })
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	w.die(p)
	w.must(is.ask(3000, 9000))
	w.expect(s.on, 1, PairAlone)
	t.Logf("longest wait %v", is.slowest)
}

// The keeper falls silent: the active machine says nothing until it is settled.
func TestActiveAsks(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.asks()
	w.must(in(s.on.space, func() error {
		under, err := netlink.LinkByName("under")
		if err != nil {
			return err
		}
		return netlink.LinkSetDown(under)
	}))
	answered := make(chan error, 1)
	go func() { answered <- is.ask(3000, 9000) }()
	time.Sleep(2500 * time.Millisecond)
	select {
	case err := <-answered:
		t.Errorf("answered before anything was settled: %v", err)
	default:
	}
	if now := w.pairNow(p.on); now.Lost != 0 {
		t.Errorf("the pair is %+v", now)
	}
	w.must(p.on.engine.Pairs.Delete(pairKey))
	w.must(<-answered)
	for range 20 {
		w.must(is.ask(3000, 9000))
	}
}

// The numbers of the machine a standby was copied from are for a connection it
// is not known on, and not for one on which the two differ or that is new. Before
// the standby is known they take the place of what is left of another machine.
func TestCopiedNumbersAreGiven(t *testing.T) {
	w, _, p, s := setup(t, 2, 0, 0, 1)
	keeper, giver := s.on, p.on
	made := w.pairNow(keeper).Made
	for i, is := range []struct {
		ready   bool
		flow    uint32
		made    uint64 // the flow's pair
		has, of uint32 // the numbers there are, and the pair the new ones are for
		want    uint32
	}{
		{want: 1},
		{flow: FlowClient, made: made, want: 1},
		{flow: FlowApart, made: made},
		{flow: FlowOpened, made: made},
		{flow: FlowApart, made: made + 1, want: 1},
		{has: 7, want: 7},
		{of: 1},
		{ready: true, want: 1},
		{ready: true, has: 7, want: 1},
		{ready: true, has: 7, of: 1, want: 7},
	} {
		pair := w.pairNow(keeper)
		if pair.Mode = PairLive; is.ready {
			pair.Mode = PairReady
		}
		w.must(keeper.engine.Pairs.Put(pairKey, pair))
		of := FlowKey{Network: pairKey.Network, Address: pairKey.Address, Client: 7, Port: 8, ClientPort: uint16(100 + i)}
		if is.flow != 0 {
			w.must(keeper.engine.Flows.Put(of, Flow{Made: is.made, Is: is.flow, Seen: monotonic()}))
		}
		of.Machine = uint32(s.address)
		if is.has != 0 {
			w.must(keeper.engine.Skews.Put(of, Skew{Seq: is.has, Seen: monotonic()}))
		}
		for range 5 {
			w.must(in(giver.space, func() error {
				return giver.engine.Give(of, Skew{Seq: 1, Is: SkewCopied, Made: uint32(made) + is.of})
			}))
			time.Sleep(50 * time.Millisecond)
		}
		var got Skew
		if err := keeper.engine.Skews.Lookup(of, &got); err != nil && is.want != 0 || got.Seq != is.want {
			t.Errorf("%d: got %d, not %d", i, got.Seq, is.want)
		}
	}
}

// Numbers are taken by the worker that has the machine, and by no other.
func TestNumbersAreGiven(t *testing.T) {
	w, _, p, s := setup(t, 2, 0, 0, 1)
	for _, machine := range []*box{p, s} {
		of := FlowKey{Network: pairKey.Network, Address: pairKey.Address, Client: 7, Port: 8, ClientPort: 9, Machine: uint32(machine.address)}
		want := Skew{Seq: 1, Clock: 2, Sent: 3, Stamp: 4, Is: 5, Got: 6}
		var got Skew
		var err error
		for range 20 { // the daemon says it again and again too
			w.must(in(w.workers[1].space, func() error { return w.workers[1].engine.Give(of, want) }))
			time.Sleep(50 * time.Millisecond)
			if err = w.workers[0].engine.Skews.Lookup(of, &got); err == nil {
				break
			}
		}
		if machine == s {
			if err == nil {
				t.Error("a worker took the numbers of a machine that is not there")
			}
			continue
		}
		w.must(err)
		if got.Seen = 0; got != want {
			t.Errorf("got %+v, not %+v", got, want)
		}
	}
}

// The worker that keeps the pair goes away, and the standby with it.
func TestKeeperDies(t *testing.T) {
	w, c, p, s := setup(t, 2, 0, 0, 1)
	go serve(p.listen(t, ":80"), nil)
	go serve(s.listen(t, ":80"), nil)
	is := w.dialAsk(c)
	w.must(in(s.on.space, func() error {
		under, err := netlink.LinkByName("under")
		if err != nil {
			return err
		}
		return netlink.LinkSetDown(under)
	}))
	for range 20 {
		w.must(is.ask(2000, 9000))
	}
	t.Logf("longest wait %v", is.slowest)
	w.must(w.dialAsk(c).ask(10, 9000))
}

// The kernel looks at a million instructions of a program and no more. This
// says how near to that each one is, before another kernel looks a little longer.
func TestKernelHasRoom(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, for network namespaces and packet programs")
	}
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	all, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats}})
	if err != nil {
		t.Fatal(err)
	}
	defer all.Close()
	for name, program := range all.Programs {
		var looked int
		_, after, _ := strings.Cut(program.VerifierLog, "processed ")
		if _, err := fmt.Sscan(after, &looked); err != nil {
			t.Fatalf("%s: %v in %q", name, err, program.VerifierLog)
		}
		t.Logf("%s: %d", name, looked)
		if looked > 850_000 {
			t.Errorf("%s: %d instructions are looked at, of a million at most", name, looked)
		}
	}
}
