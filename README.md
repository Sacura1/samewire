# Samewire

Samewire keeps a virtual machine's TCP connections open when the machine dies, or its whole server does. It works on the private networks of [virtax](https://github.com/boxd-sh/virtax), and nothing is installed in the machine, the service or the client.

[![Watch the demo, a minute and a half](https://img.youtube.com/vi/bB4jL0T0_18/maxresdefault.jpg)](https://youtu.be/bB4jL0T0_18)

**[Watch the demo](https://youtu.be/bB4jL0T0_18)** (1:32) · [Run it](#run-it) · [Check it yourself](#check-it-yourself) · [How it works](docs/how-it-works.md) · [Results](results)

`samewire standby NETWORK ADDRESS` keeps a second running copy of the machine that holds an address. When the machine dies, or its whole server does, the copy goes on with the same open TCP connections. PostgreSQL sessions, Redis and TLS downloads carry on, with nothing changed in the client or in the service.

Samewire also [adds one thing to virtax itself](virtax/README.md): a standby that has come to differ from its machine is made the same again as it runs, in some 0.3 seconds.

A standby takes over an address, so that address has to be able to move, and a virtax network has no such thing: it carries traffic from one machine to another machine, and nothing else. A broadcast reaches nobody and a multicast group has no members. Samewire makes the network behave like one wire, and that is of use without a standby too:

- **Addresses that move.** Allow an address on a network, and whichever machine announces it has it. keepalived fails over as it does on hardware. A machine keeps its addresses when virtax moves it to another worker or wakes it.
- **Broadcast and multicast** between the machines of a network, on one worker or across many. mDNS, VRRP, ROS 2 discovery and the like work as they are shipped.
- **Live network forks.** `samewire fork NETWORK` copies every running machine of a network, with memory and disks, at one instant, onto a network of its own. In the copy each machine is still reached at its old address, so TCP connections between the machines carry on, in the original and in the copy.

## What it looks like

### A machine dies, its connections do not

```console
$ sudo samewire standby shop 192.168.90.50
copying 10.200.0.2, which holds 192.168.90.50
10.200.0.4 is ready to take 192.168.90.50 over from 10.200.0.2, after 2.9 s

$ sudo samewire watch
14:58:49.198  shop: 10.200.0.4 took 192.168.90.50 over from 10.200.0.2, connections and all
14:59:04.197  shop: 10.200.0.5 is ready to take 192.168.90.50 over from 10.200.0.4
```

We killed the machine that has the address **10,150 times**, 50 times in a row under the same 17 open connections, and no connection broke. Half of the pauses were under a second, 998 of 1000 under four, and the longest was 13. Each square is one kill, and [the logs](results/kills) are there to count again. That was on virtax as it comes, before we changed it:

![Every one of the 10,150 kills, coloured by how long the clients waited](results/kills.svg)

With the change to virtax we ran [1,000 more](results/README.md#a-thousand-more-with-the-change-to-virtax), each with a new TLS connection. 750 came once that one had its standby, and nothing broke. The other 250 came on purpose just as it was opened: 83 of those newest connections ended with their machine, and every other one went on.

What the tests do to it, on real virtax, while clients check every byte they get:

| What happens | What the clients see |
| - | - |
| The machine is killed, with 27 connections open, some sending or receiving without end | none broken, longest wait 1.5 s |
| Its successor is killed too, some 20 seconds later | none broken, longest wait 1.8 s |
| Whichever machine has the address is killed 50 times in a row, with the same 17 connections open all along, and that 203 times over | none broken in 10,150 kills; median wait 1.0 s on one server and 0.9 s on two, longest 6.6 s and 13.1 s |
| It is killed in the middle of a PostgreSQL session with a temporary table, 300 Redis `INCR`s and a 48 MB download over TLS | the same session goes on, every `INCR` counted once, the file is intact |
| Four PostgreSQL clients save rows without end, each commit synced, as the machine is killed and then its successor's whole server is reset | the four sessions go on; the last machine is then cut off too and started again from its disk, and [every row that was answered is there](results/README.md#every-row-that-was-answered): 128,369 in three runs |
| A new TLS connection is opened and the machine killed, 8 times, while all those before stay open | none broken; a new one is covered after 0.3 s, or 0.7 s on two servers. If the service gives each copy other keys it takes about a second, at the most 2.2; on virtax as it comes 12 s, and up to 41 |
| The active machine's server is cut off while its standby is being updated, 14 times, two of them just as the update is announced | the standby goes on with the connections, and the machine that was cut off is silent |
| The server it runs on freezes, and comes back 28 seconds later | 382,951 answers with the freeze on either side, none broken, longest wait 4.0 s |
| It is moved live to another server and back | none broken, longest wait 0.8 s |
| Samewire itself is killed or restarted on either server | none broken, longest wait 0.2 s, and the standby stays |
| The two servers are cut off from each other, and both live, with virtax's control on a third | one of the two machines goes on after 0.6 to 1.7 s, and never both. With the control on one of the two, both would answer, and Samewire warns of it |

These are [test/standby.sh](test/standby.sh), [test/kills.sh](test/kills.sh), [test/databases.sh](test/databases.sh), [test/tls.sh](test/tls.sh), [test/upkeep.sh](test/upkeep.sh), [test/midway.sh](test/midway.sh) and [test/split.sh](test/split.sh), and [results](results) has what they said. The frozen server was done by hand, as it takes a server to freeze.

What a standby costs in speed, measured by [test/speed.sh](test/speed.sh) on servers of 4 processors, the median of three turns:

| | Up | Down | 100 bytes there and back |
| - | - | - | - |
| One server, no standby | 8.8 Gbit/s | 14.6 Gbit/s | 111 µs |
| One server, with a standby | 7.8 Gbit/s | 9.8 Gbit/s | 128 µs |
| Two servers, no standby | 2.5 Gbit/s | 2.5 Gbit/s | 361 µs |
| Two servers, with a standby | 2.6 Gbit/s | 2.4 Gbit/s | 355 µs |

A standby is a second machine that runs everything the first one runs, so read [what it is not for](docs/how-it-works.md#what-a-standby-is-not-for) before you give one to a service that itself calls out to others.

### Shipped software finds its LAN

The same two machines with a stock keepalived, first without Samewire and then with it:

| | virtax alone | with Samewire |
| - | - | - |
| keepalived (VRRP), two routers | both become master, and the address answers nobody | one master; when it is killed, the other has the address in about 3.5 s (one advertisement a second) |
| avahi (mDNS) | `box-two.local` is not found | found, as are the services it offers |
| ROS 2 topic between two machines | nothing arrives | arrives |

[test/software.sh](test/software.sh) is that comparison. Run it yourself, with `OFF=1` for the first column.

### A running network is copied

```console
$ sudo samewire vip add web 192.168.80.10
$ sudo samewire watch
21:52:18.045  web: 192.168.80.10 is now at 10.64.0.12
21:52:28.845  web: 192.168.80.10 is nowhere now (10.64.0.12 had it)
21:52:29.378  web: 192.168.80.10 is now at 10.64.0.13

$ sudo samewire fork web --name web-copy
captured 3 machines at one instant, held still for 152ms
web-copy  net_…
  MACHINE        ID     ADDRESS     STILL REACHED AT
  web-copy-db    mch_…  10.64.0.21  10.64.0.13, 192.168.80.10
  web-copy-app   mch_…  10.64.0.22  10.64.0.15
  web-copy-idle  mch_…  10.64.0.23  10.64.0.14
3 machines in 1.6 s; the original stood still for 0.15 s
```

The pause depends on the machines: in the tests it was 0.15 to 1.8 seconds for three or four machines of 256 MiB.

## Run it

You need a virtax cluster (tested with 0.1.25), root on its workers, and Go to build (1.21 or later, which fetches the release it needs). A cluster on one server is enough: see [virtax's own guide](https://docs.virtax.dev). On virtax as it comes everything works, but a standby that differs is replaced by a new copy, which takes seconds; with the change below it is updated.

```sh
git clone https://github.com/Sacura1/samewire
cd samewire
make
```

Then on each worker, with the address of virtax's API, a file that holds an API key, and the path of `vx`:

```sh
sudo ./samewire install --api 192.0.2.10 --api-key-file ./api-key --vx "$(command -v vx)"
sudo samewire doctor
```

That is all: the machines that run already hear each other's broadcasts from then on. The installer adds a systemd service, and keeps the API key in `/etc/samewire/samewire.env`, readable by root alone. Running it again upgrades.

With several workers, let port 14790 through between them, UDP and TCP, and only between them.

To have standbys updated as they run, build the change to virtax once and put it on each worker. [What it changes](virtax/README.md), and under which licence:

```sh
virtax/build.sh
sudo virtax/install.sh virtax/built   # --undo takes it out again
```

| Command | What it does |
| - | - |
| `samewire status [NETWORK]` | machines, groups and their members, moving addresses and who has them, counters |
| `samewire watch` | follows addresses as they are claimed, moved, released and refused |
| `samewire vip add NETWORK ADDRESS...` | lets addresses or blocks move between the network's machines |
| `samewire standby NETWORK ADDRESS` | keeps a running copy of the machine that holds the address ready to take over |
| `samewire standby list [NETWORK]`, `standby remove NETWORK ADDRESS` | shows the standbys, how many connections each has, and on how many it differs or is behind; removes one |
| `samewire limit NETWORK PACKETS` | how many packets a second each machine may send to everyone (1000 unless changed) |
| `samewire off NETWORK`, `on NETWORK` | leaves a network as virtax has it, and back |
| `samewire fork NETWORK [--name NAME] [--sealed]` | copies the running network; a sealed copy reaches nothing outside |
| `samewire fork list`, `fork remove FORK` | lists forks; removes one with its machines and disks |
| `samewire doctor` | checks the worker and says what is not in order |
| `samewire uninstall` | removes Samewire from the worker |

Settings are labels on virtax's networks, so a change made on one worker is followed by all of them within seconds. `install --default off` leaves networks alone until they are turned on. Prometheus metrics are at `127.0.0.1:9478/metrics`.

## Check it yourself

On one server with virtax and Samewire, in about five minutes:

```sh
export VIRTAX_API=... VIRTAX_API_KEY=...
KILLS=10 ./test/kills.sh
```

It starts a server and a client, opens seventeen connections, and kills whichever machine has the address, ten times. Each answer has to be a digest of everything that was ever said on its connection, so a byte that is lost, doubled or changed shows. These lines are the ones to look at:

```
  ok    kill 1: 10.200.0.3 died, 10.200.0.4 went on; longest wait 0.87 s
  ...
  ok    small: 14210 answers, 0 broken, longest wait 1.58, 1 Mbit/s
  ok    and each of its 1021 numbers had its own answer
  ok    one that says a number every 45 seconds: 1377 k1-srv 1377 1377
```

What we ran is in [results](results), a log for each round. `./test/kills.py` counts them again and draws [the picture](results/kills.svg):

```sh
./test/kills.py /tmp/kills.svg "One server=results/kills/one-server" "Two servers=results/kills/two-servers"
```

## What is new here

- **TCP that outlives its machine, without the machine knowing.** Two copies of a running machine get the same input. A packet program compares what the two say on each connection, translates between their sequence numbers, timestamps and acknowledgements, and lets the client hear the active one alone. Neither the guest's kernel, nor the service, nor the client takes part.
- **Two machines that part are made one again, as they run.** What two copies of a machine do comes to differ sooner or later. We changed virtax's monitor and storage server so that a running standby can be given just the memory and disk blocks that either has written since, with its machine held still for some 15 milliseconds.
- **A standby made from a machine at work.** It starts as a copy of the memory, so it has the connections that were open before anyone asked for a standby. After a takeover the next standby is made by itself.
- **One that answers, when a third server can settle it.** When two servers lose each other but both live, neither goes on before virtax's control has settled which. That takes some 20 milliseconds, and only when a whole server is silent. It needs the control on a third server, or on three or more. When it runs on one of the two, nobody can settle it, and both machines answer until the servers meet again: `samewire standby` warns of that when it makes such a standby, and `standby list` and `status` say so.
- **An eBPF engine ahead of virtax's own.** Virtax attaches a program to each machine's tap that drops broadcast, multicast and foreign addresses. Samewire attaches ahead of it, takes just those packets, and leaves all others to virtax. It reads virtax's own maps to know who is on which network, so the two cannot disagree.
- **Isolation that does not trust the packet.** A packet's network follows from the tap it came from, never from what it says. A machine can only hold addresses you allowed on its network, and two networks can use the same address.
- **Multicast that is not a flood.** Samewire asks machines for their groups and copies a group's packets only to its members. Each machine has a limit on what it sends to everyone.
- **Failover in the kernel.** An address moves when the first packet of its new holder is seen, in the packet program itself. Forwarding goes on while the daemon is stopped or upgraded.
- **Forking a network and not just a machine.** Virtax can start machines from a point, but each gets a new address, so what was connected is cut. Samewire captures all machines of a network while all are held still, and gives each copy its former address on a network where nobody else has it.

[How it works](docs/how-it-works.md) has the details and the limits.

## Tests

```sh
make test                      # needs nothing
make engine-test               # needs root: the packet programs under real TCP, with loss, deaths and drift
export VIRTAX_API=... VIRTAX_API_KEY=...
./test/network.sh              # broadcast, multicast, limits, moving addresses
./test/fork.sh                 # forks with open connections, and forks of forks
./test/software.sh             # keepalived, avahi and ROS 2
./test/standby.sh              # a machine dies with its connections open, and then its successor
./test/kills.sh                # KILLS deaths in a row under the same open connections
./test/databases.sh            # the same under PostgreSQL, Redis and nginx with TLS
./test/tls.sh                  # new TLS connections, each followed by a death
./test/speed.sh                # how fast a service is with a standby and without
./test/workers.sh              # broadcast, addresses and forks between two workers, and a live move
./test/upkeep.sh               # standbys between two workers: daemons killed, machines moved
./test/midway.sh               # deaths and cuts in the middle of an update of a standby
./test/split.sh                # two workers cut off from each other
```

Those in `test` make machines on a real cluster, on networks of their own, and remove them.

## Licence

Apache-2.0, except the packet programs in [bpf](bpf), which are GPL-2.0-only, as the kernel asks of them.
