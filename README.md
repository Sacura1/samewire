# Samewire

Samewire makes [virtax](https://github.com/boxd-sh/virtax) private networks behave like one wire.

A virtax network carries traffic from one machine to another machine, and nothing else. Software that expects a real LAN does not work on it: a broadcast reaches nobody, a multicast group has no members, and an address cannot move from one machine to another. Samewire adds these, beside an unmodified virtax:

- **Broadcast and multicast** between the machines of a network, on one worker or across many. mDNS, VRRP, ROS 2 discovery and the like work as they are shipped.
- **Addresses that move.** Allow an address on a network, and whichever machine announces it has it. keepalived fails over as it does on hardware. A machine keeps its addresses when virtax moves it to another worker or wakes it.
- **Live network forks.** `samewire fork NETWORK` copies every running machine of a network, with memory and disks, at one instant, onto a network of its own. In the copy each machine is still reached at its old address, so TCP connections between the machines carry on, in the original and in the copy.

Nothing is installed in your machines, and virtax is not patched.

## What it looks like

The same two machines with a stock keepalived, first without Samewire and then with it:

| | virtax alone | with Samewire |
| - | - | - |
| keepalived (VRRP), two routers | both become master, and the address answers nobody | one master; when it is killed, the other has the address in about 3.4 s (one advertisement a second) |
| avahi (mDNS) | `box-two.local` is not found | found, as are the services it offers |
| ROS 2 topic between two machines | nothing arrives | arrives |

[test/software.sh](test/software.sh) is that comparison. Run it yourself, with `OFF=1` for the first column.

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

You need a virtax cluster (tested with 0.1.24), root on its workers, and Go to build (1.21 or later, which fetches the release it needs). A cluster on one server is enough: see [virtax's own guide](https://docs.virtax.dev).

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

With several workers, let UDP port 14790 through between them, and only between them.

| Command | What it does |
| - | - |
| `samewire status [NETWORK]` | machines, groups and their members, moving addresses and who has them, counters |
| `samewire watch` | follows addresses as they are claimed, moved, released and refused |
| `samewire vip add NETWORK ADDRESS...` | lets addresses or blocks move between the network's machines |
| `samewire limit NETWORK PACKETS` | how many packets a second each machine may send to everyone (1000 unless changed) |
| `samewire off NETWORK`, `on NETWORK` | leaves a network as virtax has it, and back |
| `samewire fork NETWORK [--name NAME] [--sealed]` | copies the running network; a sealed copy reaches nothing outside |
| `samewire fork list`, `fork remove FORK` | lists forks; removes one with its machines and disks |
| `samewire doctor` | checks the worker and says what is not in order |
| `samewire uninstall` | removes Samewire from the worker |

Settings are labels on virtax's networks, so a change made on one worker is followed by all of them within seconds. `install --default off` leaves networks alone until they are turned on. Prometheus metrics are at `127.0.0.1:9478/metrics`.

## What is new here

- **An eBPF engine ahead of virtax's own.** Virtax attaches a program to each machine's tap that drops broadcast, multicast and foreign addresses. Samewire attaches ahead of it, takes just those packets, and leaves all others to virtax. It reads virtax's own maps to know who is on which network, so the two cannot disagree.
- **Isolation that does not trust the packet.** A packet's network follows from the tap it came from, never from what it says. A machine can only hold addresses you allowed on its network, and two networks can use the same address.
- **Multicast that is not a flood.** Samewire asks machines for their groups and copies a group's packets only to its members. Each machine has a limit on what it sends to everyone.
- **Failover in the kernel.** An address moves when the first packet of its new holder is seen, in the packet program itself. Forwarding goes on while the daemon is stopped or upgraded.
- **Forking a network and not just a machine.** Virtax can start machines from a point, but each gets a new address, so what was connected is cut. Samewire captures all machines of a network while all are held still, and gives each copy its former address on a network where nobody else has it.

[How it works](docs/how-it-works.md) has the details and the limits.

## Tests

```sh
make test                      # needs nothing
export VIRTAX_API=... VIRTAX_API_KEY=...
./test/network.sh              # broadcast, multicast, limits, moving addresses
./test/fork.sh                 # forks with open connections, and forks of forks
./test/software.sh             # keepalived, avahi and ROS 2
./test/workers.sh              # all of it between two workers, and a live move
```

The last four make machines on a real cluster, on networks of their own, and remove them.

## Licence

Apache-2.0, except the packet programs in [bpf](bpf), which are GPL-2.0-only, as the kernel asks of them.
