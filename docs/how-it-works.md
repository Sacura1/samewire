# How Samewire works

One daemon runs on each virtax worker. It loads two packet programs and keeps their maps current. The programs do the forwarding; the daemon can stop, crash or be upgraded meanwhile.

```
machine ── tap ─┬─ at_tap (Samewire) ── broadcast, multicast, moving addresses ─┬─ other taps of the network
                │                                                               └─ samewire0 ── other workers
                └─ virtax's own program ── everything else
```

## Whose packet is it

`at_tap` is attached to a tap with TCX, ahead of virtax's program. It looks up the tap in virtax's own pinned map to learn the machine, and the machine to learn its network. Virtax's maps are only ever read, and their shapes are checked before the programs are loaded: a virtax release that changes them is refused with a message, and nothing is attached.

A packet whose sender is neither the machine's address nor one it holds is left to virtax, which drops it. Samewire never makes a spoofed packet pass.

## Broadcast and multicast

A packet to everyone is cloned to each tap of the network on this worker, and sent once to each other worker that has machines on it.

- **The network's own broadcast address.** Virtax gives a machine its address as a /32, so its kernel does not know that `10.127.255.255` is a broadcast. Samewire rewrites it to `255.255.255.255`, which every machine takes, and corrects the checksums.
- **Groups.** The daemon sends each machine an IGMP query when it starts and once a minute, and writes the answers into a map. A group's packets go to the machines that joined it. `224.0.0.0/24` goes to everyone, as the standard has it. If the daemon stops asking, what is known of a machine's groups runs out and it is sent every group: too much, never too little.
- **The limit.** Each machine has a bucket of packets to everyone, 1000 a second and twice that at once unless changed. The rest are dropped at its own tap.

## Addresses that move

An address may move on a network when a label of the network allows it. A machine takes it by announcing it, which is what keepalived, Pacemaker and `arping -U` do. The packet program itself moves the entry, so the very next packet goes to the new holder. The announcement is also sent to every other worker.

The daemon asks a holder every 5 seconds with an ARP probe whether it still has the address, and lets go of one that has not answered for 16 seconds, or whose machine is gone for 2. It asks also for allowed addresses that nobody holds, so an address set without an announcement is found too.

A machine cannot take an address that is not allowed, nor one that virtax gave to a machine of its network. An allowed address that nobody holds goes nowhere, and is not looked for outside.

The entry holds the machine and not its place, so packets follow a machine that virtax moves to another worker.

### When a fork is not finished

Each step of a fork is written down in `/var/lib/samewire/forks` before it is done, in a file that is locked while the command lives. However the command ends, also by `kill -9` or with its terminal, the kernel lets go of the lock. The daemon then resumes the machines that were held still, and removes what was made of the copy, within a few seconds. If the whole host goes down, it does so when the host is back.

### After a move or a wake

Virtax sets a machine's network anew when it was moved live to another worker, was woken or was started from a point. That takes away every address but the machine's own, and the programs inside are not told. The daemon on the worker the machine came to gives them back: to a moved machine what it holds, to a woken one what it held, unless another machine has it by now. An open connection to such an address carries on after a move.

What a hibernated machine held is kept in the daemon's memory. If all daemons are restarted while it sleeps, it has to announce the address itself.

## Between workers

Copies go through `samewire0`, a VXLAN device, on UDP port 14790. A worker takes only what comes from the address of a worker virtax knows, and finds the network by the sending machine's hardware address. As with virtax's own tunnel, the network between the workers is trusted: let nobody else send to that port.

## Forks

`samewire fork` uses virtax's own commands:

1. It takes a point of every machine while they run. This brings most of their memory into the pool.
2. It holds all of them still, notes who holds which moving address, takes the points that count, waits for them, and lets the machines go. No packet is sent by any of them in between, so the copies agree with each other. In the tests three or four machines of 256 MiB were held still for 0.15 to 1.8 seconds. Busy machines with more memory take longer.
3. It makes a network with the same settings, and starts each copy from its point with copies of its disks.
4. Virtax gives each copy a new address. Samewire allows the copy, and it alone, its former address on the new network, and adds that address inside the machine with a small program that it removes again. The same program gives addresses back after a move.

What was connected between the machines finds its peer where it was. What was connected to the outside is not: the outside knows nothing of the copy. `--sealed` keeps the copies from reaching outside at all, which is right for a copy of anything that sends mail or charges cards.

A copy that is stopped and started gets its former address again.

If a step fails, the machines are let go first, and what was made is removed.

## Limits

- IPv4. Virtax networks have no IPv6 between machines.
- 512 machines of a network on one worker, and 64 workers.
- An address block that may move is a /20 at the widest. Of addresses nobody holds, the first 256 of a network are asked for; others are found when they are announced.
- Machines that boot a system of their own, and not an image, are forked with their memory, but Samewire cannot set addresses in them, neither the former one of a fork nor those lost by a move.
- An address is allowed or not for a network as a whole, not for some of its machines.
- Virtual hardware addresses (`use_vmac` in keepalived) do not pass: virtax gives each machine one hardware address.
