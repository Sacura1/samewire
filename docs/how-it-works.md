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

Copies go through `samewire0`, a VXLAN device, on UDP port 14790. A worker takes only what comes from the address of a worker virtax knows, and finds the network by the sending machine's hardware address. As with virtax's own tunnel, the network between the workers is trusted: let nobody else send to that port. What a standby on another worker is updated with goes over TCP on the same port number, encrypted, and is taken only from a worker whose key is on the network's labels.

## Standbys

`samewire standby` writes a wish into a label of the network. The daemon beside the machine that holds the address carries it out: it captures the machine as a fork does, starts the copy, on another worker when there is one with room, and has the two run side by side. The machine is held still for 0.1 to 0.6 seconds, once.

Until the copy runs, a client's new data is answered only once the copy can have it too, so it waits: for two seconds or so. A copy that does not run within 5 is given up, the clients go on with the machine alone, and it is tried again after 15 more, with twice the time. A worker that is too slow twice in a row is left for another if there is one, but for the machine's own only after four times: were that server to fail, both would be gone. What Samewire cannot cut short is a pause that virtax itself is slow to end: were virtax to hang in the very moment the machine is held still, the machine stays so until virtax answers again.

From then on all packets of the address pass the standby's worker, the **keeper**:

```
            ┌────────── to both ──────────▶ active ──┐
client ──▶ keeper                                    ├─▶ keeper ── the active one's bytes ──▶ client
            └─────────────────────────────▶ standby ─┘             (the standby's are compared)
```

It is the standby's worker, and not the active machine's, so that the connections' records are where they are needed when the active machine's worker is lost.

- **What the client hears.** While both live, only what the active machine says, as soon as it says it. What the standby says is compared with it and dropped.
- **What is acknowledged.** Data from the client is acknowledged once both machines have it. What only one has, the client still keeps and sends again: this is what makes a takeover lose nothing.
- **Numbers.** Each kernel picks its own sequence numbers and timestamps for a new connection. The program learns the difference and translates, selective acknowledgements too, for as long as the connection lasts.
- **After a takeover the client may be ahead.** It has heard all that the dead machine said, and its successor says some of that again. A client's kernel does not look at what is said from a place it is past, not even at what has arrived, so Samewire tells it that apart, from where the client is.
- **When the active one is dead.** Its worker says that the machine is gone, or data for it stays unanswered while the standby answers the same data: after 0.3 seconds and two tries when nothing at all is heard from it, after 4 seconds when it does answer other things. A client asks more and more seldom, so where nobody says that the machine is gone and both had missed the same data, that has taken 12 seconds in a test; the connection goes on all the same. The program decides in the kernel, tells the other workers, and the standby has the address.
- **When the two differ.** Two copies of a program can answer differently, as when they are asked for the time. Such a connection stays with the active machine and has no standby; all others keep theirs. The last kilobyte of what each has said on a connection is kept and compared byte for byte with every new message, and longer answers in blocks of 4 KiB. That looks back 128 KiB: a standby that lags by more is not compared for that part. If the active one dies before a difference has shown, what its successor says is still compared with what the client has already heard, and when it does not fit, the client gets a reset and not a wrong byte. A service whose answers depend on how much it happens to read at once, and not on where a message ends, is one that can differ. A standby that has only not said as much yet is behind, and is not counted as ready for that connection until it has: `samewire standby list` shows both, how many differ and on how many it is behind. What then happens depends on virtax, as the next two points say.
- **Updating a standby in place**, where virtax has [Samewire's change](../virtax/README.md). As soon as two answers differ, the standby is made the same as the active machine again. Each machine has been marked when the two were last the same, and virtax notes the pages of memory and the disk blocks written since. The standby is held still and says what it wrote; the active machine is held still for some 15 milliseconds while what either wrote is noted down, with the state of its processors and devices; and that is laid into the standby, which goes on as the active machine was. Were the active machine to die or be cut off meanwhile, the standby takes over as it was before, and is removed only once virtax has confirmed that no address relies on it. The connection has a standby again after some 0.3 to 1 second. When answers go on differing the updates come at most 0.3 seconds after one another, then 0.6, and so on to 2 seconds. A second after an update Samewire looks whether the standby has its address and its name, and replaces one that has not. With more than 512 MB to copy a new standby is made instead.
- **A death in the middle of an update.** The standby that is held still is not given up until the new one is known to be good. Until then a client is told only of bytes that the old one has too, so nothing it was told of can be missing. When the active machine or its whole server dies meanwhile, the standby is woken and goes on as it was before the update, or as the machine that died when it had been made the same already. The connections on which the two had differed cannot go on in the first case and get a reset; all others do. Between two workers the two sides first settle who goes on, as described below, and the new labels are only written by a side that may ([test/midway.sh](../test/midway.sh)).
- **Making a new one**, on virtax as it comes. When such a connection has lasted for 3 seconds, a new standby is made from the active machine, which has it again. Until that is ready, some two seconds, no connection has a standby, so while the need goes on each standby is kept twice as long as the one before: 5 seconds, 10, 20, and so on to a minute. After a minute without need it starts at 5 again. `SAMEWIRE_RENEW` in `/etc/samewire/samewire.env` changes the minute, or turns renewal `off`.
- **When the standby dies**, or the keeper, the active machine goes on alone and a new standby is made. The same happens after a takeover. A copy that cannot be removed because its worker is down is written down, and removed when the worker is back.
- **When a lost worker returns**, what it still runs finds that the address has moved on, and is not heard.
- **When the workers lose each other**, and both live, neither can tell that from the other's death. The keeper takes over by itself only while it hears the active machine's worker, which says five times a second that it is there: then it is the machine that died. The keeper is asked as often, and it is its packet program that answers, so its daemon can crash, start again or be upgraded and the standby stays. When it hears neither, it asks virtax's control first, and the active machine's side does the same when it does not hear the keeper. Until one has its answer, that side is silent: the packets of a pair go through the keeper, so nothing the active machine says gets out meanwhile. Virtax writes labels without a condition, so two sides writing the same one could both think they had won. Each marks its own machine instead (`samewire.speaks-ADDRESS`) and looks for the other's mark after that, so that the later one always sees the earlier. A mark is taken back when the workers hear each other again before anything was settled. A side that reaches neither the other worker nor the control stays silent until it does. This took 18 to 24 milliseconds of a takeover in the tests.

### What a standby is not for

- **What the machine does by itself, it does twice.** Both copies run their timers and make their own connections to others. A service that sends mail, charges cards or writes to a database elsewhere would do so from both. A database, a cache, a web server or a proxy for its own files is what this is for. An egress rule of the machine holds for the standby too.
- **It is no protection against the service's own faults.** What crashes one copy with a request crashes the other with the same request.
- **A connection on which the two pick different random numbers has no standby at first.** A standby has the memory of its original, and in it the state of its random numbers, so the two pick the same keys for a new TLS connection and it is covered at once ([test/tls.sh](../test/tls.sh)). They part when a service mixes in what is not the same on both, such as the time, or takes up connections that come at once in another order. Then it takes up to a second with [the change to virtax](../virtax/README.md), and longer when new ones keep coming. Without the change it takes some 7 seconds, and up to about a minute when that goes on and on.
- **Takeovers use up disk until the first copy goes.** Virtax keeps a copy's disk as what has changed since its original, so a long line of successors holds on to what each has written: in the tests some 75 to 125 MB for each takeover of a small machine. It is freed when the last machine of the line is removed. Where machines die by the hundred, watch the room in virtax's storage: when it is full, virtax can no longer stop a machine either.
- **It shares the random state of its original at the moment it is made**, as every machine started from a point does.
- **It covers connections to the moving address**, over TCP. Connections to the machine's own address, and those it makes itself, end with the machine.
- **There is a gap of some seconds** after a takeover, of about two when a new standby is made, until the next standby is ready. A death in the gap is an ordinary death. An update of a standby is no such gap: only the connections on which the two differ are without one until it is over.
- **Only a third party can settle who goes on.** When virtax's control runs on one of the two workers, as in a cluster of two servers, there is none: the death of that worker would silence the other one too. Then each side goes on by itself, as the last one left, and if both live they both answer until they meet again. The same holds with `SAMEWIRE_REFEREE=off` in `/etc/samewire/samewire.env`, which is for a control that runs on one of them behind another address. `samewire standby` warns of it when it makes such a standby, `samewire standby list` and `samewire status` say it for as long as it is so, and with `--json` it is `both_may_answer`.
- **When the control is away too**, a worker's death is not told from a cut, and the address waits for the control. The death of a machine alone needs no control.
- It needs a second machine's memory and processors, and a machine that runs an image and not a system of its own. There is one standby for an address.
- Loss on the way to one of the two is made good by the client sending again, so a network that loses many packets slows such connections more than others. Now and then such loss makes a machine that lives look dead, and the standby takes over for nothing.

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
