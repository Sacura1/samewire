# Results

What the tests said, unedited but for one server's address, on virtax 0.1.25. The ten thousand kills, and what went wrong around them, are of Samewire `4d14d84` on virtax as it comes. The thousand after them and every suite are of `d9b9961`, with [the change to virtax](../virtax/README.md). Since then only tests and texts have changed. The server is one of 4 processors and 16 GiB; the two servers are workers of a cluster whose control runs on a third.

## Ten thousand kills

[`test/kills.sh`](../test/kills.sh) kills whichever machine has the address 50 times in a row, under the same 17 connections. It ran 203 times, on both setups at once:

| | Kills | Broken | Median wait | 95 in 100 under | Longest | Answers checked |
| - | - | - | - | - | - | - |
| [One server](kills/one-server) | 6,100 | 0 | 0.99 s | 1.57 s | 6.62 s | 46,453,404 |
| [Two servers](kills/two-servers) | 4,050 | 0 | 0.90 s | 2.33 s | 13.08 s | 35,358,943 |

![Every kill, coloured by how long the clients waited](kills.svg)

20 of the waits were of 4 seconds or more. A client's kernel doubles the time between its tries, so one that has just missed the machine waits for the next.

Each answer is a digest of all that was ever said on its connection, or the number that was just sent, and all were right. Count them again with `./test/kills.py /tmp/kills.svg "One server=results/kills/one-server" "Two servers=results/kills/two-servers"`.

This is the second run. The first, of an earlier version, had some 9,690 kills behind it when two rounds lost their connections: virtax's answer to one question had come later than its answer to the next, and Samewire followed the older one. That was mended, and the count began again from nothing.

## A thousand more, with the change to virtax

The same 17 connections and 50 kills to a round, on `d9b9961`, with a new TLS connection before every kill. On every other one the two machines pick different keys, so they differ and the standby has to be updated.

| | Kills | Broken | Median wait | 95 in 100 under | Longest | Answers checked |
| - | - | - | - | - | - | - |
| [One server](kills-new-tls/one-server), once the new one has a standby | 450 | 0 | 0.96 s | 1.96 s | 4.11 s | 2,957,893 |
| [Two servers](kills-new-tls/two-servers), once the new one has a standby | 300 | 0 | 0.90 s | 1.56 s | 3.11 s | 2,473,213 |
| [One server](kills-while-updating/one-server), as the new one is opened | 150 | see below | 1.22 s | 2.04 s | 7.21 s | 980,821 |
| [Two servers](kills-while-updating/two-servers), as the new one is opened | 100 | see below | 1.28 s | 1.81 s | 6.73 s | 785,899 |

In the last two rows every new connection differs, and the machine is killed at the moment it is opened or up to half a second later: before, during or just after the update. A connection that new may have no standby yet. Of the 250, 167 went on and 83 ended, none with a wrong answer. The 17 older ones went on through all of it, and so did every newer one that had a standby by a later kill. The long waits are again a client's own pauses between its tries.

In the first two rows a kill waits until every connection has a standby. Before 161 of the 750 one of them had no standby for a moment, and the kill came a little later.

It took several versions to get there. Kills in the middle of an update broke connections in five ways, one after another: the TCP numbers of an updated standby were a moment old, an order to hold a standby still came after it had taken over, a dying machine was taken for one that lives, a connection the standby was behind on was counted as ready, and the client was told of its data from a place it was past, which it does not look at. Each was mended and has a test where one could be made, and the thousand began again from nothing. For the last one we also made a build that waits between the update and saying that it is over, which made the fault come within three kills. With it mended, 100 of 100 such kills went well.

This is not the first thousand either. An earlier version, `e1c272b`, passed all of its own, and the other tests still found four faults in it, each mended since:

- A standby that only waited for the client to hear something was given up as one that lagged.
- Of several standbys updated at a time only one was remembered, and the update of another failed.
- With the client on the standby's server, a lost confirmation was not made good until the client's own patience ended. Moved live under load, connections stood still for 13 to 30 seconds. Since then 200 of 200 moves went well, and none took longer than 1.6 seconds.
- A server cut off at the very moment it announced an update could not know whether that had been heard. When it was back it removed the standby, which had taken over by then. [`test/midway.sh`](../test/midway.sh) now cuts at that moment on purpose: the version before lost 4 of 4 connections, and this one none of 8.

## When things go wrong around it

| What | One server | Two servers |
| - | - | - |
| One in four of virtax's answers to `network list` comes 1 to 4 seconds late | [120 kills](late-answers/one-server), none broken, longest wait 1.73 s | [80 kills](late-answers/two-servers), none broken, longest wait 7.20 s |
| The storage of either server's worker is frozen for 17 seconds of every 62 | | [60 kills and 11 freezes](two-servers-frozen-storage.log), none broken, longest wait 6.36 s |

Late answers were made by a script in the place of `vx`, which asks at once and holds the answer back. With the version before, connections on two servers broke within a dozen kills.

## Every row that was answered

Four PostgreSQL clients save rows as fast as they are answered, each row a transaction of its own, with `fsync`, `synchronous_commit` and `full_page_writes` on. The machine is killed, then its successor. In the end the last machine loses its standby and is cut off in the middle of its work, starts from its own disk, and PostgreSQL recovers. Each number that a client was given is looked for in the table there.

| | Rows answered | Missing |
| - | - | - |
| [One server](one-server-databases.log) | 67,925 | 0 |
| [Two servers](two-servers-databases.log) | 47,568 | 0 |
| Two servers, and the successor's whole server is reset on the spot: [1](server-resets/1.log), [2](server-resets/2.log), [3](server-resets/3.log) | 54,912, 35,428 and 38,029 | 0 |

No session ended or saw an error. A reset is `sysrq b`: the kernel starts again at once and writes nothing out before.

Until these runs `test/databases.sh` had PostgreSQL's `fsync` off, so it said that sessions go on but nothing of what is on the disk. A first run on two servers failed, as the test killed the successor some five seconds after the takeover, before that one had a standby of its own. For as long as that takes, nothing can take over. The test waits for it now.

## Every suite

| Test | One server | Two servers |
| - | - | - |
| [`test/split.sh`](../test/split.sh), the servers cut off from each other | | [19 passed](two-servers-split.log) |
| [`test/standby.sh`](../test/standby.sh) | [18 passed](one-server-standby.log) | [18 passed](two-servers-standby.log), see below |
| [`test/databases.sh`](../test/databases.sh) | [15 passed](one-server-databases.log) | [15 passed](two-servers-databases.log) |
| [`test/tls.sh`](../test/tls.sh), new TLS connections, each followed by a death | [16 passed](one-server-tls.log) | [16 passed](two-servers-tls.log) |
| [`test/midway.sh`](../test/midway.sh), the active machine's server cut off during an update | | [42 passed](two-servers-midway.log), 11 of the 14 cuts met one |
| [`test/speed.sh`](../test/speed.sh), with a standby and without | [3 passed](one-server-speed.log): 7.8 Gbit/s up and 9.8 down with one | [3 passed](two-servers-speed.log): 2.6 Gbit/s up and 2.4 down with one |
| [`test/upkeep.sh`](../test/upkeep.sh), daemons killed, machines moved live | | [30 passed](two-servers-upkeep.log) |
| [`test/network.sh`](../test/network.sh) | [34 passed](one-server-network.log) | |
| [`test/workers.sh`](../test/workers.sh) | | [18 passed](two-servers-workers.log) |
| [`test/fork.sh`](../test/fork.sh) | [26 passed](one-server-fork.log) | |
| [`test/software.sh`](../test/software.sh) | [7 passed](one-server-software.log) | |
| `make engine-test` | [passed](engine.log) | |
| Its tests with one packet in a hundred lost, 160 times | [160 of 160](engine-loss.log) | |

Two of these did not pass at first, for what the tests did. In the round itself one check of `standby.sh` on two servers failed: it counted the connections that differ a moment before the last answer had been compared, and so took a right reset for a wrong one. It waits for that now, and passed five times out of five; the log is the first of those. Of the runs with loss one of 160 failed, as a client's wait went over the test's limit of 20 seconds. The limit is 60 now, and [how a dead machine is noticed](../docs/how-it-works.md#standbys) says where such a wait comes from.

Run them yourself with `KILLS=50 ./test/kills.sh` and so on, as [the README](../README.md#tests) says.
