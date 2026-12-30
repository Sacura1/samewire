# Results

What the tests said, unedited but for one server's address, on virtax 0.1.25. The ten thousand kills, and what went wrong around them, are of Samewire `4d14d84` on virtax as it comes. The thousand after them and every suite are of `e1c272b`, with [the change to virtax](../virtax/README.md). Since then only a test's own clean-up and texts have changed. The server is one of 4 processors and 16 GiB; the two servers are workers of a cluster whose control runs on a third.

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

The same 17 connections and 50 kills to a round, on `e1c272b`, with a new TLS connection before every kill. On every other one the two machines pick different keys, so they differ and the standby has to be updated.

| | Kills | Broken | Median wait | 95 in 100 under | Longest | Answers checked |
| - | - | - | - | - | - | - |
| [One server](kills-new-tls/one-server), once the new one has a standby | 450 | 0 | 0.92 s | 1.62 s | 2.95 s | 3,083,838 |
| [Two servers](kills-new-tls/two-servers), once the new one has a standby | 300 | 0 | 0.96 s | 1.71 s | 4.29 s | 1,521,127 |
| [One server](kills-while-updating/one-server), as the new one is opened | 150 | see below | 1.26 s | 2.69 s | 10.31 s | 982,231 |
| [Two servers](kills-while-updating/two-servers), as the new one is opened | 100 | see below | 1.41 s | 6.48 s | 14.10 s | 499,771 |

In the last two rows every new connection differs, and the machine is killed at the moment it is opened or up to half a second later: before, during or just after the update. A connection that new may have no standby yet. Of the 250, 148 went on and 102 ended, none with a wrong answer. The 17 older ones went on through all of it, and so did every newer one that had a standby by a later kill. The long waits are again a client's own pauses between its tries.

In the first two rows a kill waits until every connection has a standby. Before 138 of the 750 one of them had no standby for a moment, and the kill came a little later.

It took several versions to get there. Kills in the middle of an update broke connections in five ways, one after another: the TCP numbers of an updated standby were a moment old, an order to hold a standby still came after it had taken over, a dying machine was taken for one that lives, a connection the standby was behind on was counted as ready, and the client was told of its data from a place it was past, which it does not look at. Each was mended and has a test where one could be made, and the thousand began again from nothing. For the last one we also made a build that waits between the update and saying that it is over, which made the fault come within three kills. With it mended, 100 of 100 such kills went well.

## When things go wrong around it

| What | One server | Two servers |
| - | - | - |
| One in four of virtax's answers to `network list` comes 1 to 4 seconds late | [120 kills](late-answers/one-server), none broken, longest wait 1.73 s | [80 kills](late-answers/two-servers), none broken, longest wait 7.20 s |
| The storage of either server's worker is frozen for 17 seconds of every 62 | | [60 kills and 11 freezes](two-servers-frozen-storage.log), none broken, longest wait 6.36 s |

Late answers were made by a script in the place of `vx`, which asks at once and holds the answer back. With the version before, connections on two servers broke within a dozen kills.

## Every suite

| Test | One server | Two servers |
| - | - | - |
| [`test/split.sh`](../test/split.sh), the servers cut off from each other | | [19 passed](two-servers-split.log) |
| [`test/standby.sh`](../test/standby.sh) | [18 passed](one-server-standby.log) | [18 passed](two-servers-standby.log) |
| [`test/databases.sh`](../test/databases.sh) | [9 passed](one-server-databases.log) | [9 passed](two-servers-databases.log) |
| [`test/tls.sh`](../test/tls.sh), new TLS connections, each followed by a death | [16 passed](one-server-tls.log) | [16 passed](two-servers-tls.log) |
| [`test/midway.sh`](../test/midway.sh), the active machine's server cut off during an update | | [36 passed](two-servers-midway.log), 6 of the 12 cuts met one |
| [`test/speed.sh`](../test/speed.sh), with a standby and without | [3 passed](one-server-speed.log): 8.2 Gbit/s up and 9.7 down with one | [3 passed](two-servers-speed.log): 2.6 Gbit/s up and 2.4 down with one |
| [`test/upkeep.sh`](../test/upkeep.sh), daemons killed, machines moved live | | [30 passed](two-servers-upkeep.log) |
| [`test/network.sh`](../test/network.sh) | [34 passed](one-server-network.log) | |
| [`test/workers.sh`](../test/workers.sh) | | [18 passed](two-servers-workers.log) |
| [`test/fork.sh`](../test/fork.sh) | [26 passed](one-server-fork.log) | |
| [`test/software.sh`](../test/software.sh) | [7 passed](one-server-software.log) | |
| `make engine-test` | [passed](engine.log) | |
| Its test with one packet in a hundred lost, 80 times | [80 of 80](engine-loss.log) | |

Run them yourself with `KILLS=50 ./test/kills.sh` and so on, as [the README](../README.md#tests) says.
