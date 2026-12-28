# Results

What the tests said, unedited but for one server's address, on virtax 0.1.25 with Samewire `a549fe5` built from a fresh clone. The server is one of 4 processors and 16 GiB; the two servers are workers of a cluster whose control runs on a third.

| Test | One server | Two servers |
| - | - | - |
| [`test/kills.sh`](../test/kills.sh), 50 deaths in a row under the same 11 connections | [55 passed](one-server-kills.log): median wait 0.87 s, longest 2.31 s | [55 passed](two-servers-kills.log): median wait 1.50 s, longest 2.93 s |
| [`test/split.sh`](../test/split.sh), the servers cut off from each other | | [18 passed](two-servers-split.log) |
| [`test/standby.sh`](../test/standby.sh) | [15 passed](one-server-standby.log) | [15 passed](two-servers-standby.log) |
| [`test/databases.sh`](../test/databases.sh) | [9 passed](one-server-databases.log) | [9 passed](two-servers-databases.log) |
| [`test/upkeep.sh`](../test/upkeep.sh), daemons killed, machines moved live | | [30 passed](two-servers-upkeep.log) |
| [`test/network.sh`](../test/network.sh) | [34 passed](one-server-network.log) | |
| [`test/workers.sh`](../test/workers.sh) | | [18 passed](two-servers-workers.log) |
| [`test/fork.sh`](../test/fork.sh) | [26 passed](one-server-fork.log) | |
| [`test/software.sh`](../test/software.sh) | [7 passed](one-server-software.log) | |
| `make engine-test` | [passed](engine.log) | |
| Its test with one packet in a hundred lost, 80 times | [80 of 80](engine-loss.log) | |

In the 100 deaths the clients got 802,915 answers. Each is a digest of all that was ever said on its connection, or the number that was just sent, and all were right.

Run them yourself with `KILLS=50 ./test/kills.sh` and so on, as [the README](../README.md#tests) says.
