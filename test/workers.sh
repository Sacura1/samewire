#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The same between machines on two workers. Samewire runs on both, and this on
# the one named HERE; the other is THERE.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
here_name=${HERE:-worker-0}; there_name=${THERE:-worker-1}
image; network a & network b & wait
machine h1 a --on "$here_name" --env GROUP=239.1.2.3 & machine h2 a --on "$here_name" & machine t1 a --on "$there_name" --env GROUP=239.1.2.3 &
machine t2 a --on "$there_name" & machine b1 b --on "$there_name" --env GROUP=239.1.2.3 & wait
sleep 5
on() { vx machine get "$(id "$1")" --json | jq -r .on; }
ask='import socket,sys; s=socket.create_connection((sys.argv[1],5002),3); s.sendall(b"hi"); print(s.recv(99).decode())'

section "Broadcast and multicast cross the workers"
is "the machines are on two workers" "$(on h1) $(on t1)" "$here_name $there_name"
say h1 over 255.255.255.255 5000; say t1 back 255.255.255.255 5000; say h1 large 255.255.255.255 5000 "" 1 3000; say h1 group 239.1.2.3 5001; sleep 1
is "a broadcast reaches both machines there, once each" "$(heard t1 over) $(heard t2 over)" "1 1"
is "and the one here, once" "$(heard h2 over)" 1
is "a broadcast from there reaches both here" "$(heard h1 back) $(heard h2 back)" "1 1"
is "one in fragments too" "$(heard t1 large)" 1
is "a group reaches its member there and no other card" "$(heard t1 group) $(heard t2 'card group')" "1 0"
is "nothing reaches the other network" "$(heard b1 over) $(heard b1 'card group')" "0 0"

section "An address moves from one worker to the other"
vip=192.168.70.10; $S vip add "$(net a)" $vip >/dev/null; sleep 4
in_machine h2 ip address add $vip/32 dev eth0; in_machine h2 arping -q -U -c 1 -I eth0 $vip; sleep 0.3
is "from here" "$(in_machine h1 python3 -c "$ask" $vip | tr -d '\r')" "$run-h2 1 hi"
is "from there" "$(in_machine t1 python3 -c "$ask" $vip | tr -d '\r')" "$run-h2 1 hi"
in_machine h2 ip address del $vip/32 dev eth0; in_machine t2 ip address add $vip/32 dev eth0; in_machine t2 arping -q -U -c 1 -I eth0 $vip; sleep 0.3
is "moved, from here" "$(in_machine h1 python3 -c "$ask" $vip | tr -d '\r')" "$run-t2 1 hi"
is "moved, from there" "$(in_machine t1 python3 -c "$ask" $vip | tr -d '\r')" "$run-t2 1 hi"
sleep 20
is "20 seconds later it is still held" "$(in_machine h1 python3 -c "$ask" $vip | tr -d '\r')" "$run-t2 1 hi"

section "A machine that holds an address is moved, live, to the other worker"
in_machine h1 sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip >/dev/null 2>&1 &"; sleep 1
vx machine move "$(id t2)" --to "$here_name" --wait >/dev/null 2>&1; sleep 0.5
is "it runs here now" "$(on t2)" "$here_name"
said=$(in_machine h1 tail -n 1 /talk | cut -d' ' -f1); sleep 4; now=$(in_machine h1 tail -n 1 /talk | cut -d' ' -f1)
[ "$now" -gt "$said" ] 2>/dev/null && ok "the connection to its address goes on ($said, then $now said)" || no "the connection stopped" "$(in_machine h1 tail -n 2 /talk)"
say t1 moved 255.255.255.255 5000; sleep 0.5; is "it hears broadcasts where it is now" "$(heard t2 moved)" 1

section "A fork of a network on two workers"
$S fork "$(net a)" --name "$run-f" --json > "$state/fork.json" || { no "the fork was not made"; exit 1; }
for n in h1 t1; do jq -r --arg n "$run-f-$run-$n" '.machines[] | select(.name == $n) | .id' "$state/fork.json" > "$state/f$n.id"; done
is "a copy reaches another at its old address" "$(in_machine fh1 python3 -c "$ask" "$(address t1)" | tr -d '\r')" "$run-f-$run-t1 1 hi"
is "and at the moving one" "$(in_machine ft1 python3 -c "$ask" $vip | tr -d '\r')" "$run-f-$run-t2 1 hi"
$S fork remove "$run-f" >/dev/null && ok "removed" || no "it was not removed"
