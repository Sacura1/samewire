#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Broadcast, multicast, limits and moving addresses, between real machines.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
image; network a & network b & wait
machine a1 a --env GROUP=239.1.2.3 & machine a2 a --env GROUP=239.1.2.3 & machine a3 a & machine b1 b --env GROUP=239.1.2.3 & wait
all=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1]).broadcast_address)' "${BLOCK:-10.64.0.0/10}")
sleep 5

section "Everyone on the network hears a broadcast, and nobody else does"
say a1 limited 255.255.255.255 5000; say a1 own "$all" 5000; say a1 large 255.255.255.255 5000 "" 1 3000; say b1 other 255.255.255.255 5000; sleep 0.5
for what in limited own large; do
  is "$what broadcast reaches a2" "$(heard a2 $what)" 1
  is "$what broadcast reaches a3" "$(heard a3 $what)" 1
  is "$what broadcast does not reach the other network" "$(heard b1 $what)" 0
done
is "the other network hears itself" "$(heard b1 other)" 1
is "and is not heard" "$(heard a2 other)" 0

section "A group reaches the machines that joined it"
say a1 grouped 239.1.2.3 5001; say a3 fromoutside 239.1.2.3 5001; sleep 0.5
is "a member hears it" "$(heard a2 grouped)" 1
is "a machine that did not join has nothing sent to its card" "$(heard a3 'card grouped')" 0
is "a machine that did not join can send to it" "$(heard a2 fromoutside)" 1
is "a member on the other network does not hear it" "$(heard b1 'card grouped')" 0
say a1 onwire 224.0.0.77 5001; sleep 0.5
is "224.0.0.0/24 reaches every card" "$(heard a3 'card onwire')" 1

section "One machine cannot flood the others"
$S limit "$(net a)" 50; sleep 1
say a1 flood 255.255.255.255 5000 "" 5000; sleep 0.5
got=$(heard a2 flood); [ "$got" -ge 90 ] && [ "$got" -le 400 ] && ok "5000 at once became $got" || no "5000 at once became $got, not about 100"
say a2 calm 255.255.255.255 5000; sleep 0.3; is "another machine is not held back by it" "$(heard a3 calm)" 1
$S limit "$(net a)" 1000

section "An address moves between machines"
vip=192.168.50.10
in_machine a2 ip address add $vip/32 dev eth0; in_machine a2 arping -q -U -c 1 -I eth0 $vip; sleep 0.3
in_machine a1 ping -c 1 -W 1 $vip >/dev/null && no "an address nobody allowed was reached" || ok "an address nobody allowed reaches nobody"
$S vip add "$(net a)" 192.168.50.0/28; $S vip add "$(net b)" $vip
until_ok 6 in_machine a1 ping -c 1 -W 1 $vip && ok "once allowed it is found without anyone announcing it" || no "it was not found" "$($S status "$(net a)")"
ask='import socket,sys; s=socket.create_connection((sys.argv[1],5002),3,(sys.argv[2],0) if len(sys.argv)>2 else None); s.sendall(b"hi"); print(s.recv(99).decode())'
is "TCP to it" "$(in_machine a1 python3 -c "$ask" $vip | tr -d '\r')" "$run-a2 1 hi"
is "TCP from it" "$(in_machine a2 python3 -c "$ask" "$(address a3)" $vip | tr -d '\r')" "$run-a3 1 hi"
in_machine b1 ip address add $vip/32 dev eth0; until_ok 6 sh -c "$S status $(net b) | grep -q 'held by'"
is "the other network has the same address for itself" "$(in_machine a1 python3 -c "$ask" $vip | tr -d '\r')" "$run-a2 1 hi"
in_machine a2 ip address del $vip/32 dev eth0; in_machine a3 ip address add $vip/32 dev eth0; in_machine a3 arping -q -U -c 1 -I eth0 $vip
is "after it moves, TCP reaches the new machine" "$(in_machine a1 python3 -c "$ask" $vip | tr -d '\r')" "$run-a3 1 hi"
$S watch --once | grep "$run-" | grep -q "$vip moved from $(address a2) to $(address a3)" && ok "the move is told" || no "the move was not told"
in_machine a2 ip address add "$(address a1)"/32 dev eth0; in_machine a2 arping -q -U -c 2 -I eth0 "$(address a1)"; sleep 0.3
is "a machine cannot take another's own address" "$(in_machine a3 python3 -c "$ask" "$(address a1)" | tr -d '\r')" "$run-a1 1 hi"
in_machine a2 ip address del "$(address a1)"/32 dev eth0
vx machine hibernate "$(id a3)" --wait >/dev/null 2>&1; sleep 3; vx machine wake "$(id a3)" --wait >/dev/null 2>&1
until_ok 8 in_machine a1 ping -c 1 -W 1 $vip; is "a machine that hibernated has it again when it wakes" "$(in_machine a1 python3 -c "$ask" $vip | tr -d '\r')" "$run-a3 1 hi"
vx machine hibernate "$(id a3)" --wait >/dev/null 2>&1; sleep 3; in_machine a2 ip address add $vip/32 dev eth0; in_machine a2 arping -q -U -c 1 -I eth0 $vip; vx machine wake "$(id a3)" --wait >/dev/null 2>&1; sleep 5
is "but not when another has taken it meanwhile" "$(in_machine a1 python3 -c "$ask" $vip | tr -d '\r')" "$run-a2 1 hi"
in_machine a2 ip address del $vip/32 dev eth0; in_machine a3 ip address add $vip/32 dev eth0; in_machine a3 arping -q -U -c 1 -I eth0 $vip; sleep 0.3
vx machine stop "$(id a3)" --force --wait >/dev/null 2>&1
until_ok 8 sh -c "! $S status $(net a) | grep -q 'held by'" && ok "it is let go when its machine stops" || no "it was not let go"

section "It goes on without its daemon, and stops when told to"
sudo systemctl stop samewire; say a1 alone 255.255.255.255 5000; sleep 0.3
is "a broadcast with the daemon stopped" "$(heard a2 alone)" 1
sudo systemctl start samewire; sleep 1; say a1 again 255.255.255.255 5000; sleep 0.3; is "and with it started again" "$(heard a2 again)" 1
$S off "$(net a)"; sleep 0.5; say a1 silent 255.255.255.255 5000; sleep 0.3; is "off: a broadcast reaches nobody" "$(heard a2 silent)" 0
say a1 direct "$(address a2)" 5000; sleep 0.3; is "off: the network itself works" "$(heard a2 direct)" 1
$S on "$(net a)"; sleep 0.7; say a1 back 255.255.255.255 5000; sleep 0.3; is "on again" "$(heard a2 back)" 1
