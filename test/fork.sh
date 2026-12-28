#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A copy of a whole running network, with what is connected inside it.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
image; network a
machine db a --known-as eth0=db --env GROUP=239.1.2.3 & machine app a --env GROUP=239.1.2.3 & machine idle a & wait
vip=192.168.60.10; $S vip add "$(net a)" $vip
in_machine db ip address add $vip/32 dev eth0
until_ok 6 in_machine app ping -c 1 -W 1 $vip || echo "  no $vip"
in_machine app sh -c "nohup python3 -c '$(cat "$here/client.py")' $(address db) >/dev/null 2>&1 &"
in_machine idle sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip >/dev/null 2>&1 &"
sleep 1.5
last() { in_machine "$1" tail -n 1 /talk | tr -d '\r' | cut -d' ' -f"${2:-1}"; }

section "Fork a network whose machines talk to each other"
$S fork "$(net a)" --name "$run-f" --json > "$state/fork.json" || { no "the fork was not made"; exit 1; }
jq -r '"  \(.machines | length) machines in \(.tookSeconds * 100 | round / 100) s, the original held still for \(.heldStillSeconds * 1000 | round) ms"' "$state/fork.json"
jq -r .network "$state/fork.json" > "$state/f.net"
for name in db app idle; do
  jq -r --arg n "$run-f-$run-$name" '.machines[] | select(.name == $n) | .id' "$state/fork.json" > "$state/f$name.id"
  jq -r --arg n "$run-f-$run-$name" '.machines[] | select(.name == $n) | .address' "$state/fork.json" > "$state/f$name.address"
done
is "every machine is in it" "$(jq '.machines | length' "$state/fork.json")" 3
grows() { local before; before=$(last "$1"); for _ in $(seq 40); do sleep 0.25; [ "$(last "$1")" -gt "$((before + 5))" ] 2>/dev/null && return; done; return 1; }
for each in app fapp idle fidle; do
  grows $each && ok "$each: its connection goes on ($(last $each) said)" || no "$each: its connection stopped" "$(in_machine $each tail -n 2 /talk)"
done
said=$(in_machine fapp tail -n 1 /talk | tr -d '\r') # once: it grows meanwhile
is "the connection was never made again: the server counted every message" "$(awk '{print $1}' <<< "$said")" "$(awk '{print $4}' <<< "$said")" 

section "A fork that is killed half way"
paused() { vx machine list --json | jq -e --arg r "^$run-(db|app|idle)$" '[.machines[] | select((.name | test($r)) and .phase == "paused")] | length > 0' >/dev/null; }
(sudo setsid samewire fork "$(net a)" --name "$run-k" >/dev/null 2>&1 &)
until_ok 20 paused && sudo pkill -9 -f "[s]amewire fork $(net a) --name $run-k" && ok "killed while the machines were held still" || no "it was not caught holding them"
until_ok 10 sh -c "! vx machine list --json | jq -e --arg r '^$run-(db|app|idle)\$' '[.machines[] | select((.name | test(\$r)) and .phase == \"paused\")] | length > 0' >/dev/null" && ok "the machines go on" || no "machines are left paused"
grows app && ok "and so do their connections" || no "the connection stopped"
until_ok 15 sh -c "[ \"\$(vx point list --json | jq --arg r '^$run-k' '[.points[] | select(.name | test(\$r))] | length') \$(vx machine list --json | jq --arg r '^$run-k' '[.machines[] | select(.name | test(\$r))] | length') \$(vx network list --json | jq --arg r '^$run-k' '[.networks[] | select(.name | test(\$r))] | length')\" = '0 0 0' ]" && ok "and nothing is left of the copy" || no "something is left of it"

section "The two know nothing of each other"
say db original 255.255.255.255 5000; say fdb copy 255.255.255.255 5000; sleep 0.5
is "a broadcast in the original stays there" "$(heard app original) $(heard fapp original)" "1 0"
is "a broadcast in the fork stays there" "$(heard app copy) $(heard fapp copy)" "0 1"
say fdb group 239.1.2.3 5001; sleep 0.4
is "groups joined before the fork are still joined, there alone" "$(heard fapp group) $(heard fidle 'card group') $(heard app group)" "1 0 0"
ask='import socket,sys; s=socket.create_connection((sys.argv[1],5002),4); s.sendall(b"hi"); print(s.recv(99).decode())'
is "the old address leads to the copy" "$(in_machine fapp python3 -c "$ask" "$(address db)" | tr -d '\r')" "$run-f-$run-db 1 hi"
is "so does the moving address" "$(in_machine fapp python3 -c "$ask" $vip | tr -d '\r')" "$run-f-$run-db 1 hi"
is "so does the name" "$(in_machine fapp python3 -c "$ask" db | tr -d '\r')" "$run-f-$run-db 1 hi"
is "and in the original to the original" "$(in_machine app python3 -c "$ask" "$(address db)" | tr -d '\r')" "$run-db 1 hi"
vx machine stop "$(id fdb)" --force --wait >/dev/null 2>&1; sleep 0.5
grows app && ok "the original goes on when the copy's server is killed" || no "the original stopped"

section "A fork of a fork, sealed, and removing them"
vx machine start "$(id fdb)" --wait >/dev/null 2>&1; until_ok 20 in_machine fdb test -e /ready; until_ok 8 in_machine fapp ping -c 1 -W 1 "$(address db)"
is "a restarted machine is at its first address again" "$(in_machine fapp python3 -c "$ask" "$(address db)" | tr -d '\r')" "$run-f-$run-db 1 hi"
$S fork "$run-f" --name "$run-g" --sealed --json > "$state/g.json" 2>"$state/g.err" && ok "a fork of the fork" || no "a fork of the fork" "$(cat "$state/g.err")"
g=$(jq -r '.machines[] | select(.name | endswith("app")) | .id' "$state/g.json"); echo "$g" > "$state/gapp.id"
is "its machines are reached at the first address too" "$(in_machine gapp python3 -c "$ask" "$(address db)" | tr -d '\r')" "$run-g-$run-f-$run-db 1 hi"
is "nothing leaves a sealed fork" "$(vx machine get "$g" --json | jq -c '.shape.devices[] | select(.kind == "net") | .egress')" "false"
for each in g f; do $S fork remove "$run-$each" >/dev/null && ok "removed $each" || no "removing $each"; done
$S fork remove "$run-a" 2>&1 | grep -q "is not a fork" && ok "it removes no network that is not a fork" || no "it did not refuse"
is "nothing is left of them" "$(vx machine list --json | jq --arg r "$run-[fg]" '[.machines[] | select(.name | test($r))] | length') $(vx disk list --json | jq --arg r "^$run-[fg]" '[.disks[] | select(.name | test($r))] | length') $(vx point list --json | jq '.points | length')" "0 0 0"
