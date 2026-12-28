#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# New TLS connections. A standby has the random numbers of its original, so the
# two pick the same keys, unless the service mixes in what is not the same on
# both. Here every other connection is to one that mixes in the time. ROUNDS
# times: one is opened, it is awaited that the standby has it too, and the
# machine is killed. All those opened before go on as well. With THERE, the name of another worker, the client runs on that;
# THERE_SSH is how to reach it.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
vip=192.168.90.70
rounds=${ROUNDS:-8}
image; network a
machine srv a & machine c1 a ${THERE:+--on "$THERE"} & wait
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$state/key" -out "$state/crt" -subj /CN=test 2>/dev/null
cat "$state/key" "$state/crt" | vx machine fs write "$(id srv)" /tls.pem >/dev/null
in_machine srv sh -c "nohup python3 -c '$(cat "$here/tls.py")' serve >/dev/null 2>&1 &"
$S vip add "$(net a)" $vip
in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c1 ping -c 1 -W 1 $vip || no "the address does not answer"
list() { # as the standby's worker has it, which counts the connections
  local all; all=$($S standby list "$(net a)" --json)
  [ "$(jq -r '.[0] | .state == "ready" and .connections == null' <<< "$all")" = true ] && [ -n "${THERE_SSH:-}" ] && all=$(ssh -n "$THERE_SSH" "sudo samewire standby list $(net a) --json")
  jq -r '.[0] | "\(.state) \(.active) \(.standby // "-") \(.connections // "-") \(.differing // "-")"' <<< "$all"; }
is_ready() { read -r how active standby open differing < <(list); [ "$how" = ready ]; }
has_all() { is_ready && [ "$open" = "$1" ] && [ "$differing" = 0 ]; }
holder() { vx machine list --json | jq -r --arg at "$1" --arg run "$run-" '.machines[] | select((.name | startswith($run)) and any(.shape.devices[]; .address == $at)) | .id'; }
of() { in_machine c1 cat "/tls.$1" 2>/dev/null | tr -d '\r'; }
$S standby "$(net a)" $vip >/dev/null || no "no standby"

section "$rounds times: a new TLS connection, and then a kill"
for i in $(seq "$rounds"); do
  until_ok 90 is_ready || { no "round $i: no standby is ready" "$(list)"; break; }
  [ "$i" = 1 ] || [ -z "${CALM:-}" ] || sleep "$CALM"
  [ $((i % 2)) = 1 ] && port=5443 kind="as it comes" || port=5444 kind="with other keys"
  in_machine c1 sh -c "nohup python3 -c '$(cat "$here/tls.py")' ask $vip $port $i >/dev/null 2>&1 &"
  until_ok 5 in_machine c1 test -s "/tls.$i" || { no "round $i: no connection" "$(of "$i")"; break; }
  began=$(date +%s%N); sleep 0.3
  until_ok 90 has_all "$i" || { no "round $i: the standby does not have it" "$(list)"; break; }
  took=$(($(date +%s%N) - began)); took=$(awk "BEGIN { printf \"%.1f\", $took / 1e9 }"); echo "$took" >> "$state/took.$port"
  dead=$active; next=$standby
  vx machine stop "$(holder "$dead")" --force >/dev/null 2>&1
  has_moved() { read -r _ active _ < <(list); [ "$active" = "$next" ]; }
  until_ok 15 has_moved || { no "round $i: $next did not take over from $dead" "$(list)"; break; }
  before=$(of "$i" | cut -d' ' -f1); sleep 2
  grown() { [ "$(of "$i" | cut -d' ' -f1)" -gt "$before" ]; }
  until_ok 5 grown && ok "$kind: covered after $took s; $dead died, and it goes on: $(of "$i")" || no "round $i: it does not go on" "$(of "$i")"
done

section "All of them, each through every kill since it was opened"
for i in $(seq "$rounds"); do case $(of "$i") in *"goes on") ok "$i: $(of "$i")";; *) no "$i" "$(of "$i")";; esac; done
echo
for port in 5443 5444; do
  [ $port = 5443 ] && kind="as it comes" || kind="with other keys on each of the two"
  sort -n "$state/took.$port" | awk -v kind="$kind" '{ all[NR] = $1 } END { printf "A new TLS connection, %s: has a standby after %.1f s in the median, %.1f s at the most\n", kind, all[int((NR + 1) / 2)], all[NR] }'
done
