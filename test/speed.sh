#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# What a standby costs: the speed of a TCP service with none and with one, in
# turns, TURNS times each. With THERE, the name of another worker, the client
# runs on that; THERE_SSH is how to reach it.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
vip=192.168.90.80
image; network a
machine srv a & machine c1 a ${THERE:+--on "$THERE"} & wait
in_machine srv sh -c "nohup python3 -c '$(cat "$here/speed.py")' serve >/dev/null 2>&1 &"
$S vip add "$(net a)" $vip
in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c1 ping -c 1 -W 1 $vip || no "the address does not answer"
ask() { in_machine c1 python3 -c "$(cat "$here/speed.py")" ask $vip "$1" "$2" | tr -d '\r'; }
state_is() { [ "$($S standby list "$(net a)" --json | jq -r '.[0].state // "none"')" = "$1" ]; }
covered() { # the open connections that the standby has, and those it has not
  local all; all=$($S standby list "$(net a)" --json)
  [ "$(jq -r '.[0].connections' <<< "$all")" = null ] && [ -n "${THERE_SSH:-}" ] && all=$(ssh -n "$THERE_SSH" "sudo samewire standby list $(net a) --json")
  jq -r '.[0] | "\(.connections) \(.differing)"' <<< "$all"; }
measure() { for what in up down asks; do
  [ "$1" = without ] || { sleep 2; covered > "$state/covered.$what"; } &
  ask $what 4 | tee -a "$state/$1.$what" | sed "s/^/          $1, $what: /"; wait; done; }

section "Up and down in Mbit/s over two connections; asks in microseconds, median and 99th percentile"
for _ in $(seq "${TURNS:-3}"); do
  measure without
  $S standby "$(net a)" $vip >/dev/null; until_ok 60 state_is ready || no "no standby"
  sleep 1; measure with
  [ "$(cat "$state"/covered.{up,down,asks} | tr "\n" ",")" = "2 0,2 0,1 0," ] && ok "the standby had each of these connections" || no "the standby did not have them" "$(cat "$state"/covered.*)"
  $S standby remove "$(net a)" $vip >/dev/null; until_ok 30 state_is none || no "the standby is not let go"
done
middle() { sort -n "$state/$1" | awk -v at="$2" '{ all[NR] = $at } END { print all[int((NR + 1) / 2)] }'; }
echo
for how in without with; do echo "$how a standby: up $(middle $how.up 1) Mbit/s, down $(middle $how.down 1) Mbit/s, 100 bytes there and back in $(middle $how.asks 1) us, 99th percentile $(middle $how.asks 2) us"; done
