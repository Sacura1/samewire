#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# What is done to hosts while a standby is kept: Samewire is killed, updated
# and started again on either, and the machines are moved. No connection may
# break. It runs on the worker HERE; the other is THERE, reached with THERE_SSH.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
vip=192.168.90.30
here_name=${HERE:-worker-0}; there_name=${THERE:-worker-1}
there() { ssh -n "$THERE_SSH" "$@"; }
image; network a
machine srv a --on "$here_name" & machine c1 a --on "$here_name" & machine c2 a --on "$there_name" & wait
ask() { local name=$1 out=$2; shift 2; in_machine "$name" python3 -c "$(cat "$here/bulk.py")" ask $vip "$@" | tr -d '\r' > "$state/$out"; }
unbroken() { grep -q "^[1-9][0-9]* answers, 0 broken" "$state/$2" && ok "$1: $(head -n 1 "$state/$2")" || no "$1" "$(cat "$state/$2")"; }
standby() { $S standby list "$(net a)" --json | jq -r ".[0].$1"; }
is_ready() { [ "$(standby state)" = ready ]; }
holder_id() { vx machine list --json | jq -r --arg at "$1" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .id'; }
pair() { echo "$(holder_id "$(standby active)") $(holder_id "$(standby standby)")"; } # another machine may get the same address
# All the while, from both workers: the connection is one, and old ones too.
during() { # NAME COMMAND...
  local name=$1; shift
  ask c1 one 4 14 1000 20000 & ask c2 two 4 14 1000 20000 & sleep 2; "$@"; wait
  unbroken "$name, from here" one; unbroken "$name, from there" two; }
in_machine srv sh -c "nohup python3 -c '$(cat "$here/bulk.py")' serve >/dev/null 2>&1 &"
$S vip add "$(net a)" $vip; in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c1 ping -c 1 -W 1 $vip
for each in c1 c2; do in_machine $each sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip >/dev/null 2>&1 &"; done
$S standby "$(net a)" $vip > "$state/made" 2>&1 && ok "$(tail -n 1 "$state/made")" || no "no standby" "$(cat "$state/made")"
sleep 2; first=$(pair)

section "The daemon beside the standby"
killed_there() { there "sudo systemctl kill -s KILL samewire"; sleep 6; }
restarted_there() { there "sudo systemctl restart samewire"; sleep 6; }
during "killed" killed_there
is "the pair is as it was" "$(pair)" "$first"
during "started again" restarted_there
is "the pair is as it was" "$(pair)" "$first"

section "The daemon beside the active machine"
killed_here() { sudo systemctl kill -s KILL samewire; sleep 6; }
restarted_here() { sudo systemctl restart samewire; sleep 6; }
during "killed" killed_here
is "the pair is as it was" "$(pair)" "$first"
during "started again" restarted_here
is "the pair is as it was" "$(pair)" "$first"

section "The active machine is moved, live, to the other worker, and back"
moved() { vx machine move "$(id srv)" --to "$1" --wait >/dev/null 2>&1; }
during "moved there" moved "$there_name"
is "it runs there" "$(vx machine get "$(id srv)" --json | jq -r .on)" "$there_name"
during "moved back" moved "$here_name"
until_ok 60 is_ready && ok "it has a standby" || no "it has no standby" "$($S status "$(net a)")"

section "The standby is moved"
to=$([ "$(vx machine get "$(holder_id "$(standby standby)")" --json | jq -r .on)" = "$there_name" ] && echo "$here_name" || echo "$there_name")
standby_moved() { vx machine move "$(holder_id "$(standby standby)")" --to "$to" --wait >/dev/null 2>&1; }
during "moved" standby_moved
until_ok 60 is_ready && ok "there is a standby" || no "there is no standby" "$($S status "$(net a)")"

section "After all that, the machine dies"
second=$(standby standby)
killed_active() { vx machine stop "$(holder_id "$(standby active)")" --force >/dev/null 2>&1; }
during "dead" killed_active
is "the standby took over" "$(standby active)" "$second"

section "The one that took over is moved, live"
survivor=$(holder_id "$second"); on() { vx machine get "$survivor" --json | jq -r .on; }
to=$([ "$(on)" = "$there_name" ] && echo "$here_name" || echo "$there_name")
survivor_moved() { vx machine move "$survivor" --to "$to" --wait >/dev/null 2>&1; }
during "moved" survivor_moved
is "it runs there" "$(on)" "$to"
for each in c1 c2; do in_machine $each grep -q ENDED /talk && no "$each: the connection from the start ended" "$(in_machine $each tail -n 2 /talk)" || ok "$each: one connection all along: $(in_machine $each tail -n 1 /talk | tr -d '\r')"; done
