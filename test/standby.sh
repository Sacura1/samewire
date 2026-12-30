#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A standby takes an address over from a machine that dies, with the
# connections that are open: those from before it was made too. With THERE,
# the name of another worker, the client runs on that; THERE_SSH is how to reach it.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
vip=192.168.90.10
image; network a
machine srv a & machine c1 a ${THERE:+--on "$THERE"} & wait
serve() { in_machine "$1" sh -c "nohup python3 -c '$(cat "$here/bulk.py")' serve >/dev/null 2>&1 &"; }
ask() { local name=$1 out=$2; shift 2; in_machine "$name" python3 -c "$(cat "$here/bulk.py")" ask $vip "$@" | tr -d '\r' > "$state/$out"; }
unbroken() { grep -q "^[1-9][0-9]* answers, 0 broken" "$state/$2" && ok "$1: $(head -n 1 "$state/$2")" || no "$1" "$(cat "$state/$2")"; }
standby() { $S standby list "$(net a)" --json | jq -r ".[0].$1"; }
apart() { { $S standby list "$(net a)" --json; [ -z "${THERE_SSH:-}" ] || ssh -n "$THERE_SSH" sudo samewire standby list "$(net a)" --json; } | jq -rs 'map(.[0] | select(.differing) | .differing) | max'; }
kill_machine() { # its monitor, as when a host or a machine fails and nobody is told
  vx machine stop "$1" --force >/dev/null 2>&1; }
# Whatever machine has the address now, by its id.
holder_id() { vx machine list --json | jq -r --arg at "$1" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .id'; }
serve srv
$S vip add "$(net a)" $vip
in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c1 ping -c 1 -W 1 $vip

section "A standby is made while the machine works"
# It looks at its machine's name all the time, and notes every other one.
in_machine srv sh -c "nohup python3 -c '
import socket, time
own = socket.gethostname()
while True:
    if socket.gethostname() != own:
        open(\"/misnamed\", \"a\").write(socket.gethostname() + chr(10))
    time.sleep(0.0005)
' >/dev/null 2>&1 &"
# This one answers with the time, and so its two copies say different things.
in_machine srv sh -c "nohup python3 -c '
import socket, threading, time
def answer(c):
    while c.recv(99):
        c.sendall(b\"%d\" % time.time_ns())
s = socket.create_server((\"\", 5004))
while True:
    threading.Thread(target=answer, args=(s.accept()[0],), daemon=True).start()
' >/dev/null 2>&1 &"
ask c1 idle 3 75 100 100 & ask c1 upload 2 75 200000 100 & ask c1 download 2 75 100 200000 & sleep 2
in_machine c1 sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip >/dev/null 2>&1 &"
$S standby "$(net a)" $vip > "$state/made" 2>&1 && ok "$(tail -n 1 "$state/made")" || no "no standby" "$(cat "$state/made")"
is "it is told as ready" "$(standby state)" ready
sleep 4; $S status "$(net a)" | grep -i standby | sed 's/^/        /'
differing=$(standby differing) # the standby's worker counts them, and this may be another
[ "$differing" = null ] && differing=$(ssh -n "$THERE_SSH" "sudo samewire standby list $(net a) --json" | jq -r '.[0].differing')
is "no connection differs" "$differing" 0
is "its programs never saw another hostname" "$(vx machine exec "$(holder_id "$(standby standby)")" -- sh -c 'hostname; cat /misnamed 2>/dev/null | wc -l' | tr -d '\r' | tr '\n' ' ')" "$run-srv 0 "

section "Its machine dies in the middle of it"
in_machine c1 sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip quiet 999 >/dev/null 2>&1 &"
ask c1 fresh 20 20 1000 5000 & fresh=$!; sleep 3
first=$(address srv); second=$(standby standby)
kill_machine "$(id srv)"
until_ok 10 sh -c "$S watch --once | grep -q '$run-a: $second took $vip over from $first'" && ok "the standby took over" || no "the standby did not take over" "$($S status "$(net a)")"
until_ok 60 sh -c "[ \"\$($S standby list $(net a) --json | jq -r '.[0].state + .[0].active')\" = ready$second ]" && ok "and has a standby itself" || no "it has no standby itself" "$($S status "$(net a)"; sudo journalctl -u samewire --since -2min | tail -n 20)"
third=$(standby standby)
wait $fresh
unbroken "20 connections made after the standby" fresh

section "And that one dies too"
[ "$(jobs -rp | wc -l)" = 3 ] && ok "while the first connections are at work" || no "the first connections are not at work" "$(jobs)"
in_machine c1 sh -c "nohup python3 -c '
import os, socket, time
c = socket.create_connection((\"$vip\", 5004), 5)
for _ in range(5):
    c.sendall(b\"?\"); c.recv(99); time.sleep(0.1)
open(\"/asked\", \"w\").close()
while not os.path.exists(\"/now\"):
    time.sleep(0.1)
c.settimeout(20); since = time.time(); how = \"was answered\"
try:
    c.sendall(b\"?\"); c.recv(99)
except OSError as e:
    how = type(e).__name__
open(\"/differs\", \"w\").write(\"%s after %.1f s\" % (how, time.time() - since))
' >/dev/null 2>&1 &"
until_ok 10 in_machine c1 test -e /asked
sleep 0.5 # until the last answers have been compared: from then on the two can only become the same again
apart=$(apart)
kill_machine "$(holder_id "$second")"
until_ok 10 sh -c "$S watch --once | grep -q '$run-a: $third took $vip over from $second'" && ok "the second standby took over" || no "it did not take over" "$($S status "$(net a)")"
in_machine c1 touch /now
until_ok 20 in_machine c1 grep -q "^3 " /quiet && ok "one on which nothing was said since before both died goes on" || no "one on which nothing was said is lost" "$(in_machine c1 cat /quiet)"
until_ok 25 in_machine c1 test -s /differs; differs=$(in_machine c1 cat /differs)
# Where virtax can update a standby the two may be the same again before the kill, and then it goes on.
if [[ "$differs" =~ ^ConnectionResetError\ after\ [0-4]\. ]] && [ "$apart" != 0 ]; then
  ok "one on which the two said different things is told that it is over: $differs"
elif [[ "$differs" =~ ^was\ answered\ after\ [0-4]\. ]]; then
  ok "one on which the two said different things goes on, as they were the same again: $differs"
else no "one on which the two said different things is neither told so nor goes on" "$differs, with ${apart:-?} differing before the kill"; fi
wait
unbroken "3 connections from before the first standby" idle
unbroken "2 that send without end" upload
unbroken "2 that are sent to without end" download
in_machine c1 grep -q ENDED /talk && no "the talk ended" "$(in_machine c1 tail -n 2 /talk)" || ok "one that was never opened again: $(in_machine c1 tail -n 1 /talk | tr -d '\r')"

section "It is removed"
until_ok 60 sh -c "[ \"\$($S standby list $(net a) --json | jq -r '.[0].state')\" = ready ]"; fourth=$(standby standby)
$S standby remove "$(net a)" $vip && ok "removed" || no "it was not removed"
is "with its machine" "$(holder_id "$fourth")" ""
ask c1 after 3 2 100 5000; unbroken "the address answers" after
