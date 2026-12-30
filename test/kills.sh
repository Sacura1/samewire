#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Kills whatever machine has the address, KILLS times in a row, while the same
# seventeen connections are open all along, LATER + 2 of them (6) opened once there
# is a standby. On two something is said only every 20 and 45 seconds, so machines
# come and go without having heard a word on them. Every answer on one is a digest of all that was ever said on it,
# so nothing can be lost, doubled or changed unseen. With THERE, the name of
# another worker, the client runs on that; THERE_SSH is how ssh reaches it. Each
# kill comes up to 3 seconds after the standby is ready, or always PAUSE. With
# TLS=1 a new TLS connection is opened before each kill, on every other of which
# the two machines pick different keys. It has to have a standby before the kill,
# and to go on through that and all later ones. With MIDWAY=1 as well, every new
# one differs, and the kill comes at the time it is opened, or up to half a second
# later: before, while or just after the standby is updated for it. Then it alone
# may end. All others go on, those that had a standby before the kill to the last,
# and none has a wrong answer. CRASH, the program built from test/twins, has the
# machine die in no time: its monitor is killed up to 60 ms after the update is
# over, or up to 0.7 seconds after the two differ. One server only.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
vip=192.168.90.60
kills=${KILLS:-10}
lasts=$((600 + kills * 30)) # seconds; they end when the last kill is over
image; network a
machine srv a & machine c1 a ${THERE:+--on "$THERE"} & wait
in_machine srv sh -c "nohup python3 -c '$(cat "$here/bulk.py")' serve >/dev/null 2>&1 &"
if [ -n "${TLS:-}" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$state/key" -out "$state/crt" -subj /CN=test 2>/dev/null
  cat "$state/key" "$state/crt" | vx machine fs write "$(id srv)" /tls.pem >/dev/null
  in_machine srv sh -c "nohup python3 -c '$(cat "$here/tls.py")' serve >/dev/null 2>&1 &"
  in_machine c1 sh -c "nohup python3 -c '$(cat "$here/tls.py")' asks $vip >/dev/null 2>&1 &"
fi
$S vip add "$(net a)" $vip
in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c1 ping -c 1 -W 1 $vip || no "the address does not answer"
ask() { local out=$1; shift; in_machine c1 python3 -c "$(cat "$here/bulk.py")" ask $vip "$@" | tr -d '\r' > "$state/$out"; }
ask small 8 $lasts 1000 1000 & ask upload 1 $lasts 200000 100 & ask download 1 $lasts 100 200000 &
in_machine c1 sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip >/dev/null 2>&1 &"
now() { $S standby list "$(net a)" --json | jq -r ".[0] | .state + \" \" + .active + \" \" + (.standby // \"\")"; }
is_ready() { read -r how active standby < <(now); [ "$how" = ready ]; }
clock() { in_machine c1 python3 -c 'import time; print(time.time())' | tr -d '\r'; } # the waits are timed by this one, and another server's may differ
holder() { vx machine list --json | jq -r --arg at "$1" --arg run "$run-" '.machines[] | select((.name | startswith($run)) and any(.shape.devices[]; .address == $at)) | .id'; }
# How many connections differ just now, and so have no standby until the next is
# there. Only the worker that keeps the pair says it: while one is made, nobody.
# On those that it is behind on it may yet turn out to differ.
apart() { { $S standby list "$(net a)" --json; [ -z "${THERE_SSH:-}" ] || ssh -n "$THERE_SSH" sudo samewire standby list "$(net a)" --json; } | jq -rs 'map(.[0] | select(.differing) | .differing + .behind) | max'; }
is_covered() { [ "$(apart)" = 0 ] && is_ready; }
$S standby "$(net a)" $vip # where that takes too long it says so, and is tried again
until_ok 90 is_ready || no "no standby is ready" "$(now)"
ask later ${LATER:-4} $lasts 1000 1000 &
for each in 20 45; do in_machine c1 sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip quiet$each $each >/dev/null 2>&1 &"; done
sleep 2
[ -z "${CRASH:-}" ] || { $S watch --json > "$state/watch" 2>/dev/null & watching=$!; }
has_seen() { grep "\"network\":\"$run-a\"" "$state/watch" | grep -c "\"kind\":\"$1\""; }

section "$kills kills, with virtax $(vx version | cut -d' ' -f2 | tr -d ,) and $(sudo samewire doctor | grep -o 'version .*')"
for i in $(seq "$kills"); do
  until_ok 90 is_ready || { no "kill $i: no standby is ready" "$(now)"; break; }
  sleep "${PAUSE:-$((RANDOM % 3)).$((RANDOM % 10))}"
  if [ -n "${MIDWAY:-}" ]; then
    until_ok 90 is_covered || { no "kill $i: not every connection has a standby" "$(now)"; break; }
    [ "$i" = 1 ] || ! in_machine c1 grep -q 'goes on$' "/tls.$((i - 1))" || echo "$((i - 1))" >> "$state/kept"
    if [ -n "${CRASH:-}" ]; then
      pid=$(sudo "$CRASH" -pid "$(holder "$active")"); what=differs; soon=$((RANDOM % 700))
      [ $((i % 2)) = 1 ] || { what="standby updated"; soon=$((RANDOM % 60)); }
      seen=$(has_seen "$what")
      in_machine c1 sh -c "echo 5444 > /ask.$i"
      for _ in $(seq 2000); do [ "$(has_seen "$what")" -gt "$seen" ] && break; sleep 0.002; done
      sleep "0.$(printf %03d $soon)"; sudo kill -9 "$pid"
    else
      in_machine c1 sh -c "echo 5444 > /ask.$i"
      sleep "0.$(printf %03d $((RANDOM % 500)))"
    fi
  elif [ -n "${TLS:-}" ]; then
    in_machine c1 sh -c "echo $((5443 + (i + 1) % 2)) > /ask.$i"; began=$(date +%s%N)
    # A server draws random numbers up to the end of the handshake, so the two may differ twice.
    until_ok 10 in_machine c1 grep -qE "^([5-9]|[1-9][0-9]+) right" "/tls.$i" || { no "kill $i: no new TLS connection"; break; }
  fi
  [ -n "${MIDWAY:-}" ] || is_covered || { uncovered=$((${uncovered:-0} + 1)); until_ok 90 is_covered || { no "kill $i: not every connection has a standby" "$(now)"; break; }; }
  [ -z "${TLS:-}" ] || [ -n "${MIDWAY:-}" ] || awk "BEGIN { print ($(date +%s%N) - $began) / 1e9 }" >> "$state/took"
  dead=$active; next=$standby; machine=$(holder "$dead"); began=$(clock)
  # Virtax may not answer for a while: the kill counts once it has done it.
  is_dead() { [ "$(vx machine get "$machine" --json 2>/dev/null | jq -r '.phase // .machine.phase')" = stopped ]; }
  until_ok 120 vx machine stop "$machine" --force
  until_ok 120 is_dead || { no "kill $i: virtax did not stop $dead" "$(vx machine get "$machine" 2>&1 | head -n 5)"; break; }
  has_moved() { read -r _ active _ < <(now); [ "$active" = "$next" ]; }
  if until_ok 15 has_moved; then
    sleep 4
    # A client asks again after ever longer pauses, so one that just missed the takeover may take some seconds more.
    all_go_on() { stuck=$(in_machine c1 cat /waits | tr -d '\r' | awk -v now="$(clock)" '$1 > now - 1 && $2 > 3 && $3 == "port" { print $4 }' | sort -u | tr '\n' ' '); [ -z "$stuck" ]; }
    until_ok 25 all_go_on || true
    waited=$(in_machine c1 cat /waits | tr -d '\r' | awk -v from="$began" '$1 > from && $2 > most { most = $2 } END { printf "%.2f", most }')
    if [ -n "$stuck" ]; then no "kill $i: $dead died, $next has the address, and connections still wait: $stuck"; [ -z "${WHEN_STUCK:-}" ] || . "$WHEN_STUCK"; break; fi
    # One that has given up does not wait any more.
    awk "BEGIN { exit !($waited > 25) }" && { no "kill $i: $dead died, $next has the address, and connections ended after $waited s"; [ -z "${WHEN_STUCK:-}" ] || . "$WHEN_STUCK"; break; }
    [ "$waited" != 0.00 ] || { no "kill $i: nobody was connected any more"; break; }
    ok "kill $i: $dead died, $next went on; longest wait $waited s"; echo "$waited" >> "$state/waited"
  else no "kill $i: $next did not take over from $dead" "$(now)"; break; fi
  (vx machine remove "$machine" --disks all >/dev/null 2>&1) &
done

section "The connections, all open since before the first kill"
[ -z "${CRASH:-}" ] || sudo kill "$watching"
in_machine c1 touch /stop; wait
for each in small later upload download; do grep -q "^[1-9][0-9]* answers, 0 broken" "$state/$each" && ok "$each: $(head -n 1 "$state/$each")" || no "$each" "$(cat "$state/$each")"; done
in_machine c1 grep -q ENDED /talk && no "the talk ended" "$(in_machine c1 tail -n 2 /talk)" || ok "one that says a number ten times a second: $(in_machine c1 tail -n 1 /talk | tr -d '\r')"
in_machine c1 cat /talk | tr -d '\r' > "$state/talk"
awk '$1 != NR || $3 != $1 || $4 != $1 || NF != 4' "$state/talk" > "$state/wrong"
[ -s "$state/wrong" ] && no "not every number had its own answer" "$(head -n 5 "$state/wrong")" || ok "and each of its $(wc -l < "$state/talk") numbers had its own answer"
if [ -n "${MIDWAY:-}" ]; then
  touch "$state/kept"
  for i in $(seq "$kills"); do until_ok 40 in_machine c1 test -s "/tls.$i"; in_machine c1 cat "/tls.$i" | tr -d '\r' >> "$state/tls"; done
  for i in $(cat "$state/kept"); do sed -n "${i}p" "$state/tls"; done > "$state/are"
  grep -qv 'goes on$' "$state/are" && no "a TLS connection that had a standby ended" "$(cat "$state/are")" || ok "$(wc -l < "$state/are") TLS connections that had a standby at a later kill: all go on"
  [ "$(wc -l < "$state/tls")" = "$kills" ] && ! grep -vE 'goes on$|ENDED: (closed|.*reset by peer.*|.*EOF.*|.*timed out)$' "$state/tls" &&
    ok "of $kills TLS connections opened as a machine was killed $(grep -c 'goes on$' "$state/tls") go on, and the others ended, without a wrong answer" ||
    no "a TLS connection had a wrong answer, or none" "$(grep -v 'goes on$' "$state/tls")"
elif [ -n "${TLS:-}" ]; then
  in_machine c1 sh -c 'for i in $(seq '$kills'); do cat /tls.$i; done' | tr -d '\r' > "$state/tls"
  [ "$(grep -c 'goes on$' "$state/tls")" = "$kills" ] && ok "$kills TLS connections opened between the kills: all go on, $(awk '{ all += $1 } END { print all }' "$state/tls") answers right" ||
    no "$(grep -c 'goes on$' "$state/tls") of $kills TLS connections go on" "$(grep -v 'goes on$' "$state/tls")"
fi
in_machine c1 touch /now; sleep 5
for each in 20 45; do
  in_machine c1 cat /quiet$each | tr -d '\r' > "$state/quiet"
  [ -s "$state/quiet" ] && [ "$(wc -l < "$state/quiet")" -gt 1 ] && ! grep -q ENDED "$state/quiet" && [ -z "$(awk '$1 != NR || $3 != $1 || $4 != $1 || NF != 4' "$state/quiet")" ] &&
    ok "one that says a number every $each seconds: $(tail -n 1 "$state/quiet")" || no "one that says a number every $each seconds" "$(tail -n 3 "$state/quiet")"
done
sort -n "$state/waited" | awk '{ all[NR] = $1 } END { printf "\n%d kills: median wait %.2f s, 95th percentile %.2f s, longest %.2f s\n", NR, all[int((NR + 1) / 2)], all[int(NR * 0.95 + 0.5)], all[NR] }'
[ -z "${TLS:-}" ] || [ -n "${MIDWAY:-}" ] || sort -n "$state/took" | awk '{ all[NR] = $1 } END { printf "A new TLS connection has a standby within %.1f s in the median, 95th percentile %.1f s, longest %.1f s\n", all[int((NR + 1) / 2)], all[int(NR * 0.95 + 0.5)], all[NR] }'
echo "${uncovered:-0} times a kill waited until every connection had a standby again"
