#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Services as they are shipped, on one machine with a standby: PostgreSQL,
# Redis and nginx with TLS. The machine is killed while each has a connection
# at work. With THERE, the name of another worker, the client runs on that;
# THERE_SSH is how to reach it.
# PostgreSQL syncs each commit, as it does unless told otherwise. With HERE, the
# name of this worker, and POWER, a command that resets the other one, that whole
# server is lost in the last section, and not just the machine on it.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
vip=192.168.90.20
packages=${PACKAGES:-$HOME/.cache/samewire-test/apk-databases}
if ! ls "$packages"/postgresql17-1*.apk >/dev/null 2>&1; then
  mkdir -p "$packages"
  docker run --rm -v "$packages:/out" alpine:3.22 sh -c 'apk update -q && apk fetch -q -R -o /out postgresql17 postgresql17-client redis nginx openssl curl && chmod 644 /out/*'
fi
alpine=$(vx disk list --json | jq -r '[.disks[] | select(.name == "samewire-test-alpine" and .ready)][0].id // empty')
[ -n "$alpine" ] || { alpine=$(vx disk from-image docker.io/library/alpine:3.22 --name samewire-test-alpine --json | jq -r .id); vx disk wait "$alpine" >/dev/null 2>&1; }
network a
plain() { # NAME MEMORY [OPTIONS...]
  local name=$1 memory=$2 disk; shift 2
  disk=$(vx disk copy "$alpine" --name "$run-$name" --json | jq -r .id)
  vx machine create "$disk" --name "$run-$name" --memory "$memory" --net "eth0=$(net a)" "$@" --wait --json -- sleep infinity 2>/dev/null > "$state/$name.json"
  jq -r .id "$state/$name.json" > "$state/$name.id"; jq -r '.shape.devices[] | select(.kind == "net") | .address' "$state/$name.json" > "$state/$name.address"
}
tar cf "$state/apk.tar" -C "$packages" .
ready() { vx machine fs write "$(id "$1")" /apk.tar >/dev/null < "$state/apk.tar"
  in_machine "$1" sh -c 'mkdir -p /apk && tar xf /apk.tar -C /apk && apk add -q --no-network --allow-untrusted /apk/*.apk && rm -rf /apk /apk.tar' > "$state/$1.log" 2>&1 || cat "$state/$1.log"; }
(plain db 768M ${HERE:+--on "$HERE"}; ready db) & (plain user 512M ${THERE:+--on "$THERE"} ${HERE:+--on "$HERE"}; ready user) & wait
in_machine db sh -c '
  ip address add '$vip'/32 dev eth0
  mkdir -p /run/postgresql /data /www && chown postgres /run/postgresql /data
  su postgres -c "initdb -D /data -A trust >/dev/null && echo \"host all all all trust\" >> /data/pg_hba.conf && pg_ctl -D /data -o \"-c listen_addresses=*\" -l /data/log -w start" >/dev/null
  su postgres -c "psql -qc \"create table work (n int primary key, by int)\""
  nohup redis-server --bind 0.0.0.0 --protected-mode no --save "" >/dev/null 2>&1 &
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout /www.key -out /www.crt -subj /CN=test 2>/dev/null
  dd if=/dev/urandom of=/www/big bs=1M count=48 2>/dev/null
  printf "events {}\nhttp { sendfile off; server { listen 443 ssl; ssl_certificate /www.crt; ssl_certificate_key /www.key; root /www; limit_rate 1500k; } }\n" > /etc/nginx/nginx.conf
  nginx; arping -q -U -c 1 -I eth0 '$vip >/dev/null 2>&1
$S vip add "$(net a)" $vip; in_machine db arping -q -U -c 1 -I eth0 $vip
until_ok 10 in_machine user redis-cli -h $vip ping || no "the services do not answer"

# One session: a table only it can see, and a row every 50 ms.
rows() { # FROM HOW-MANY [WHAT TO ASK FIRST]
  in_machine user sh -c "(echo '${3:-}'; echo 'create temp table mine (n int);'; for i in \$(seq $1 $(($1 + $2 - 1))); do echo \"insert into mine values (\$i); insert into work values (\$i, pg_backend_pid());\"; sleep 0.05; done; echo 'select count(*), min(n), max(n) from mine;') | psql -qAt -v ON_ERROR_STOP=1 -h $vip -U postgres 2>&1" | tr -d '\r' > "$state/rows.$1"; }
counts() { # KEY HOW-MANY [WHAT TO ASK FIRST]
  in_machine user sh -c "(echo '${3:-ping}'; for i in \$(seq $2); do echo incr $1; sleep 0.05; done) | redis-cli -h $vip 2>&1" | tr -d '\r' > "$state/$1.all"; tail -n $2 "$state/$1.all" > "$state/$1"; }
download() { in_machine user sh -c "curl -sSk https://$vip/big 2>&1 | sha256sum" | cut -d' ' -f1 > "$state/$1"; }
big=$(in_machine db sha256sum /www/big | cut -d' ' -f1)

section "The machine is killed under connections from before the standby"
rows 1 300 & counts before 300 & download first & sleep 3
$S standby "$(net a)" $vip > "$state/made" 2>&1 && ok "$(tail -n 1 "$state/made")" || no "no standby" "$(cat "$state/made")"
sleep 4; vx machine stop "$(id db)" --force >/dev/null 2>&1; wait
is "PostgreSQL: the session and its temporary table" "$(cat "$state/rows.1")" "300|1|300"
is "Redis: every INCR once" "$(tail -n 1 "$state/before") $(sort -nu "$state/before" | wc -l)" "300 300"
is "nginx: 48 MB over one TLS connection" "$(cat "$state/first")" "$big"
is "PostgreSQL has each row once" "$(in_machine user psql -qAt -h $vip -U postgres -c 'select count(*), count(distinct by) from work' | tr -d '\r')" "300|1"

section "Connections on which the two differ, as they are told the time"
made() { local at; at=$($S standby list "$(net a)" --json | jq -r '.[0] | select(.state == "ready").standby // empty') # the same address may be given again
  [ -n "$at" ] && vx machine list --json | jq -r --arg at "$at" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .name + " " + .id'; }
has() { [ -n "$(made)" ]; }
until_ok 30 has || no "no second standby"
# What is told on the standby's worker, which may be another: the two may be the same again before anybody has looked.
$S watch --json > "$state/told" 2>/dev/null & watches=$!
[ -z "${THERE_SSH:-}" ] || { ssh -n -o ServerAliveInterval=5 "$THERE_SSH" "sudo timeout 120 samewire watch --json" > "$state/told.there" 2>/dev/null & }
told() { cat "$state"/told* | jq -r --arg network "$run-a" 'select(.network == $network) | .kind' | grep -cE "^($1)\$"; }
sleep 1; since=$(told "differs"); first=$(made); active=$($S standby list "$(net a)" --json | jq -r '.[0].active')
rows 1001 1800 "select clock_timestamp() \\g /dev/null" & asks=$!; counts after 1800 time & asks="$asks $!"
differ() { [ "$(told differs)" -ge $((since + 2)) ]; }
until_ok 10 differ && ok "both differ" || no "both differ" "$(told differs)"
other() { now=$(made); [ -n "$now" ] && { [ "$now" != "$first" ] || [ "$(told 'standby updated')" -gt 0 ]; }; }
until_ok 80 other && ok "the standby is the same again by itself: $([ "$now" = "$first" ] && echo "updated as it ran" || echo "made anew, as ${now% *}")" || no "it is not made the same" "$($S standby list "$(net a)")"
sudo pkill -P $watches 2>/dev/null; kill $watches 2>/dev/null
sleep 3; vx machine stop "$(vx machine list --json | jq -r --arg at "$active" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .id')" --force >/dev/null 2>&1; wait $asks
is "PostgreSQL: the session and its temporary table" "$(cat "$state/rows.1001")" "1800|1001|2800"
is "Redis: every INCR once" "$(tail -n 1 "$state/after") $(sort -nu "$state/after" | wc -l)" "1800 1800"

section "Rows are saved without end, and each that was answered has to be there"
holds() { vx machine list --json | jq -r --arg at "$($S standby list "$(net a)" --json | jq -r '.[0].active')" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .id'; }
until_ok 80 has || no "no standby"
is "each commit is synced" "$(in_machine user psql -qAt -h $vip -U postgres -c 'show fsync; show synchronous_commit; show full_page_writes' | tr -d '\r' | paste -sd' ')" "on on on"
in_machine user psql -q -h $vip -U postgres -c 'create table kept (n int primary key)'
# Each row is a transaction of its own, and psql writes its number down once PostgreSQL has answered.
in_machine user sh -c 'for c in 1 2 3 4; do (awk -v c=$c "BEGIN { for (;;) printf \"insert into kept values (%d%07d) returning n;\n\", c, ++i }" | nohup psql -qAt -v ON_ERROR_STOP=1 -h '$vip' -U postgres > /kept.$c 2>&1 &) ; done'
next() { local now; now=$(holds); [ -n "$now" ] && [ "$now" != "$1" ] && has; } # for a moment the list still has the two that were
answered() { in_machine user sh -c 'cat /kept.* | grep -cE "^[0-9]{8}$"' | tr -d '\r'; }
further() { [ "$(answered)" -gt $(($1 + 200)) ]; }
until_ok 20 further 0 || no "nothing is saved" "$(in_machine user tail -n 2 /kept.1)"
sleep 3
for what in "The machine is killed" "Its successor is lost${POWER:+ with its whole server}"; do
  at=$(holds); had=$(answered)
  if [ -n "${POWER:-}" ] && [ "$what" != "The machine is killed" ]; then
    on=$(vx machine list --json | jq -r --arg id "$at" '.machines[] | select(.id == $id).on')
    [ "$on" != "$HERE" ] && ok "the active machine is on $on, which is reset now" || { no "the active machine is on this server, not on the one to reset"; break; }
  fi
  if [ -n "${POWER:-}" ] && [ "$what" != "The machine is killed" ]; then timeout 5 sh -c "$POWER" >/dev/null 2>&1; else vx machine stop "$at" --force >/dev/null 2>&1; fi
  now=$(answered)
  until_ok 40 further "$now" && ok "$what after $had rows, and the four sessions go on" || no "$what: the sessions do not go on" "$(in_machine user tail -n 2 /kept.1 /kept.2 /kept.3 /kept.4)"
  [ -n "${POWER:-}" ] && [ "$what" != "The machine is killed" ] || { until_ok 80 next "$at" || no "no standby after that"; }
  sleep 3
done
is "no session has seen an error" "$(in_machine user sh -c 'cat /kept.* | grep -vcE "^[0-9]{8}$"' | tr -d '\r')" "0"
# The last one has no standby any more, and loses its power as it saves: what it has is what is on its disk.
last=$(holds); $S standby remove "$(net a)" $vip >/dev/null 2>&1; sleep 2
vx machine stop "$last" --force --wait >/dev/null 2>&1; sleep 1
in_machine user sh -c 'cat /kept.* | grep -E "^[0-9]{8}$"' | tr -d '\r' | sort > "$state/answered"
vx machine start "$last" --wait >/dev/null 2>&1
until_ok 30 vx machine exec "$last" -- true
vx machine exec "$last" -- sh -c 'mkdir -p /run/postgresql; chown postgres /run/postgresql; rm -f /data/postmaster.pid; su postgres -c "pg_ctl -D /data -l /data/log2 -w -t 60 start"' > "$state/again" 2>&1 || no "PostgreSQL does not start from the disk" "$(cat "$state/again")"
vx machine exec "$last" -- grep -qE "automatic recovery|redo starts" /data/log2 && ok "PostgreSQL starts from the last one's disk, and recovers" || no "PostgreSQL did not recover" "$(vx machine exec "$last" -- tail -n 5 /data/log2)"
vx machine exec "$last" -- psql -qAt -U postgres -c 'select n from kept' | tr -d '\r' | sort > "$state/there"
is "of $(wc -l < "$state/answered") rows answered, missing on that disk" "$(comm -23 "$state/answered" "$state/there" | wc -l)" "0"
