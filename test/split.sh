#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Cuts two workers off from each other, while both live, and looks that never
# more than one machine answers for an address that has a standby. Run it on one
# of two workers, with the other's name in THERE and how ssh reaches that in
# THERE_SSH, and with virtax's control on neither.
. "$(dirname "$0")/lib.sh"
there_name=${THERE:?the name of the other worker}
there() { ssh -n "${THERE_SSH:?how ssh reaches it}" "$@"; }
S="sudo samewire"
vip=192.168.90.70
at() { vx node list --json | jq -r --arg name "$1" '.members[] | select(.kind == "worker" and .name == $name) | .at'; }
there_at=$(at "$there_name")
here_name=$(vx node list --json | jq -r --arg name "$there_name" '[.members[] | select(.kind == "worker" and .name != $name) | .name][0]'); here_at=$(at "$here_name")
control=${VIRTAX_API:?the address of virtax\'s control}; control=${control#*://}; control=${control%%[:/]*}
rule() { echo "iptables -w $1 INPUT -s $2 ! -p tcp -j DROP; iptables -w $1 OUTPUT -d $2 ! -p tcp -j DROP; iptables -w $1 INPUT -s $2 -p tcp -m multiport ! --ports 22 -j DROP; iptables -w $1 OUTPUT -d $2 -p tcp -m multiport ! --ports 22 -j DROP"; }
heal() { for peer in "$there_at" "$control"; do sudo sh -c "$(rule -D "$peer")" 2>/dev/null; done; for peer in "$here_at" "$control"; do there "sudo sh -c '$(rule -D "$peer")'" 2>/dev/null; done; }
trap 'heal; finish' EXIT
image; network a
machine srv a --on "$here_name" & machine c1 a --on "$here_name" & machine c2 a --on "$there_name" & wait
$S vip add "$(net a)" $vip
in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c2 ping -c 1 -W 1 $vip || no "the address does not answer"
# Each notes ten times a second whether it is answered on a new connection, and
# writes down there and then what the machine is told: a number of its own.
look='import socket, time
while True:
    t = time.time()
    try:
        s = socket.create_connection(("'$vip'", 5002), 0.4); s.settimeout(0.4); s.sendall(b"x"); s.recv(99); s.close()
        print("%.2f" % time.time(), flush=True)
    except OSError: pass
    time.sleep(max(0, 0.1 - time.time() + t))'
$S standby "$(net a)" $vip || no "no standby"
now() { $S standby list "$(net a)" --json | jq -r ".[0] | .state + \" \" + .active + \" \" + (.standby // \"\")"; }
is_ready() { read -r how active standby < <(now); [ "$how" = ready ]; }
[ "$($S standby list "$(net a)" --json | jq -r '.[0].referee')" = true ] && ok "virtax's control is to settle who goes on" || no "nobody settles who goes on" "$($S status "$(net a)")"
[ "$($S standby list "$(net a)" --json | jq -r '.[0].both_may_answer')" = false ] && ok "so there is no warning that both may answer" || no "it says that both may answer" "$($S status "$(net a)")"
is_on() { vx machine list --json | jq -r --arg at "$1" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .on'; }

# What follows is run while the client on either worker writes to a file on its
# own worker: nothing gets from one to the other then.
watched() { # NAME CUT-HERE CUT-THERE WHO, that of "either", "here", "there" is to go on
  section "$1"
  until_ok 90 is_ready || { no "no standby is ready" "$(now)"; return; }
  # The active machine is to be on this worker each time.
  if [ "$(is_on "$active")" != "$here_name" ]; then
    vx machine stop "$(vx machine list --json | jq -r --arg at "$active" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .id')" --force >/dev/null 2>&1
    sleep 1; until_ok 90 is_ready || { no "no standby is ready" "$(now)"; return; }
  fi
  [ "$(is_on "$active") $(is_on "$standby")" = "$here_name $there_name" ] || { no "the two are not where they should be" "$(is_on "$active") $(is_on "$standby")"; return; }
  for each in c1 c2; do in_machine $each sh -c "rm -f /saw; nohup timeout 14 python3 -uc '$look' > /saw 2>/dev/null &"; done
  sleep 3
  { [ -z "$3" ] || there "echo \"$3\" > /tmp/cut; sudo systemd-run -q --on-active=9 --timer-property=AccuracySec=50ms sh -c '${3//-I /-D }'; sudo sh /tmp/cut"; } &
  { [ -z "$2" ] || { sudo systemd-run -q --on-active=9 --timer-property=AccuracySec=50ms sh -c "${2//-I /-D }"; sudo sh -c "$2"; }; } & wait
  cut=$(date +%s.%N); sleep 13; until_ok 60 vx network list || no "virtax's control does not answer"
  for each in c1 c2; do in_machine $each cat /saw | tr -d '\r' > "$state/$each.saw"; done
  # From two seconds after the cut on it is over: whoever still answers was let to.
  awk -v cut="$cut" -v who="$4" '
    { side = FILENAME ~ /c1/ ? 1 : 2; at = $1 - cut; if (at > 0.5 && at < 7.5) { n[side]++; if (!(side in first)) first[side] = at; last[side] = at } }
    END { printf "answers while they were cut off: %d on the active one'"'"'s side, %d on the standby'"'"'s", n[1], n[2]
          if (n[1]) printf "; there first after %.1f s", first[1]; if (n[2]) printf "; here first after %.1f s", first[2]; print ""
          if (n[1] && n[2]) exit 1; if (!n[1] && !n[2]) exit 2
          if (who == "here" && !n[1] || who == "there" && !n[2]) exit 3 }' "$state/c1.saw" "$state/c2.saw" > "$state/said"
  case $? in 0) ok "one side went on: $(cat "$state/said")";; 1) no "both sides answered" "$(cat "$state/said")";; 2) no "neither side answered" "$(cat "$state/said"; now)";; *) no "the wrong side went on" "$(cat "$state/said"; now)";; esac
  until_ok 90 is_ready && ok "they have met again, and there is a standby" || no "no standby since" "$(now)"
  for each in c1 c2; do until_ok 10 in_machine $each ping -c 1 -W 1 $vip && ok "$each is answered" || no "$each is not answered"; done
  told=$(for each in c1 c2; do in_machine $each python3 -c "import socket; s=socket.create_connection(('$vip',5002),4); s.sendall(b'hi'); print(s.recv(99).decode())" | tr -d '\r'; done | sort -u | wc -l)
  holders=$({ $S status "$(net a)"; there "sudo samewire status '$(net a)'"; } | grep -o 'held by [0-9.]*' | sort -u)
  [ "$told $(wc -l <<< "$holders")" = "1 1" ] && ok "both workers know the same one: $holders" || no "the workers do not agree" "$holders"
}
watched "The workers lose each other, and both reach virtax's control" "$(rule -I "$there_at")" "$(rule -I "$here_at")" either
watched "The active machine's worker loses everything" "$(rule -I "$there_at"); $(rule -I "$control")" "$(rule -I "$here_at")" there
watched "The standby's worker loses everything" "$(rule -I "$there_at")" "$(rule -I "$here_at"); $(rule -I "$control")" here

section "A mark that was left behind"
until_ok 90 is_ready || no "no standby is ready" "$(now)"
one() { vx machine list --json | jq -c --arg at "$1" '.machines[] | select(any(.shape.devices[]; .address == $at))'; }
made=$(vx network list --json | jq -r --arg id "$(net a)" '.networks[] | select(.id == $id) | .labels["samewire.standby"]' | cut -d/ -f3)
labels=(); while IFS= read -r each; do labels+=(--label "$each"); done < <(one "$active" | jq -r '.labels // {} | to_entries[] | .key + "=" + .value')
vx machine update "$(one "$active" | jq -r .id)" "${labels[@]}" --label "samewire.speaks-$vip=$made" >/dev/null
sudo systemctl restart samewire; there "sudo systemctl restart samewire"
left() { ! one "$active" | jq -e --arg name "samewire.speaks-$vip" '.labels | has($name)'; }
until_ok 20 left && ok "it is taken back when the daemons hear each other" || no "it is still there" "$(one "$active" | jq -c .labels)"
is_ready && ok "the standby is still there" || no "there is no standby any more" "$(now)"
