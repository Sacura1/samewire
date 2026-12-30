#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Cuts the active machine's worker off from everything while its standby, on
# another worker, is being made the same again: the standby has to take over as it
# was, with the connections, and the active machine, which lives, has to be
# silent. Run it as split.sh, with virtax patched on both workers. ROUNDS is how
# often; not every cut meets an update, and how many did is said at the end. WORST
# more come just as the update is announced, before the active side knows that it is.
. "$(dirname "$0")/lib.sh"
there_name=${THERE:?the name of the other worker}
there() { ssh -n "${THERE_SSH:?how ssh reaches it}" "$@"; }
S="sudo samewire"
vip=192.168.90.75
at() { vx node list --json | jq -r --arg name "$1" '.members[] | select(.kind == "worker" and .name == $name) | .at'; }
there_at=$(at "$there_name")
here_name=$(vx node list --json | jq -r --arg name "$there_name" '[.members[] | select(.kind == "worker" and .name != $name) | .name][0]'); here_at=$(at "$here_name")
control=${VIRTAX_API:?the address of virtax\'s control}; control=${control#*://}; control=${control%%[:/]*}
rule() { echo "iptables -w $1 INPUT -s $2 ! -p tcp -j DROP; iptables -w $1 OUTPUT -d $2 ! -p tcp -j DROP; iptables -w $1 INPUT -s $2 -p tcp -m multiport ! --ports 22 -j DROP; iptables -w $1 OUTPUT -d $2 -p tcp -m multiport ! --ports 22 -j DROP"; }
heal() { for peer in "$there_at" "$control"; do sudo sh -c "$(rule -D "$peer")" 2>/dev/null; done; }
# For the rounds in which the cut comes at the worst moment, Samewire here asks
# virtax through this: once $between/armed is there, the next update of a standby
# still is announced, and the answer to that is cut off.
drop=/run/systemd/system/samewire.service.d between=/run/samewire-midway # the service has a /tmp of its own
undo() { heal; sudo rm -rf $drop/midway.conf $between; sudo systemctl daemon-reload; sudo systemctl restart samewire; finish; }
trap undo EXIT
real=/usr/local/lib/samewire/vx; [ -x $real ] || real=$(command -v vx)
sudo install -d -o "$UID" $between
cat > $between/vx <<END
#!/bin/sh
case "\$1 \$2 \$*" in "network update "*samewire.standby=*@*/*.*)
  if rmdir "$between/armed" 2>/dev/null; then
    "$real" "\$@"
    systemd-run -q --on-active=9 --timer-property=AccuracySec=50ms sh -c "$(rule -D "$there_at"); $(rule -D "$control")"
    $(rule -I "$there_at"); $(rule -I "$control")
    (umask 022; date +%s.%N > "$between/cut")
    exit 1
  fi;;
esac
exec "$real" "\$@"
END
chmod 755 $between/vx
sudo mkdir -p $drop; printf '[Service]\nEnvironment=SAMEWIRE_VX=%s\n' $between/vx | sudo tee $drop/midway.conf >/dev/null
sudo systemctl daemon-reload; sudo systemctl restart samewire
image; network a
machine srv a --on "$here_name" & machine c1 a --on "$here_name" & machine c2 a --on "$there_name" & wait
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$state/key" -out "$state/crt" -subj /CN=test 2>/dev/null
cat "$state/key" "$state/crt" | vx machine fs write "$(id srv)" /tls.pem >/dev/null
in_machine srv sh -c "nohup python3 -c '$(cat "$here/tls.py")' serve >/dev/null 2>&1 &"
$S vip add "$(net a)" $vip
in_machine srv ip address add $vip/32 dev eth0; in_machine srv arping -q -U -c 1 -I eth0 $vip
until_ok 8 in_machine c2 ping -c 1 -W 1 $vip || no "the address does not answer"
in_machine c2 sh -c "nohup python3 -c '$(cat "$here/tls.py")' asks $vip >/dev/null 2>&1 &"
$S standby "$(net a)" $vip || no "no standby"
now() { $S standby list "$(net a)" --json | jq -r ".[0] | .state + \" \" + .active + \" \" + (.standby // \"\")"; }
is_ready() { read -r how active standby < <(now); [ "$how" = ready ]; }
is_on() { vx machine list --json | jq -r --arg at "$1" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .on'; }
# Says ten times a second when it was answered on a new connection.
look='import socket, time
while True:
    t = time.time()
    try:
        s = socket.create_connection(("'$vip'", 5002), 0.4); s.settimeout(0.4); s.sendall(b"x"); s.recv(99); s.close()
        print("%.2f" % time.time(), flush=True)
    except OSError: pass
    time.sleep(max(0, 0.1 - time.time() + t))'
since=$(there date +%s)
met() { there "sudo journalctl -u samewire --since @$since -o cat" | grep -c "died while its standby was updated.*address=$vip"; }
rounds=${ROUNDS:-4} worst=${WORST:-2}
for i in $(seq $((rounds + worst))); do
  [ "$i" -gt "$rounds" ] && at_worst=yes || at_worst=
  section "Cut off, $i${at_worst:+, as the update is announced}"
  until_ok 90 is_ready || { no "no standby is ready" "$(now)"; break; }
  if [ "$(is_on "$active")" != "$here_name" ]; then
    vx machine stop "$(vx machine list --json | jq -r --arg at "$active" '.machines[] | select(any(.shape.devices[]; .address == $at)) | .id')" --force >/dev/null 2>&1
    sleep 1; until_ok 90 is_ready || { no "no standby is ready" "$(now)"; break; }
  fi
  [ "$(is_on "$active") $(is_on "$standby")" = "$here_name $there_name" ] || { no "the two are not where they should be" "$(is_on "$active") $(is_on "$standby")"; break; }
  in_machine c2 sh -c "nohup python3 -c '$(cat "$here/client.py")' $vip round$i 0.1 >/dev/null 2>&1 &"
  in_machine c1 sh -c "rm -f /saw; nohup timeout 14 python3 -uc '$look' > /saw 2>/dev/null &"; sleep 2
  before=$(met)
  [ -z "$at_worst" ] || { rm -f "$between/cut"; mkdir "$between/armed"; }
  # The machine asks half a second from now, and the cut comes about when the two are seen to differ.
  in_machine c2 sh -c "(sleep 0.5; echo 5444 > /ask.$i) >/dev/null 2>&1 &"
  if [ -n "$at_worst" ]; then
    is_cut() { [ -s "$between/cut" ]; }
    until_ok 8 is_cut || { no "no update was announced"; rmdir "$between/armed"; continue; }
    cut=$(cat "$between/cut"); [ -n "$cut" ] || { no "the time of the cut is not known"; break; }
  else
    sleep "0.$((40 + RANDOM % 50))"
    cut=$(date +%s.%N)
    sudo systemd-run -q --on-active=9 --timer-property=AccuracySec=50ms sh -c "$(rule -D "$there_at"); $(rule -D "$control")"
    sudo sh -c "$(rule -I "$there_at"); $(rule -I "$control")"
  fi
  sleep 12; until_ok 60 vx network list || no "virtax's control does not answer"
  late=$(in_machine c1 cat /saw | tr -d '\r' | awk -v cut="$cut" '$1 > cut + 2 && $1 < cut + 8.5' | wc -l)
  hit=$([ "$(met)" -gt "$before" ] && echo ", in the middle of an update")
  [ "$late" = 0 ] && ok "the machine that was cut off is silent$hit" || no "it still answered $late times, from two seconds after the cut$hit"
  goes_on() { said=$(in_machine c2 tail -n 1 "/round$i" | cut -d' ' -f1); sleep 1; [ "$(in_machine c2 tail -n 1 "/round$i" | tr -d '\r' | cut -d' ' -f1)" -gt "$said" ]; }
  until_ok 20 goes_on && ok "the connection from the other worker goes on" || no "the connection stopped" "$(in_machine c2 tail -n 2 "/round$i")"
  wrong=$(in_machine c2 cat "/round$i" | tr -d '\r' | awk '$1 != NR || $3 != $1 || $4 != $1 || NF != 4' | head -n 3)
  [ -z "$wrong" ] && ok "and each number had its own answer" || no "not every number had its own answer" "$wrong"
  in_machine c2 cat "/tls.$i" 2>/dev/null | grep -q "wrong" && no "the new TLS connection had a wrong answer" "$(in_machine c2 cat "/tls.$i")"
done
echo; echo "$(met) of $((rounds + worst)) cuts came in the middle of an update"
