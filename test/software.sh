#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Software as it is shipped, which needs a real network: keepalived (VRRP),
# avahi (mDNS) and ROS 2 (DDS discovery). None is told of Samewire. With OFF=1
# Samewire is off for their network, and all of it is to fail: that is virtax alone.
. "$(dirname "$0")/lib.sh"
trap finish EXIT
S="sudo samewire"
network a
[ "${OFF:-0}" = 0 ] || $S off "$(net a)"
packages=${PACKAGES:-$HOME/.cache/samewire-test/apk}
if ! ls "$packages"/keepalived-*.apk >/dev/null 2>&1; then
  mkdir -p "$packages"
  docker run --rm -v "$packages:/out" alpine:3.22 sh -c 'apk update -q && apk fetch -q -R -o /out keepalived avahi avahi-tools dbus && chmod 644 /out/*'
fi
disk_of() { # IMAGE NAME: a disk of an image, made once
  local disk; disk=$(vx disk list --json | jq -r --arg n "$2" '[.disks[] | select(.name == $n and .ready)][0].id // empty')
  [ -n "$disk" ] || { disk=$(vx disk from-image "$1" --name "$2" --json | jq -r .id); vx disk wait "$disk" >/dev/null 2>&1; }
  echo "$disk"
}
plain() { # NAME DISK MEMORY: a machine that does nothing yet
  local disk; disk=$(vx disk copy "$2" --name "$run-$1" --json | jq -r .id)
  vx machine create "$disk" --name "$run-$1" --memory "$3" --net "eth0=$(net a)" --wait --json -- sleep infinity 2>/dev/null > "$state/$1.json"
  jq -r .id "$state/$1.json" > "$state/$1.id"; jq -r '.shape.devices[] | select(.kind == "net") | .address' "$state/$1.json" > "$state/$1.address"
}
give() { vx machine fs write "$(id "$1")" "$2" >/dev/null; } # NAME PATH < BYTES
alpine=$(disk_of docker.io/library/alpine:3.22 samewire-test-alpine)
for n in one two user; do plain $n "$alpine" 256M & done
if [ "${ROS:-1}" = 1 ]; then ros=$(disk_of docker.io/library/ros:jazzy-ros-core samewire-test-ros); plain talk "$ros" 1G & plain hear "$ros" 1G & fi
wait
tar cf "$state/apk.tar" -C "$packages" .
for n in one two user; do (give $n /apk.tar < "$state/apk.tar"
  in_machine $n sh -c 'mkdir /apk && tar xf /apk.tar -C /apk && apk add -q --no-network --allow-untrusted /apk/*.apk' >"$state/$n.log" 2>&1 || cat "$state/$n.log") & done; wait

section "keepalived: two routers and one address"
vip=192.168.80.10; $S vip add "$(net a)" $vip
for n in one two; do
  p=100; [ $n = one ] && p=150
  printf 'vrrp_instance web {\n  interface eth0\n  virtual_router_id 51\n  priority %s\n  advert_int 1\n  virtual_ipaddress {\n    %s/32\n  }\n}\n' $p $vip | give $n /etc/keepalived/keepalived.conf
  in_machine $n sh -c 'mkdir -p /w && hostname > /w/index.html; (httpd -h /w 2>/dev/null || busybox-extras httpd -h /w 2>/dev/null || nohup sh -c "while true; do hostname | nc -l -p 80; done" >/dev/null 2>&1 &); keepalived'
done
holds() { in_machine $1 ip -4 address show dev eth0 | grep -q "$vip/"; }
until_ok 10 holds one; sleep 3
holds one && ! holds two && ok "one of them, and one alone, is the master" || no "not one master" "one: $(holds one && echo yes), two: $(holds two && echo yes)"
in_machine user ping -c 2 -W 1 $vip >/dev/null && ok "the address answers" || no "the address does not answer"
in_machine user sh -c "ping -i 0.1 -c 120 -W 1 $vip > /ping.log 2>&1" & pinging=$!
sleep 2; vx machine stop "$(id one)" --force --wait >/dev/null 2>&1; wait $pinging
got=$(in_machine user sh -c "grep -c 'bytes from' /ping.log" | tr -d '\r'); lost=$((120 - got))
holds two && [ "$lost" -gt 0 ] && [ "$lost" -lt 60 ] && ok "the master is killed: the other has the address after about $((lost / 10)).$((lost % 10)) s" || no "no failover" "$lost of 120 pings lost"
$S watch --once | grep "$run-a: " | grep -q "$vip moved from $(address one) to $(address two)\|$vip is now at $(address two)" && ok "samewire watch tells it" || no "samewire watch does not tell it"

section "avahi: a name found by multicast DNS"
for n in two user; do in_machine $n sh -c "mkdir -p /run/dbus && dbus-uuidgen --ensure && dbus-daemon --system --fork; sed -i 's/^#*host-name=.*/host-name=box-$n/' /etc/avahi/avahi-daemon.conf; avahi-daemon -D" >/dev/null 2>&1; done
found() { in_machine user avahi-resolve -4 -n box-two.local 2>/dev/null | tr -d '\r' | grep -qE "$(address two)|$vip"; }
until_ok 12 found && ok "box-two.local is found" || no "box-two.local is not found" "$(in_machine user avahi-resolve -4 -n box-two.local 2>&1)"
in_machine two sh -c 'nohup avahi-publish -s "printer of two" _ipp._tcp 631 >/dev/null 2>&1 &'
offered() { in_machine user timeout 3 avahi-browse -t _ipp._tcp 2>/dev/null | grep -q "printer of two"; }
until_ok 10 offered && ok "a service it offers is found" || no "its service is not found"

if [ "${ROS:-1}" = 1 ]; then
  section "ROS 2: nodes find each other"
  in_machine talk bash -c 'source /opt/ros/jazzy/setup.bash; nohup ros2 topic pub /word std_msgs/msg/String "{data: hello}" >/dev/null 2>&1 &'
  heard_it=$(in_machine hear bash -c 'source /opt/ros/jazzy/setup.bash; timeout 25 ros2 topic echo --once /word std_msgs/msg/String' 2>&1 | tr -d '\r')
  echo "$heard_it" | grep -q "data: hello" && ok "one hears the other" || no "one does not hear the other" "$heard_it"
fi
