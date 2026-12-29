#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Puts virtax's monitor and storage server with Samewire's patch in place of the
# ones a worker has, or takes them out again. Run it on every worker, as root.
#
#   virtax/install.sh DIRECTORY   the two programs virtax/build.sh made are there
#   virtax/install.sh --undo      virtax is as it was
#
# The worker itself, the control plane, the kernel module and the packet
# programs stay virtax's own. Machines that run go on, on the monitor they
# started with: one can have its standby updated in place once it was started
# again, stopped and started, or made by a failover.
set -euo pipefail
version=0.1.25
bin=/usr/local/bin kept=/usr/local/lib/samewire/virtax-$version
own=/etc/systemd/system/virtax-storage.service.d/samewire.conf
[ "$(id -u)" = 0 ] || { echo "run this as root"; exit 1; }
put() { install -m 755 "$1" "$2.next"; mv "$2.next" "$2"; }
again() {
  systemctl daemon-reload
  systemctl restart virtax-storage
  systemctl restart virtax-worker
  for _ in $(seq 60); do systemctl is-active -q virtax-storage virtax-worker && return; sleep 0.5; done
  echo "virtax does not start: see journalctl -u virtax-storage -u virtax-worker"; return 1
}
undo() {
  [ -f "$kept/virtax-vmm" ] && put "$kept/virtax-vmm" "$bin/virtax-vmm"
  rm -f "$own"; again; rm -f "$bin/virtax-storage-samewire"
}
if [ "${1:-}" = --undo ]; then
  [ -f "$kept/virtax-vmm" ] || { echo "the patch is not installed here"; exit 1; }
  undo; rm -rf "$kept"; echo "virtax is as it was"; exit
fi
from=${1:?say in which directory the programs are, or --undo}
has=; read -r has < /var/lib/virtax/installed-server-version-worker || true
[ "${has#v}" = "$version" ] || { echo "the patch is for virtax $version, and this worker has ${has:-none}"; exit 1; }
was=$(sed -n 's/^ExecStart=//p' "$(systemctl show virtax-storage -p FragmentPath --value)" | head -n 1)
[[ "$was" = *"$bin/virtax-worker storage"* ]] || { echo "virtax-storage is not started as expected: $was"; exit 1; }
mkdir -p "$kept" "$(dirname "$own")"
[ -f "$kept/virtax-vmm" ] || cp "$bin/virtax-vmm" "$kept/virtax-vmm"
put "$from/virtax-vmm" "$bin/virtax-vmm"
put "$from/virtax-worker" "$bin/virtax-storage-samewire"
printf '[Service]\nExecStart=\nExecStart=%s\n' "${was/$bin\/virtax-worker/$bin/virtax-storage-samewire}" > "$own"
again || { undo; echo "taken back"; exit 1; }
echo "virtax $version here updates standbys in place"
