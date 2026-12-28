# SPDX-License-Identifier: Apache-2.0
# Shared by the tests that run against a real virtax cluster. Needs VIRTAX_API
# and VIRTAX_API_KEY, vx and jq, and runs as a user who may use sudo.
set -u
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
run=${RUN:-sw$$}
state=$(mktemp -d)
passed=0
failed=0

ok() { passed=$((passed + 1)); echo "  ok    $1"; }
no() { failed=$((failed + 1)); echo "  FAIL  $1"; [ -z "${2:-}" ] || echo "$2" | sed 's/^/          /'; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1" "wanted: $3
got:    $2"; fi; }
section() { echo; echo "$1"; }

# until SECONDS COMMAND...: tries until it succeeds.
until_ok() { local end=$(($(date +%s%N) + $1 * 1000000000)); shift
  while ! "$@" >/dev/null 2>&1; do [ "$(date +%s%N)" -lt "$end" ] || return 1; sleep 0.1; done; }

sudo samewire status >/dev/null || { echo "samewire does not run on this host"; exit 1; }

image() {
  boot=$(vx disk list --json | jq -r '[.disks[] | select(.name == "samewire-test-python" and .ready)][0].id // empty')
  if [ -z "$boot" ]; then
    boot=$(vx disk from-image docker.io/library/python:3.13-alpine --name samewire-test-python --json | jq -r .id)
    vx disk wait "$boot" >/dev/null 2>&1
  fi
}
network() { vx network create --name "$run-$1" "${@:2}" --json | jq -r .id > "$state/$1.net"; }
net() { cat "$state/$1.net"; }
id() { cat "$state/$1.id"; }
address() { cat "$state/$1.address"; }
# machine NAME NETWORK [OPTIONS...]
machine() {
  local name=$1 on=$2 disk; shift 2
  disk=$(vx disk copy "$boot" --name "$run-$name" --json | jq -r .id)
  vx machine create "$disk" --name "$run-$name" --memory 256M --net "eth0=$(net "$on")" "$@" --wait --json -- \
    python3 -c "$(cat "$here/machine.py")" 2>/dev/null > "$state/$name.json"
  jq -r .id "$state/$name.json" > "$state/$name.id"
  jq -r '.shape.devices[] | select(.kind == "net") | .address' "$state/$name.json" > "$state/$name.address"
  until_ok 20 vx machine exec "$(id "$name")" -- test -e /ready || echo "  $name did not get ready"
}
in_machine() { local name=$1; shift; vx machine exec "$(id "$name")" -- "$@"; }
say() { local name=$1; shift; in_machine "$name" python3 -c "$(cat "$here/say.py")" "$@"; }
heard() { in_machine "$1" sh -c "grep -c '^$2' /heard" 2>/dev/null | tr -d '\r'; }
finish() {
  local ids; ids=$(vx machine list --json | jq -r --arg run "$run-" '.machines[] | select(.name | startswith($run)) | .id')
  for each in $ids; do (vx machine stop "$each" --force --wait >/dev/null 2>&1; vx machine remove "$each" --disks all >/dev/null 2>&1) & done; wait
  for each in $(vx network list --json | jq -r --arg run "$run-" '.networks[] | select(.name | startswith($run)) | .id'); do vx network remove "$each" >/dev/null 2>&1; done
  rm -rf "$state"
  echo; echo "$passed passed, $failed failed"
  [ "$failed" = 0 ]
}
