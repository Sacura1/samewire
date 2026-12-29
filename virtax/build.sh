#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Builds virtax's monitor and storage server with Samewire's patch, from
# virtax's own source. Takes a few minutes, 4 GB of memory and 10 GB of disk.
#
#   virtax/build.sh [DIRECTORY]   leaves virtax-vmm and virtax-worker there; virtax/built unless given
set -euo pipefail
version=0.1.25
here=$(cd "$(dirname "$0")" && pwd)
to=${1:-$here/built}; source=$here/source
[ -d "$source" ] || git clone -q --depth 1 --branch "v$version" https://github.com/boxd-sh/virtax "$source"
cd "$source"
git checkout -q -f "v$version"; git clean -fdq worker
git apply "$here/twins.patch"
command -v cargo > /dev/null || { echo "virtax is written in Rust: its ./setup installs all that is needed to build it"; exit 1; }
CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build --release --locked --package virtax-vmm --package virtax-worker
mkdir -p "$to"
for each in virtax-vmm virtax-worker; do strip -o "$to/$each" "target/release/$each"; done
echo "built: $to"
