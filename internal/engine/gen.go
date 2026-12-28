// SPDX-License-Identifier: Apache-2.0

package engine

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target amd64,arm64 -type lan -type allow_key -type allowed -type moving_key -type holder -type group_key -type port -type counts -type engine_settings -type event -type pair -type flow_key -type flow -type skew -type tail bpf ../../bpf/samewire.bpf.c -- -O2 -g -Wall -Werror
