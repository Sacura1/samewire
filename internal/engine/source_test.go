// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The compiled packet programs are kept in the repository, so that a build
// needs no clang. They have to be those of the sources beside them.
func TestCompiledFromTheseSources(t *testing.T) {
	all := sha256.New()
	for _, name := range []string{"samewire.bpf.c", "standby.h"} {
		source, err := os.ReadFile("../../bpf/" + name)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(source)
	}
	want, err := os.ReadFile("source.sum")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(all.Sum(nil)) != strings.TrimSpace(string(want)) {
		t.Error("the sources have changed since the programs were compiled: run make generate")
	}
}
