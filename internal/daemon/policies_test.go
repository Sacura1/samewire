// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Sacura1/samewire/internal/policy"
	"github.com/Sacura1/samewire/internal/virtax"
)

// Virtax is asked by several at a time. An answer that is held up is older than
// one to a later question that came before it, and is not to be believed.
func TestALateAnswerIsNotFollowed(t *testing.T) {
	directory := t.TempDir()
	vx := filepath.Join(directory, "vx")
	script := `#!/bin/sh
cd "` + directory + `"
if mkdir first 2>/dev/null; then
  limit=1
  while [ ! -e go ]; do sleep 0.02; done
else
  limit=2
fi
echo '{"networks":[{"id":"net_1","name":"a","labels":{"samewire.limit":"'$limit'"}}]}'
`
	if err := os.WriteFile(vx, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{settings: Settings{API: virtax.API{Path: vx}, DefaultOn: true}, problems: map[string]string{}, log: slog.New(slog.DiscardHandler)}
	first := make(chan error)
	go func() { first <- d.readPolicies(context.Background()) }()
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(directory, "first")); err == nil {
			break
		} else if time.Now().After(until) {
			t.Fatal("the first question was not asked")
		}
	}
	if err := d.readPolicies(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if rate := d.policies[virtax.Number("net_1")].Rate; rate != 2 {
		t.Errorf("follows the label from before, %d, and not the one of now (%s)", rate, policy.Limit)
	}
}
