// SPDX-License-Identifier: Apache-2.0

package virtax

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestALateAnswerIsNotWaitedFor(t *testing.T) {
	var asked atomic.Int32
	began := time.Now()
	is, err := soon(t.Context(), func(ctx context.Context) (int, error) {
		at := asked.Add(1)
		if at == 1 {
			<-ctx.Done() // it hangs
			return 0, ctx.Err()
		}
		return int(at), nil
	})
	if is != 2 || err != nil || time.Since(began) > 5*time.Second {
		t.Fatalf("got %d, %v after %v", is, err, time.Since(began))
	}
}

func TestAnErrorIsNotAskedForAgain(t *testing.T) {
	var asked atomic.Int32
	no := errors.New("no")
	if _, err := soon(t.Context(), func(context.Context) (int, error) {
		asked.Add(1)
		return 0, no
	}); !errors.Is(err, no) || asked.Load() != 1 {
		t.Fatalf("got %v after %d", err, asked.Load())
	}
}

func TestNobodyIsAskedForEver(t *testing.T) {
	var asked atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 4*askedAgain)
	defer cancel()
	if _, err := soon(ctx, func(ctx context.Context) (int, error) {
		asked.Add(1)
		<-ctx.Done()
		return 0, ctx.Err()
	}); err == nil || asked.Load() > askedMost {
		t.Fatalf("got %v after %d", err, asked.Load())
	}
}
