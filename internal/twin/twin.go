// SPDX-License-Identifier: Apache-2.0

// Package twin makes a standby the same as its original again without making a
// new one. It asks the two machines' own virtual machine monitors, which know
// how when virtax has the patch in virtax/. Plain virtax does not, and then
// Supported says so.
package twin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

//go:generate protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative vmm.proto peer.proto

// Sockets is where virtax's worker has the sockets of its monitors.
const Sockets = "/run/virtax/vmm"

// largest is the most one message may be: one names all the pieces of memory
// that were written.
const largest = 64 << 20

// ErrPlain says that the machine runs on a virtax without the patch.
var ErrPlain = errors.New("this virtax cannot make a standby the same again in place")

// ErrNone says that no monitor here has the machine.
var ErrNone = errors.New("the machine does not run on this worker")

// Monitor is that of a machine that runs on this worker.
type Monitor struct {
	TwinsClient
	link *grpc.ClientConn
}

// Close lets the monitor go. The machine runs on.
func (m *Monitor) Close() { _ = m.link.Close() }

func dial(socket string) (*grpc.ClientConn, error) {
	return grpc.NewClient("unix:"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(largest), grpc.MaxCallSendMsgSize(largest)),
		grpc.WithInitialWindowSize(8<<20), grpc.WithInitialConnWindowSize(16<<20))
}

// Find looks for the monitor that has a machine.
func Find(ctx context.Context, sockets, id string) (*Monitor, error) {
	all, err := filepath.Glob(filepath.Join(sockets, "*.sock"))
	if err != nil {
		return nil, err
	}
	// A new machine's is the last.
	slices.Sort(all)
	slices.Reverse(all)
	for _, socket := range all {
		link, err := dial(socket)
		if err != nil {
			return nil, err
		}
		// One that has just ended leaves its socket, and one may hang.
		asking, cancel := context.WithTimeout(ctx, time.Second)
		answer, err := NewVmmClient(link).Holding(asking, &HoldingRequest{})
		cancel()
		if err == nil && answer.GetBusy().GetHolding().GetId() == id {
			return &Monitor{NewTwinsClient(link), link}, nil
		}
		_ = link.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("%s: %w", id, ErrNone)
}

// Plain has the error say so when it comes from a virtax without the patch, or
// from its storage server.
func Plain(err error) error {
	if status.Code(err) == codes.Unimplemented {
		return ErrPlain
	}
	return err
}

// Copy hands what is captured on to the one that takes it, whole or not at all.
func Copy(from interface{ Recv() (*Captured, error) }, to grpc.ClientStreamingClient[Captured, Renewed], look func(*Captured)) (*Renewed, error) {
	for {
		is, err := from.Recv()
		if errors.Is(err, io.EOF) {
			return to.CloseAndRecv()
		}
		if err != nil {
			return nil, Plain(err)
		}
		if look != nil {
			look(is)
		}
		if err := to.Send(is); err != nil {
			if errors.Is(err, io.EOF) {
				_, err = to.CloseAndRecv() // which says why
			}
			return nil, err
		}
	}
}

// Name is how a monitor's socket is named in what is logged.
func Name(socket string) string { return strings.TrimSuffix(filepath.Base(socket), ".sock") }
