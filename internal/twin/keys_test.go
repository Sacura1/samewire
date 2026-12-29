// SPDX-License-Identifier: Apache-2.0

package twin

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type peer struct{ UnimplementedPeerServer }

func (peer) Update(context.Context, *UpdateRequest) (*Updated, error) { return &Updated{}, nil }

func TestOnlyWorkersThatKnowEachOtherTalk(t *testing.T) {
	directory := t.TempDir()
	key := func(name string) Key {
		is, err := ReadKey(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		return is
	}
	server, client, stranger := key("server"), key("client"), key("stranger")
	if again := key("client"); again.Name != client.Name || client.Name == stranger.Name {
		t.Fatal("a key is not its own from one start to the next")
	}
	knows := func(names ...string) func(string) bool {
		return func(name string) bool {
			for _, each := range names {
				if each == name {
					return true
				}
			}
			return false
		}
	}
	listens, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serves := server.Server(knows(client.Name))
	RegisterPeerServer(serves, peer{})
	go func() { _ = serves.Serve(listens) }()
	defer serves.Stop()
	ask := func(as Key, of string) codes.Code {
		link, err := as.Dial(listens.Addr().String(), knows(of))
		if err != nil {
			t.Fatal(err)
		}
		defer link.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err = NewPeerClient(link).Update(ctx, &UpdateRequest{})
		return status.Code(err)
	}
	if got := ask(client, server.Name); got != codes.OK {
		t.Errorf("two that know each other: %v", got)
	}
	if got := ask(stranger, server.Name); got != codes.Unavailable {
		t.Errorf("a stranger asks: %v", got)
	}
	if got := ask(client, stranger.Name); got != codes.Unavailable {
		t.Errorf("a stranger answers: %v", got)
	}
}
