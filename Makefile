VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GO ?= go
ARCH ?= $(shell $(GO) env GOARCH)
FLAGS = -trimpath -ldflags "-s -w -X main.version=$(VERSION)"
export CGO_ENABLED = 0

build: guest
	GOARCH=$(ARCH) $(GO) build $(FLAGS) -o samewire ./cmd/samewire

guest:
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w" -o internal/guest/guest-x86-64 ./cmd/samewire-guest
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "-s -w" -o internal/guest/guest-arm64 ./cmd/samewire-guest

# Needs clang and libbpf's headers. The result is kept in the repository.
generate:
	$(GO) generate ./internal/engine
	cat bpf/samewire.bpf.c bpf/standby.h | sha256sum | cut -d' ' -f1 > internal/engine/source.sum

test: guest
	$(GO) vet ./...
	$(GO) test ./...

# The packet programs with real TCP, between network namespaces: needs root.
engine-test:
	CGO_ENABLED=0 $(GO) test -c -o engine.test ./internal/engine
	cd internal/engine && sudo ../../engine.test -test.v -test.parallel 8
	CGO_ENABLED=0 $(GO) test -c -o virtax.test ./internal/virtax
	sudo ./virtax.test -test.v

clean:
	rm -f samewire internal/guest/guest-x86-64 internal/guest/guest-arm64

.PHONY: build guest generate test clean engine-test
