BINARY  := gg-ng
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
GOFLAGS := -trimpath
LDFLAGS := -s -w -X github.com/gg-ng/gg-ng/internal/buildinfo.Version=$(VERSION) -X github.com/gg-ng/gg-ng/internal/buildinfo.Commit=$(COMMIT)

.PHONY: all build install test vet fmt clean

all: build

build:
	go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/gg-ng

install: build
	install -m 0755 $(BINARY) $(GOPATH)/bin/ 2>/dev/null || install -m 0755 $(BINARY) /usr/local/bin/

test:
	go test -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -f $(BINARY) dist/
