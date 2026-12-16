VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BINARY  := dist/flaron-linux-amd64
PACKAGE := dist/flaron_$(VERSION)_amd64.deb

.PHONY: all test build package clean

all: test build package

test:
	go test -race ./...

build: $(BINARY)

$(BINARY):
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
		-ldflags "-s -w -X main.Version=$(VERSION)" \
		-o $(BINARY) ./cmd/flaron/

package: $(BINARY)
	VERSION=$(VERSION) nfpm package --packager deb --target dist/

clean:
	rm -rf dist/
