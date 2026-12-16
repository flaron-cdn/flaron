VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BINARY  := dist/flaron-linux-amd64
PACKAGE := dist/flaron_$(VERSION)_amd64.deb

.PHONY: all ui test build package clean

all: ui test build package

ui:
	@if [ ! -d web/node_modules ]; then cd web && npm ci --no-audit --no-fund; fi
	cd web && npm run build

test: ui
	cd web && npm run check
	go test -race ./...

build: ui $(BINARY)

$(BINARY):
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
		-ldflags "-s -w -X main.Version=$(VERSION)" \
		-o $(BINARY) ./cmd/flaron/

package: $(BINARY)
	VERSION=$(VERSION) nfpm package --packager deb --target dist/

clean:
	rm -rf dist/ internal/admin/dist/ web/.svelte-kit/
