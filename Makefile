GO ?= go
ARCHES := amd64 arm64

.PHONY: build test test-nat $(ARCHES)
build: $(ARCHES)

$(ARCHES):
	CGO_ENABLED=0 GOOS=linux GOARCH=$@ $(GO) build -trimpath -ldflags="-s -w" -o bin/$@/remote-dev .

test:
	$(GO) mod verify
	$(GO) vet ./...
	$(GO) test -race -count=3 -timeout=90s ./...

test-nat:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	CGO_ENABLED=0 $(GO) build -trimpath -o "$$dir/remote-dev" .; \
	bash scripts/test-nat.sh "$$dir/remote-dev"
