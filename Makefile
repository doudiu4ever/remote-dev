GO ?= go
ARCHES := amd64 arm64

.PHONY: build test $(ARCHES)
build: $(ARCHES)

$(ARCHES):
	CGO_ENABLED=0 GOOS=linux GOARCH=$@ $(GO) build -trimpath -ldflags="-s -w" -o bin/$@/remote-dev .

test:
	$(GO) mod verify
	$(GO) vet ./...
	$(GO) test -race -count=3 -timeout=90s ./...
