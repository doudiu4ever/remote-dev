#!/bin/sh
set -eu
# The checker runs here even when the caller targets another platform.
go=${GO:-go}
host_os=$("$go" env GOHOSTOS)
host_arch=$("$go" env GOHOSTARCH)
GOOS=$host_os GOARCH=$host_arch exec "$go" run ./scripts/check-version.go "$@"
