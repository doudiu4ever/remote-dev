GO ?= go
ARCHES := amd64 arm64
ifneq ($(value ARCHES),amd64 arm64)
$(error ARCHES is fixed for releases; use make amd64 or make arm64 for a single target)
endif
# The environment preserves leading whitespace that Make removes from VERSION=.
ifneq ($(origin REMOTE_DEV_VERSION),undefined)
VERSION := $(value REMOTE_DEV_VERSION)
else
VERSION := $(shell sed -n 's/^var version = "\(.*\)"/\1/p' routing.go)
endif
# A command-line VERSION= takes precedence. Preserve literal dollar signs.
override VERSION := $(value VERSION)
export VERSION
# Keep the label intact in the program and manifest, but in one filename component.
export PACKAGE_VERSION := $(subst /,%2F,$(subst %,%25,$(VERSION)))
OUT ?= bin
export OUT
unexport CDPATH

.PHONY: build package test test-nat check-version check-outputs $(ARCHES)
build: $(ARCHES)
	printf '%s\n' "$$VERSION" > "$$OUT/VERSION"
	cd -P -- "$$OUT/." && sha256sum amd64/remote-dev arm64/remote-dev > checksums.sha256

check-version:
	@sh scripts/check-version.sh >/dev/null

# Both parallel compilers must wait for the entire release preflight.
# Standalone architecture targets write only the selected executables.
ifneq ($(filter build package,$(or $(MAKECMDGOALS),build)),)
override release_files := $(addsuffix /remote-dev,$(ARCHES)) VERSION checksums.sha256
else
override release_files := $(addsuffix /remote-dev,$(filter $(ARCHES),$(MAKECMDGOALS)))
endif

# Create missing path components before testing files behind a possible "..".
check-outputs:
	@test -n "$$OUT" || { echo "OUT must be a nonempty directory path" >&2; exit 1; }
	@if [ ! -d "$$OUT" ]; then \
		sh scripts/check-version.sh >/dev/null && mkdir -p -- "$$OUT"; \
	fi
	@# A dangling alias can start resolving once the other compiler creates its directory.
	@for arch in $(ARCHES); do \
		if [ -L "$$OUT/$$arch" ] && [ ! -d "$$OUT/$$arch" ]; then \
			echo "invalid architecture directories: $$OUT/$$arch" >&2; exit 1; \
		fi; \
	done
	@if [ "$$OUT/amd64" -ef "$$OUT/arm64" ]; then \
		echo "architecture directories must be distinct" >&2; exit 1; \
	fi
	@for file in $(release_files); do \
		path="$$OUT/$$file"; \
		if [ -L "$$path" ] || { [ -e "$$path" ] && [ ! -f "$$path" ]; }; then \
			echo "invalid release output $$path" >&2; exit 1; \
		fi; \
		case "$$file" in VERSION|checksums.sha256) \
			if [ -f "$$path" ] && [ "$$(stat -c %h -- "$$path")" != 1 ]; then \
				echo "invalid release output $$path: expected unshared metadata" >&2; exit 1; \
			fi;; \
		esac; \
	done

$(ARCHES): check-outputs
	@assignment=$$(sh scripts/check-version.sh) && \
	CGO_ENABLED=0 GOOS=linux GOARCH=$@ $(GO) build -trimpath -ldflags="-s -w -X $$assignment" -o "$$OUT/$@/remote-dev" .

package: build
	bash scripts/package.sh "$$OUT" "dist/remote-dev-v$$PACKAGE_VERSION-linux.bin"

# Give each pass its own package timeout. Keep the Worker's individual
# operation deadlines and disable Go's test result cache on every pass.
test:
	$(GO) mod verify
	$(GO) vet ./...
	@set -e; for pass in 1 2 3; do \
		printf 'Race test pass %s/3\n' "$$pass"; \
		$(GO) test -race -count=1 -timeout=4m ./...; \
	done

test-nat:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	CGO_ENABLED=0 $(GO) build -trimpath -o "$$dir/remote-dev" .; \
	bash scripts/test-nat.sh "$$dir/remote-dev"
