NAME   := vault
TARGET := $(shell rustc -vV | awk '/^host:/ {print $$2}')
PREFIX ?= $(HOME)/.local

# Builds use Forge when it is on PATH (the buildlib forge tool installs it),
# and plain cargo otherwise.
CARGO ?= $(if $(shell command -v forge 2>/dev/null),forge,cargo)

SIGN_ID ?= -
OS := $(shell uname -s)
MUSL_LINK_FLAGS := $(if $(findstring linux-musl,$(TARGET)),-C link-arg=-fuse-ld=mold,)
KACHE_BIN_DIR ?= $(patsubst %/,%,$(dir $(shell command -v kache)))
KACHE_CACHE_DIR ?=
KACHE_DOCKER_ARGS := $(if $(KACHE_BIN_DIR),-v "$(KACHE_BIN_DIR)/kache:/usr/local/bin/kache:ro" -v "$(KACHE_BIN_DIR)/kache-engine:/usr/local/bin/kache-engine:ro" -e RUSTC_WRAPPER=kache) $(if $(KACHE_CACHE_DIR),-v "$(KACHE_CACHE_DIR):/kache" -e KACHE_CACHE_DIR=/kache --tmpfs /kache-runtime -e KACHE_RUNTIME_DIR=/kache-runtime)

test:
	$(CARGO) test

lint-ci:
	docker run --rm --init --platform "$(PLATFORM)" $(KACHE_DOCKER_ARGS) -e CI -e CARGO_BUILD_WARNINGS=deny \
	  -v "$(CURDIR):/vault" -w /vault "$(IMAGE)" cargo check --all-targets --all-features

test-ci:
	docker run --rm --init --security-opt seccomp=unconfined --platform "$(PLATFORM)" $(KACHE_DOCKER_ARGS) -e CI -v "$(CURDIR):/vault" -w /vault "$(IMAGE)" sh -ec '\
		cargo test -- --test-threads=1; \
		output=$$(cargo test --test terminal_cli pinned_rage_interoperates_with_vault_age_files -- --nocapture 2>&1) || { echo "$$output"; exit 1; }; \
		echo "$$output"; \
		case "$$output" in *"rage interoperability assertions executed"*) ;; *) echo "rage interoperability assertions did not execute" >&2; exit 1 ;; esac'

dist-ci: test-ci
	docker run --rm --init --platform "$(PLATFORM)" -e CI -v "$(CURDIR):/vault" -w /vault "$(IMAGE)" sh -ec '\
		make dist "TARGET=$$1"; \
		make verify-dist "TARGET=$$1"; \
		"target/$$1/dist/vault" --help; \
		export VAULT_TEST_RELEASE_BINARY="$$PWD/target/$$1/dist/vault"; \
		output=$$(cargo test --test terminal_cli unix_pty::named_lease_lifecycle_is_fully_headless -- --exact --nocapture 2>&1) || { echo "$$output"; exit 1; }; \
		echo "$$output"; \
		printf "%s\n" "$$output" | grep -F "test result: ok. 1 passed; 0 failed; 0 ignored;" >/dev/null || { echo "release PTY lifecycle did not execute" >&2; exit 1; }' sh "$(RELEASE_TARGET)"

lint:
	CARGO_BUILD_WARNINGS=deny $(CARGO) check --all-targets --all-features

install: dist
	$(if $(filter Darwin,$(OS)),codesign --sign "$(SIGN_ID)" --force --timestamp=none target/$(TARGET)/dist/$(NAME),:)
	mkdir -p $(PREFIX)/bin
	cp target/$(TARGET)/dist/$(NAME) $(PREFIX)/bin/$(NAME)

dist:
	cargo clean -p $(NAME) --profile dist --target $(TARGET)
	RUSTFLAGS="-Zlocation-detail=none -Zshare-generics=y -Zunstable-options -Cpanic=immediate-abort -Cforce-unwind-tables=n -Clink-arg=-Wl,-x $(MUSL_LINK_FLAGS)" \
	cargo build --profile dist \
	  -Z build-std=std \
	  -Z build-std-features= \
	  --target $(TARGET)

verify-dist:
	@test -f "target/$(TARGET)/dist/$(NAME)"
	@if echo "$(TARGET)" | grep -q -- '-linux-musl$$'; then \
		command -v readelf >/dev/null || { echo 'readelf is required for dist verification' >&2; exit 1; }; \
		file "target/$(TARGET)/dist/$(NAME)" | grep -Eq 'static-pie linked|statically linked' || { echo 'dist binary is not statically linked' >&2; exit 1; }; \
		file "target/$(TARGET)/dist/$(NAME)" | grep -q 'stripped' || { echo 'dist binary is not stripped' >&2; exit 1; }; \
		! readelf -l "target/$(TARGET)/dist/$(NAME)" | grep -q INTERP || { echo 'dist binary has a dynamic ELF interpreter' >&2; exit 1; }; \
		! readelf -d "target/$(TARGET)/dist/$(NAME)" | grep -q NEEDED || { echo 'dist binary has dynamic dependencies' >&2; exit 1; }; \
	else \
		echo "Skipping ELF checks for $(TARGET)"; \
	fi

.PHONY: test lint-ci test-ci dist-ci lint install dist verify-dist

.PHONY: clean
clean:
	@if test -L ./target || { test -e ./target && ! test -d ./target; }; then \
	  printf '%s\n' 'make clean: ./target must be a local build directory' >&2; exit 1; \
	fi
	rm -rf -- ./target
