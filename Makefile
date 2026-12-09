# Build Scripts

## Build All
build-all:
	cargo build --release --workspace --exclude desktop-agent-ui

## Build Individual Components
build-agent:
	cargo build --release -p desktop-agent-be

build-proxy-entry:
	cargo build --release -p proxy-entry

build-desktop-ui:
	cargo build --release -p desktop-agent-ui

## Run Components
run-agent:
	cargo run --release -p desktop-agent-be --bin desktop-agent -- --config config/agent.toml

run-proxy-entry:
	cargo run --release -p proxy-entry -- --config config/proxy-entry.toml

## Development
dev-agent:
	RUST_LOG=debug cargo run -p desktop-agent-be --bin desktop-agent -- --config config/agent.toml

run-desktop-ui:
	cargo run -p desktop-agent-ui

dev-proxy-entry:
	RUST_LOG=debug cargo run -p proxy-entry -- --config config/proxy-entry.toml

## Testing
test:
	cargo test --workspace --exclude desktop-agent-ui

test-desktop:
	cargo test -p desktop-agent-ui --locked

test-integration:
	./run-tests.sh integration

test-performance:
	./run-tests.sh performance

test-all:
	./run-tests.sh all

mock-target:
	./run-tests.sh mock-target

## Code Quality
fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --exclude desktop-agent-ui -- -D warnings

check:
	cargo check --workspace --exclude desktop-agent-ui

## Clean
clean:
	cargo clean
	rm -rf keys/*.pem

## Setup
setup:
	mkdir -p config keys
	test -f config/agent.toml
	test -f config/proxy-entry.toml

.PHONY: build-all build-agent build-proxy-entry build-desktop-ui run-agent run-proxy-entry run-desktop-ui dev-agent dev-proxy-entry test test-desktop fmt clippy check clean setup
