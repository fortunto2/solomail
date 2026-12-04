.PHONY: build test check install

build: ## Release binary
	cargo build --release

test: ## Unit and MCP tests
	cargo test

check: ## fmt, clippy -D warnings, tests
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

install: ## Install to ~/.solo/bin/solomail
	cargo install --path . --root $(HOME)/.solo --force
