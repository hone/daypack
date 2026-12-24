.PHONY: fmt fmt-check clippy doc test check dev-check

fmt:
	cargo fmt

fmt-check:
	cargo fmt --check

clippy:
	cargo clippy --locked --all-targets -- -D warnings

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps

test:
	cargo test --locked

check: fmt-check clippy doc test

dev-check: fmt clippy doc test
