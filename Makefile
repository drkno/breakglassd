.PHONY: test client daemon-musl clean

test:
	cargo test --locked --workspace

# Build native operator CLI (macOS or Linux)
client:
	cargo build --locked --release -p breakglass
	@echo "Built: target/release/breakglass"

# Build 100% static Linux x86_64 musl daemon (requires musl target + rust-lld or musl linker)
daemon-musl:
	RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld" \
		cargo build --locked --release --target x86_64-unknown-linux-musl -p breakglassd
	@echo "Built: target/x86_64-unknown-linux-musl/release/breakglassd"

clean:
	cargo clean
