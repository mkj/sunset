#!/bin/bash

set -v
set -e

export CARGO_TARGET_DIR="$PWD/target/ci"

# Set OFFLINE=1 to avoid rustup. cargo might still run offline.

if ! grep -sq '^name = "sunset"' Cargo.toml; then
    echo "Run ci.sh from the toplevel sunset directory"
    exit 2
fi

mkdir -p ci_out
OUT="$(realpath ci_out)"

export RUSTDOCFLAGS='-D warnings'
# CARGO_BUILD_WARNINGS was added in rust 1.97, older
# versions will miss out.
export CARGO_BUILD_WARNINGS=deny

# dependencies
which cargo-bloat > /dev/null || cargo install cargo-bloat
if [ -z "$OFFLINE" ]; then
    (
    cd demo/picow
    rustup target add thumbv6m-none-eabi
    )
    rustup component add rustfmt
fi

cargo --version

cargo fmt --check

# only test lib since some examples are broken
cargo test --lib
cargo test --lib --all-features
# build non-testing, will be no_std
cargo build
cargo doc --all-features
cargo test --doc

(
cd stdasync
# only test lib since some examples are broken
cargo test --lib
# test backtrace feature too
cargo build --example sunsetc --features sunset/backtrace
# with/without release to test debug_assertions
cargo build --release --example sunsetc
cargo clippy --all-targets
)

(
cd async
cargo test
# client and server sessions over tokio
cargo test --features std,tokio
cargo test --doc
cargo doc --all-features
)

(
cd sftp
cargo test
cargo test --doc
cargo doc --all-features
cargo clippy
)

(
cd demo/std
cargo build
cargo clippy
)

(
cd demo/common
cargo test
)

(
cd demo/picow
cargo build --release
cargo bloat --release -n 100 | tee "$OUT/picow-bloat.txt"
cargo bloat --release --crates | tee "$OUT/picow-bloat-crates.txt"
cargo build --release --no-default-features --features w5500
cargo build --release --features romfw
cargo clippy
)
size target/thumbv6m-none-eabi/release/sunset-demo-picow | tee "$OUT/picow-size.txt"

(
cd demo/sftp/std
cargo build
cargo test
)

(
cd fuzz
cargo check --features nofuzz --profile fuzz
)

# other checks
echo success
