#!/usr/bin/env bash
# Drop-in API check against the locked ring and aws-lc-rs (nightly rustdoc JSON).
# Arguments go to tools/api-compat.py.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

locked() {
    rg -A1 "^name = \"$1\"$" Cargo.lock | rg -o '^version = "\K[^"]+' -P
}

target="$(target_dir)/api-compat"
refs="$target/refs"
mkdir -p "$refs/src"
# Cargo cannot document dev-dependencies, so a stub crate depends on them.
cat >"$refs/Cargo.toml" <<TOML
[package]
name = "api-compat-refs"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
ring = "=$(locked ring)"
aws-lc-rs = "=$(locked aws-lc-rs)"

[workspace]
TOML
: >"$refs/src/lib.rs"
cp Cargo.lock "$refs/Cargo.lock"

export RUSTDOCFLAGS="-Z unstable-options --output-format json"
export CARGO_TARGET_DIR="$target"
cargo +nightly doc -q --no-deps -p glomar
cargo +nightly doc -q --no-deps --manifest-path "$refs/Cargo.toml" -p ring -p aws-lc-rs

doc="$target/doc"
exec python3 -I tools/api-compat.py --allow tools/api-compat.allow "$@" \
    "$doc/glomar.json" "$doc/ring.json" "$doc/aws_lc_rs.json"
