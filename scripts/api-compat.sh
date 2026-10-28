#!/usr/bin/env bash
# Drop-in API check against ring and aws-lc-rs at the versions Cargo.lock
# pins for the dev-dependencies: rustdoc JSON (nightly) of all three, then
# tools/api-compat.py. Differences in tools/api-compat.allow are reported
# but pass. Arguments go to api-compat.py (e.g. --extra).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

locked() {
    rg -A1 "^name = \"$1\"$" Cargo.lock | rg -o '^version = "\K[^"]+' -P
}

target="$(target_dir)/api-compat"
refs="$target/refs"
mkdir -p "$refs/src"
# Cargo cannot document dev-dependencies of a package, so the references
# come from a stub crate sharing tachyon's lockfile.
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
cargo +nightly doc -q --no-deps -p tachyon-crypto
cargo +nightly doc -q --no-deps --manifest-path "$refs/Cargo.toml" -p ring -p aws-lc-rs

doc="$target/doc"
exec python3 -I tools/api-compat.py --allow tools/api-compat.allow "$@" \
    "$doc/tachyon_crypto.json" "$doc/ring.json" "$doc/aws_lc_rs.json"
