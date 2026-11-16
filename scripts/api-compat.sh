#!/usr/bin/env bash
# Drop-in API checks (nightly rustdoc JSON): glomar against the locked ring and
# aws-lc-rs, glomar-ssh against russh, glomar-pgp against rPGP. Arguments go to
# tools/api-compat.py.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
state="$(tree_state)"

# The russh and rPGP releases glomar-ssh and glomar-pgp mirror.
russh=0.65.1
pgp=0.21.1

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
# `legacy-des` adds the DES items glomar mirrors.
aws-lc-rs = { version = "=$(locked aws-lc-rs)", features = ["legacy-des"] }
russh = "=$russh"

[workspace]
TOML
: >"$refs/src/lib.rs"
cp Cargo.lock "$refs/Cargo.lock"

# rPGP's ml-kem 0.2 needs kem 0.3.0-pre.0, which `^0.3.0-pre.0` would let
# resolve to russh's kem 0.3.0 (another API): one lockfile cannot hold both.
pgp_refs="$target/refs-pgp"
mkdir -p "$pgp_refs/src"
cat >"$pgp_refs/Cargo.toml" <<TOML
[package]
name = "api-compat-refs-pgp"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
pgp = { version = "=$pgp", features = ["pqc", "draft-wussler-openpgp-forwarding"] }

[workspace]
TOML
: >"$pgp_refs/src/lib.rs"
cargo update -q --manifest-path "$pgp_refs/Cargo.toml" -p kem --precise 0.3.0-pre.0

export RUSTDOCFLAGS="-Z unstable-options --output-format json"
export CARGO_TARGET_DIR="$target"
cargo +nightly doc -q --no-deps -p glomar
cargo +nightly doc -q --no-deps -p glomar-ssh --all-features
cargo +nightly doc -q --no-deps -p glomar-pgp --all-features
cargo +nightly doc -q --no-deps --manifest-path "$refs/Cargo.toml" -p ring -p aws-lc-rs -p russh
cargo +nightly doc -q --no-deps --manifest-path "$pgp_refs/Cargo.toml" -p pgp

doc="$target/doc"
status=0
python3 -I tools/api-compat.py --allow tools/api-compat.allow "$@" \
    "$doc/glomar.json" "$doc/ring.json" "$doc/aws_lc_rs.json" || status=1
python3 -I tools/api-compat.py --allow tools/api-compat-ssh.allow "$@" \
    "$doc/glomar_ssh.json" "$doc/russh.json" || status=1
python3 -I tools/api-compat.py --allow tools/api-compat-pgp.allow "$@" \
    "$doc/glomar_pgp.json" "$doc/pgp.json" || status=1
# Only a run with the default checks counts as a pass.
((status == 0 && $# == 0)) && record_pass api-compat "$state"
exit "$status"
