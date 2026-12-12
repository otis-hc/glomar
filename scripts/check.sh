#!/usr/bin/env bash
# Full gate for the host this runs on. Constant time: ct.sh; other targets:
# cross.sh.
#   --quick  the manifests, formatting, the allowlists, clippy, tests and
#            `panic.sh --quick`; scripts/status.sh shows what is stale.
# Tests build with the `checked` profile: optimised, with debug assertions
# and overflow checks.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

quick=false
[[ ${1:-} == --quick ]] && quick=true
state="$(tree_state)"
target="$(target_dir)"

# vendor/ and vectors/ match their manifests exactly.
for d in vendor vectors; do
    (cd "$d" && sha256sum --quiet -c "$d.sha256" \
        && diff <(find . -type f ! -name '*.sha256' | LC_ALL=C sort) \
            <(awk '{print $2}' "$d.sha256" | LC_ALL=C sort))
done

cargo fmt --all --check
# Every unsafe site is reviewed in tools/allow/unsafe.allow, by item. Any
# lint level that lets unsafe code compile counts; a module-wide one would
# hide its blocks.
if rg -U --type rust '#!\[[^\]]*(allow|expect|warn)\([^)]*\bunsafe_code' .; then
    echo "check: unsafe_code relaxed for a whole module" >&2
    exit 1
fi
gate unsafe check tools/allow/unsafe.allow
gate declassify check tools/allow/declassify.allow

cargo clippy --workspace --all-targets --exclude panic-audit --exclude ct-audit --exclude jitter-dump
cargo clippy -p glomar-ssh -p glomar-pgp --all-targets --all-features
cargo clippy -p panic-audit --profile audit
for features in "" "--features probe"; do
    CARGO_TARGET_DIR="$target/ct-audit-clippy" RUSTFLAGS="--cfg glomar_audit" \
        cargo clippy -p ct-audit -p glomar --all-targets $features
done
CARGO_TARGET_DIR="$target/ct-audit-clippy" RUSTFLAGS="--cfg glomar_audit" \
    cargo clippy -p jitter-dump --all-targets
cargo test --workspace --profile checked --exclude panic-audit --exclude ct-audit --exclude jitter-dump

if $quick; then
    scripts/panic.sh --quick
    record_pass check-quick "$state"
    echo "check: quick ok"
    exit
fi
scripts/panic.sh

# The features off by default.
cargo test -p glomar-ssh -p glomar-pgp --profile checked --all-features
# Release with fat LTO, as shipped, with the tests too slow for debug builds;
# the stack-residue test runs only here, as debug assertions keep every move.
cargo test -p glomar --release --lib -- --include-ignored
# Ignored wherever debug assertions are on.
cargo test -p glomar-rustls --test handshake --profile checked -- --ignored
cargo audit -q
cargo audit -q -f fuzz/Cargo.lock
# The workspace's rust-version.
msrv="$(rg -o '^rust-version = "\K[^"]+' -P Cargo.toml)"
CARGO_TARGET_DIR="$target/msrv" cargo "+$msrv" check -q --workspace --lib

# Every lib test on the software tiers (src/platform/cpu.rs).
CARGO_TARGET_DIR="$target/soft" RUSTFLAGS="--cfg glomar_static_dispatch" \
    cargo clippy -p glomar --all-targets
CARGO_TARGET_DIR="$target/soft" RUSTFLAGS="--cfg glomar_static_dispatch" \
    cargo test -p glomar --lib --profile checked
# `SystemRandom`'s other sources (src/rand.rs). `drbg` with `std` and `os`
# without it build as the defaults do.
for rng in ":--no-default-features" "os:" "drbg:--no-default-features"; do
    flags=${rng%%:*} features=${rng#*:}
    CARGO_TARGET_DIR="$target/rng" RUSTFLAGS="${flags:+--cfg glomar_rng=\"$flags\"}" \
        cargo clippy -p glomar --lib --tests $features
    CARGO_TARGET_DIR="$target/rng" RUSTFLAGS="${flags:+--cfg glomar_rng=\"$flags\"}" \
        cargo test -p glomar --lib --profile checked $features -- rand::
done

record_pass check "$state"
record_pass check-quick "$state"
echo "check: ok"
