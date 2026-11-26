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
# Every unsafe site is reviewed in tools/allow/unsafe.allow. Any lint level
# that lets unsafe code compile counts; a module-wide one would hide its
# blocks, and so would one item-level allow over several, so each file's
# `unsafe` blocks, fns, impls and attributes must number its allows.
unsafe_lint='(allow|expect|warn)\([^)]*\bunsafe_code'
unsafe_token='^\s*([^/\s].*)?\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b|\()'
if rg -U --type rust "#!\[[^\]]*$unsafe_lint" .; then
    echo "check: unsafe_code relaxed for a whole module" >&2
    exit 1
fi
reviewed_unsafe="$(rg -v '^(#|$)' tools/allow/unsafe.allow | awk '{print $1 ":" $2}' | LC_ALL=C sort)"
for pattern in "$unsafe_lint" "$unsafe_token"; do
    if ! diff <(rg --count-matches -U --type rust "$pattern" . | sed 's|^\./||' | LC_ALL=C sort) \
        <(printf '%s\n' "$reviewed_unsafe"); then
        echo "check: unsafe sites differ from tools/allow/unsafe.allow ($pattern)" >&2
        exit 1
    fi
done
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
# The wipes, for every input (src/platform/zeroize.rs); dispatch and the SIMD
# moves are cpu-dispatch's, proven there. Every harness in src must verify.
kani_harnesses="$(rg --count-matches '#\[kani::proof\]' src | awk -F: '{n += $2} END {print n + 0}')"
kani="$(cargo kani -p glomar --lib -j "$(parallel_jobs 1500)" --output-format terse 2>&1)" || {
    printf '%s\n' "$kani" | tail -40 >&2
    exit 1
}
verified="$(rg -o 'Complete - \K\d+(?= successfully verified harnesses)' -P <<<"$kani")"
if ((${verified:-0} != kani_harnesses)); then
    echo "check: Kani verified ${verified:-0} harnesses; src has $kani_harnesses" >&2
    exit 1
fi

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
