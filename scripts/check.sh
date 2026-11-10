#!/usr/bin/env bash
# Full gate for the host this runs on. Other targets: cross.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

# vendor/ and vectors/ match their manifests exactly.
for d in vendor vectors; do
    (cd "$d" && sha256sum --quiet -c "$d.sha256" \
        && diff <(find . -type f ! -name '*.sha256' | LC_ALL=C sort) \
            <(awk '{print $2}' "$d.sha256" | LC_ALL=C sort))
done

cargo fmt --all --check
cargo clippy --workspace --all-targets --exclude panic-audit --exclude ct-audit --exclude jitter-dump
cargo clippy -p panic-audit --profile audit
for features in "" "--features probe"; do
    CARGO_TARGET_DIR="$(target_dir)/ct-audit-clippy" RUSTFLAGS="--cfg glomar_audit" \
        cargo clippy -p ct-audit -p glomar --all-targets $features
done
CARGO_TARGET_DIR="$(target_dir)/ct-audit-clippy" RUSTFLAGS="--cfg glomar_audit" \
    cargo clippy -p jitter-dump --all-targets
cargo test --workspace --exclude panic-audit --exclude ct-audit --exclude jitter-dump
# Compiled out in debug builds, which keep every move.
cargo test -p glomar --release --lib -- platform::stack::

# Software tiers: every module with a tier in src/platform/cpu/mod.rs, and
# those built on them.
CARGO_TARGET_DIR="$(target_dir)/soft" RUSTFLAGS="--cfg glomar_static_dispatch" \
    cargo clippy -p glomar --all-targets
CARGO_TARGET_DIR="$(target_dir)/soft" RUSTFLAGS="--cfg glomar_static_dispatch" \
    cargo test -p glomar --lib -- aes:: polyval:: aead:: cipher:: cmac:: key_wrap:: \
    curve25519:: curve448:: weierstrass:: signature:: agreement:: keccak:: digest:: \
    hmac:: hkdf:: sha1:: sha2:: chacha:: poly1305:: mlkem:: ntruprime:: kem::
# `SystemRandom`'s other sources (src/rand.rs).
rng_dir="$(target_dir)/rng"
for rng in "" os drbg; do
    for features in "" --no-default-features; do
        [[ -z "$rng$features" ]] && continue
        CARGO_TARGET_DIR="$rng_dir" RUSTFLAGS="${rng:+--cfg glomar_rng=\"$rng\"}" \
            cargo clippy -p glomar --all-targets $features
        CARGO_TARGET_DIR="$rng_dir" RUSTFLAGS="${rng:+--cfg glomar_rng=\"$rng\"}" \
            cargo test -p glomar --lib $features -- rand::
    done
done

# Panic freedom: links only if no panic path survives optimisation, with
# overflow checks on and off. Every public function and trait-impl method must
# be called there: tools/panic-coverage.py matches rustdoc's list (nightly
# JSON) against the symbols of panic-audit built at opt-level 0.
coverage_dir="$(target_dir)/panic-coverage"
RUSTDOCFLAGS="-Z unstable-options --output-format json" CARGO_TARGET_DIR="$coverage_dir" \
    cargo +nightly doc -q --no-deps -p glomar
CARGO_TARGET_DIR="$coverage_dir" RUSTFLAGS="-C symbol-mangling-version=v0" \
    cargo rustc -q -p panic-audit --profile audit -- -C opt-level=0 \
    --emit="obj=$coverage_dir/panic-audit.o" -C link-arg=-Wl,--unresolved-symbols=ignore-all
python3 -I tools/panic-coverage.py "$coverage_dir/doc/glomar.json" "$coverage_dir/panic-audit.o"
audit_configs=(
    "default 1 3"
    "default 16 3"
    "soft 1 3 --cfg glomar_static_dispatch"
    "size 1 s"
)
if [[ "$(uname -m)" == x86_64 ]]; then
    audit_configs+=("x86-64-v3 1 3 -C target-cpu=x86-64-v3")
fi
for overflow in off on; do
    for config in "${audit_configs[@]}"; do
        read -r name units opt flags <<<"$config"
        dir="$(target_dir)/panic-audit-$name"
        [[ $overflow == on ]] && dir+=-overflow-checks
        CARGO_TARGET_DIR="$dir" CARGO_PROFILE_AUDIT_CODEGEN_UNITS=$units \
            CARGO_PROFILE_AUDIT_OPT_LEVEL=$opt RUSTFLAGS="$flags -C overflow-checks=$overflow" \
            cargo build -p panic-audit --profile audit
        "$dir/audit/panic-audit"
    done
done
# Must fail at the link, on the sentinel.
if probe="$(cargo build -p panic-audit --profile audit --features probe 2>&1)" \
    || ! rg -q 'undefined (symbol|reference to).*glomar_panic_path_reachable' <<<"$probe"; then
    echo "check: panic audit did not reject a deliberate panic at the link" >&2
    exit 1
fi

echo "check: ok"
