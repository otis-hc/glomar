#!/usr/bin/env bash
# Local CI gate. Steps run sequentially to keep the machine responsive.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

# Vendored fiat-crypto code and test vectors are what tools/vendor.sh pinned.
(cd vendor && sha256sum --quiet -c vendor.sha256)
(cd vectors && sha256sum --quiet -c vectors.sha256)

cargo fmt --all --check
cargo clippy --workspace --all-targets --exclude panic-audit --exclude ct-audit
cargo clippy -p panic-audit --profile audit
# Code behind `--cfg tachyon_audit`, in its own target dir to keep the cache.
for features in "" "--features probe"; do
    CARGO_TARGET_DIR="$(target_dir)/ct-audit-clippy" RUSTFLAGS="--cfg tachyon_audit" \
        cargo clippy -p ct-audit -p tachyon-crypto --all-targets $features
done
cargo test --workspace --exclude panic-audit --exclude ct-audit

# Software only (the hardware paths compiled out), and 32-bit x86, which
# shares the SIMD code. The CPU running this picks hardware where it can, so
# the software AES, GHASH and POLYVAL, and s2n-bignum's `_alt` forms (no BMI2
# or ADX), are tested separately.
CARGO_TARGET_DIR="$(target_dir)/soft" RUSTFLAGS="--cfg tachyon_static_dispatch" \
    cargo clippy -p tachyon-crypto --all-targets
CARGO_TARGET_DIR="$(target_dir)/soft" RUSTFLAGS="--cfg tachyon_static_dispatch" \
    cargo test -p tachyon-crypto --lib -- aes:: polyval:: aead:: cipher:: cmac:: key_wrap:: \
    curve25519:: curve448:: weierstrass:: signature:: agreement:: s2n_bignum:: keccak:: digest:: \
    hmac:: hkdf:: sha1:: chacha:: poly1305::
cargo clippy -p tachyon-crypto --lib --target i686-unknown-linux-gnu
# AArch64: built, not just checked, so s2n-bignum's ARM assembly is assembled.
cargo clippy -p tachyon-crypto --lib --target aarch64-linux-android
cargo build -p tachyon-crypto --lib --target aarch64-linux-android

# Panic freedom: links only if no panic path survives optimisation. Codegen
# units change what LLVM can inline, so both extremes are checked.
for units in 1 16; do
    CARGO_PROFILE_AUDIT_CODEGEN_UNITS=$units cargo build -p panic-audit --profile audit
    "$(target_dir)/audit/panic-audit"
done
if cargo build -p panic-audit --profile audit --features probe 2>/dev/null; then
    echo "check: panic audit linked despite a deliberate panic" >&2
    exit 1
fi

echo "check: ok"
