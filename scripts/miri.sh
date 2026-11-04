#!/usr/bin/env bash
# x86 and AArch64 hardware tiers under Miri, with their CPU features enabled at
# compile time, checked for UB and against RustCrypto or the portable code.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

tests=(
    aes::tests polyval:: aead::tests::matches_rustcrypto cipher::tests::matches_rustcrypto
    cmac::tests::matches key_wrap::tests::matches digest::tests::matches_rustcrypto_incrementally
    digest::tests::states_have_no_uninit_bytes
    keccak:: digest::parallel:: sha1::tests::tiers_agree sha2::tests::tiers_agree chacha:: poly1305::
    mlkem::tests::avx2_matches_portable mldsa::tests::avx2_matches_portable
)
configs=(
    "+aes,+pclmulqdq,+ssse3,+sse4.1,+avx2,+vaes,+vpclmulqdq,+avx512f,+avx512bw,+sha,+sha512,+bmi1"
    "+aes,+pclmulqdq,+ssse3,+sse4.1,+avx2,+vaes,+vpclmulqdq,+bmi1,+bmi2"
    "+aes,+pclmulqdq,+ssse3,+sse4.1,+sha"
)
for features in "${configs[@]}"; do
    echo "miri: $features"
    CARGO_TARGET_DIR="$(target_dir)/miri" RUSTFLAGS="-C target-feature=$features" \
        cargo +nightly miri test -q --lib -- "${tests[@]}"
done

echo "miri: aarch64 +aes,+sha2,+sha3"
aarch64_env
# RustCrypto's sha2 uses the SHA-512 instructions too, which Miri lacks, so
# there the SHA-2 tiers are checked against the portable code only.
CARGO_TARGET_DIR="$(target_dir)/miri-aarch64" RUSTFLAGS="-C target-feature=+aes,+sha2,+sha3" \
    cargo +nightly miri test -q --lib --target aarch64-unknown-linux-gnu -- \
    "${tests[@]/digest::tests::matches_rustcrypto_incrementally/sha2::tests::tiers_agree}"

echo "miri: ok"
