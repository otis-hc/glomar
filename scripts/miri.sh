#!/usr/bin/env bash
# The hardware implementations under Miri, with their CPU features enabled at
# compile time, so they run even where the CPU lacks them: VAES and
# VPCLMULQDQ on 512- and 256-bit registers (including the fused CTR, XEX and
# GCM kernels), AES-NI, PCLMULQDQ, SHA-NI (SHA-1 and SHA-256), the SHA512 extension (through
# tachyon's transcriptions of Intel's pseudocode), Keccak on AVX2 and
# AVX-512, SHA-256 and SHA-512 on AVX2, ChaCha20 on SSSE3, AVX2 and AVX-512, and ML-KEM's and ML-DSA's AVX2 kernels. 
# Then the AArch64 ones: the AES, SHA-1, SHA-512 and SHA-3 instructions through tachyon's
# transcriptions of Arm's pseudocode, PMULL, SHA-256 and Advanced SIMD as
# Miri runs them. Each is checked for undefined behaviour and against
# RustCrypto or the portable code.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

tests=(
    aes::tests polyval:: aead::tests::matches_rustcrypto cipher::tests::matches_rustcrypto
    cmac::tests::matches key_wrap::tests::matches digest::tests::matches_rustcrypto_incrementally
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
