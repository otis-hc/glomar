#!/usr/bin/env bash
# The hardware implementations under Miri, with their CPU features enabled at
# compile time, so they run even where the CPU lacks them: VAES and
# VPCLMULQDQ on 512- and 256-bit registers, AES-NI, PCLMULQDQ, SHA-NI and the
# SHA512 extension (through tachyon's transcriptions of Intel's pseudocode).
# Each is checked for undefined behaviour and against RustCrypto.
#
# Needs nightly with the miri component. The Miri sysroot build wants about
# 1 GiB of temporary space: point TMPDIR elsewhere if /tmp is small.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

tests=(
    aes::tests polyval:: aead::tests::matches_rustcrypto cipher::tests::matches_rustcrypto
    cmac::tests::matches key_wrap::tests::matches digest::tests::matches_rustcrypto_incrementally
)
configs=(
    "+aes,+pclmulqdq,+ssse3,+sse4.1,+avx2,+vaes,+vpclmulqdq,+avx512f,+avx512bw,+sha,+sha512"
    "+aes,+pclmulqdq,+ssse3,+sse4.1,+avx2,+vaes,+vpclmulqdq"
    "+aes,+pclmulqdq,+ssse3,+sse4.1,+sha"
)
for features in "${configs[@]}"; do
    echo "miri: $features"
    CARGO_TARGET_DIR="$(target_dir)/miri" RUSTFLAGS="-C target-feature=$features" \
        cargo +nightly miri test -q --lib -- "${tests[@]}"
done

echo "miri: ok"
