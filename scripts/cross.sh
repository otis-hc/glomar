#!/usr/bin/env bash
# Every target but aarch64-unknown-linux-gnu, which runs check.sh on hardware
# (its hardware tiers also run here, under QEMU).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
state="$(tree_state)"

# `build` also assembles the asm. Targets without an OS CSPRNG use getrandom's
# `custom` backend.
cross_dir="$(target_dir)/cross"
for target in i686-unknown-linux-gnu armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu \
    loongarch64-unknown-linux-gnu powerpc64le-unknown-linux-gnu sparc64-unknown-linux-gnu \
    wasm32-wasip1 x86_64-pc-windows-msvc aarch64-pc-windows-msvc aarch64-apple-ios; do
    CARGO_TARGET_DIR="$cross_dir" cargo clippy -p glomar --lib --target "$target"
done
# `check`: clippy's missing_const_for_thread_local misfires on Android's emulated TLS.
CARGO_TARGET_DIR="$cross_dir" cargo check -p glomar --lib --target aarch64-linux-android
# Soft-float x86 (UEFI, `x86_64-unknown-none`) and i586 have no SSE2, soft-float
# AArch64 no NEON: software only.
for target in wasm32-unknown-unknown thumbv7em-none-eabihf riscv32imac-unknown-none-elf \
    x86_64-unknown-none x86_64-unknown-uefi i686-unknown-uefi i586-unknown-linux-gnu \
    aarch64-unknown-none-softfloat; do
    CARGO_TARGET_DIR="$cross_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
        cargo clippy -p glomar --lib --no-default-features --features alloc --target "$target"
done
CARGO_TARGET_DIR="$cross_dir" cargo clippy -p glomar --lib --features wasm-js \
    --target wasm32-unknown-unknown
# Each build's whole rlib must be free of panic paths (panic-scan);
# panic-audit's link proves it for the host only (scripts/panic.sh).
panic_scan() {
    gate panic-scan "$(artifact_rlib glomar)" >/dev/null
}
for target in armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu loongarch64-unknown-linux-gnu; do
    CARGO_TARGET_DIR="$cross_dir" cargo build -q -p glomar --lib --profile audit --target "$target" \
        --message-format=json-render-diagnostics | panic_scan
done
for target in thumbv7em-none-eabihf riscv32imac-unknown-none-elf; do
    CARGO_TARGET_DIR="$cross_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
        cargo build -q -p glomar --lib --profile audit --no-default-features --target "$target" \
        --message-format=json-render-diagnostics | panic_scan
done

# 32-bit x86 runs natively (gcc -m32); the targets above only build.
CARGO_TARGET_DIR="$cross_dir" cargo test -p glomar --lib --release --target i686-unknown-linux-gnu

# Big-endian under QEMU.
for arch in s390x powerpc64; do
    big_endian_env "$arch"
    CARGO_TARGET_DIR="$(target_dir)/$arch" cargo clippy -p glomar --all-targets --target "$arch-unknown-linux-gnu"
    CARGO_TARGET_DIR="$(target_dir)/$arch" cargo test -p glomar --lib --release --target "$arch-unknown-linux-gnu"
done

# AArch64's hardware tiers under QEMU, each against the portable code; the
# full gate runs check.sh on Graviton hardware.
aarch64_env
CARGO_TARGET_DIR="$(target_dir)/qemu-aarch64" cargo test -p glomar --lib --release \
    --target aarch64-unknown-linux-gnu

record_pass cross "$state"
echo "cross: ok"
