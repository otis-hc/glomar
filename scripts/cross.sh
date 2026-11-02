#!/usr/bin/env bash
# Every target but aarch64-unknown-linux-gnu, which runs check.sh on hardware.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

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
for target in wasm32-unknown-unknown thumbv7em-none-eabihf riscv32imac-unknown-none-elf; do
    CARGO_TARGET_DIR="$cross_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
        cargo clippy -p glomar --lib --no-default-features --target "$target"
done
CARGO_TARGET_DIR="$cross_dir" cargo clippy -p glomar --lib --features wasm-js \
    --target wasm32-unknown-unknown
for target in armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu loongarch64-unknown-linux-gnu; do
    CARGO_TARGET_DIR="$cross_dir" cargo build -p glomar --lib --release --target "$target"
done
for target in thumbv7em-none-eabihf riscv32imac-unknown-none-elf; do
    CARGO_TARGET_DIR="$cross_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
        cargo build -p glomar --lib --release --no-default-features --target "$target"
done

# Big-endian under QEMU.
for arch in s390x powerpc64; do
    big_endian_env "$arch"
    CARGO_TARGET_DIR="$(target_dir)/$arch" cargo clippy -p glomar --all-targets --target "$arch-unknown-linux-gnu"
    CARGO_TARGET_DIR="$(target_dir)/$arch" cargo test -p glomar --lib --release --target "$arch-unknown-linux-gnu"
done

echo "cross: ok"
