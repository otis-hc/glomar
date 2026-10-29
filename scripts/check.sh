#!/usr/bin/env bash
# Local CI gate. Steps run sequentially to keep the machine responsive.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

# Vendored fiat-crypto code and test vectors are what tools/vendor.sh pinned,
# with no file the manifest does not list.
for d in vendor vectors; do
    (cd "$d" && sha256sum --quiet -c "$d.sha256" \
        && diff <(find . -type f ! -name '*.sha256' | LC_ALL=C sort) \
            <(awk '{print $2}' "$d.sha256" | LC_ALL=C sort))
done

cargo fmt --all --check
cargo clippy --workspace --all-targets --exclude panic-audit --exclude ct-audit --exclude jitter-dump
cargo clippy -p panic-audit --profile audit
# Code behind `--cfg tachyon_audit`, in its own target dir to keep the cache.
for features in "" "--features probe"; do
    CARGO_TARGET_DIR="$(target_dir)/ct-audit-clippy" RUSTFLAGS="--cfg tachyon_audit" \
        cargo clippy -p ct-audit -p tachyon-crypto --all-targets $features
done
CARGO_TARGET_DIR="$(target_dir)/ct-audit-clippy" RUSTFLAGS="--cfg tachyon_audit" \
    cargo clippy -p jitter-dump --all-targets
cargo test --workspace --exclude panic-audit --exclude ct-audit --exclude jitter-dump

# Software only (the hardware paths compiled out), and 32-bit x86, which
# shares the SIMD code. The CPU running this picks hardware where it can, so
# the software AES, GHASH and POLYVAL, and s2n-bignum's `_alt` forms (no BMI2
# or ADX), are tested separately: every module with a `family!` tier in
# src/platform/cpu.rs, and those built on them.
CARGO_TARGET_DIR="$(target_dir)/soft" RUSTFLAGS="--cfg tachyon_static_dispatch" \
    cargo clippy -p tachyon-crypto --all-targets
CARGO_TARGET_DIR="$(target_dir)/soft" RUSTFLAGS="--cfg tachyon_static_dispatch" \
    cargo test -p tachyon-crypto --lib -- aes:: polyval:: aead:: cipher:: cmac:: key_wrap:: \
    curve25519:: curve448:: weierstrass:: signature:: agreement:: s2n_bignum:: keccak:: digest:: \
    hmac:: hkdf:: sha1:: sha2:: chacha:: poly1305:: mlkem:: kem::
cargo clippy -p tachyon-crypto --lib --target i686-unknown-linux-gnu
# `SystemRandom`'s other sources (src/rand.rs): without `std`, and each
# `tachyon_rng` override with and without it.
rng_dir="$(target_dir)/rng"
for rng in "" os drbg; do
    for features in "" --no-default-features; do
        [[ -z "$rng$features" ]] && continue
        CARGO_TARGET_DIR="$rng_dir" RUSTFLAGS="${rng:+--cfg tachyon_rng=\"$rng\"}" \
            cargo clippy -p tachyon-crypto --all-targets $features
        CARGO_TARGET_DIR="$rng_dir" RUSTFLAGS="${rng:+--cfg tachyon_rng=\"$rng\"}" \
            cargo test -p tachyon-crypto --lib $features -- rand::
    done
done
# Every other target compiles: those with stable inline asm keep the asm
# barriers, the rest fall back to volatile accesses (SECURITY.md). The
# 32-bit Arm and RISC-V, RISC-V 64 and LoongArch builds assemble the asm.
# Targets without an OS CSPRNG leave `getrandom` to the application; its
# `custom` backend stands in here. They have no `std` either.
cross_dir="$(target_dir)/cross"
for target in armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu \
    loongarch64-unknown-linux-gnu powerpc64le-unknown-linux-gnu sparc64-unknown-linux-gnu \
    wasm32-wasip1 x86_64-pc-windows-msvc aarch64-pc-windows-msvc aarch64-apple-ios; do
    CARGO_TARGET_DIR="$cross_dir" cargo clippy -p tachyon-crypto --lib --target "$target"
done
for target in wasm32-unknown-unknown thumbv7em-none-eabihf riscv32imac-unknown-none-elf; do
    CARGO_TARGET_DIR="$cross_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
        cargo clippy -p tachyon-crypto --lib --no-default-features --target "$target"
done
# Web Crypto (`wasm-js`).
CARGO_TARGET_DIR="$cross_dir" cargo clippy -p tachyon-crypto --lib --features wasm-js \
    --target wasm32-unknown-unknown
for target in armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu loongarch64-unknown-linux-gnu; do
    CARGO_TARGET_DIR="$cross_dir" cargo build -p tachyon-crypto --lib --release --target "$target"
done
for target in thumbv7em-none-eabihf riscv32imac-unknown-none-elf; do
    CARGO_TARGET_DIR="$cross_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
        cargo build -p tachyon-crypto --lib --release --no-default-features --target "$target"
done
# Big-endian under QEMU: s390x with the asm barriers, PowerPC without.
for arch in s390x powerpc64; do
    big_endian_env "$arch"
    CARGO_TARGET_DIR="$(target_dir)/$arch" cargo clippy -p tachyon-crypto --all-targets --target "$arch-unknown-linux-gnu"
    CARGO_TARGET_DIR="$(target_dir)/$arch" cargo test -p tachyon-crypto --lib --release --target "$arch-unknown-linux-gnu"
done
# AArch64: built, not just checked, so s2n-bignum's ARM assembly is assembled.
cargo clippy -p tachyon-crypto --lib --target aarch64-linux-android
cargo build -p tachyon-crypto --lib --target aarch64-linux-android
# AArch64 Linux under QEMU: every Arm tier (`max`), a CPU without SHA-3 and
# SHA-512 (Cortex-A53), and software only.
aarch64_env
aarch64_dir="$(target_dir)/aarch64"
CARGO_TARGET_DIR="$aarch64_dir" cargo clippy -p tachyon-crypto --all-targets --target aarch64-unknown-linux-gnu
for cpu in max cortex-a53; do
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$(aarch64_runner "$cpu")" CARGO_TARGET_DIR="$aarch64_dir" \
        cargo test -p tachyon-crypto --lib --release --target aarch64-unknown-linux-gnu
done
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$(aarch64_runner max)" CARGO_TARGET_DIR="$aarch64_dir-soft" \
    RUSTFLAGS="--cfg tachyon_static_dispatch" \
    cargo test -p tachyon-crypto --lib --release --target aarch64-unknown-linux-gnu

# Panic freedom: links only if no panic path survives optimisation. Codegen
# units change what LLVM can inline, so both extremes are checked, and so are
# the builds that compile other code: software only, the AVX2 tiers as the
# floor, and opt-level s, which inlines less. Each has its own target dir.
# Every public function must be called there; by name, so one call covers
# every type's function of that name.
uncovered=()
while read -r name; do
    rg -qw "$name" tools/panic-audit/src/main.rs || uncovered+=("$name")
done < <(rg -o --no-filename '^\s*pub (const )?(unsafe )?fn (\w+)' -r '$3' src \
    -g '!**/tests.rs' -g '!src/audit.rs' -g '!src/platform/valgrind.rs' -g '!src/fuzzing.rs' -g '!src/test_vectors.rs' | sort -u)
if ((${#uncovered[@]})); then
    echo "check: tools/panic-audit never calls: ${uncovered[*]}" >&2
    exit 1
fi
audit_configs=(
    "default 1 3"
    "default 16 3"
    "soft 1 3 --cfg tachyon_static_dispatch"
    "x86-64-v3 1 3 -C target-cpu=x86-64-v3"
    "size 1 s"
)
for config in "${audit_configs[@]}"; do
    read -r name units opt flags <<<"$config"
    dir="$(target_dir)/panic-audit-$name"
    CARGO_TARGET_DIR="$dir" CARGO_PROFILE_AUDIT_CODEGEN_UNITS=$units \
        CARGO_PROFILE_AUDIT_OPT_LEVEL=$opt RUSTFLAGS="$flags" \
        cargo build -p panic-audit --profile audit
    "$dir/audit/panic-audit"
done
# AArch64, without an NDK: libc is stubbed by empty archives, so the link,
# rooted at `main`, fails on libc's symbols; a surviving panic path adds the
# sentinel. `memcpy` shows the link reached live code at all.
stubs="$(mktemp -d)"
trap 'rm -rf "$stubs"' EXIT
for lib in c m dl; do printf '!<arch>\n' >"$stubs/lib$lib.a"; done
lld="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | rg -o 'host: (\S+)' -r '$1')/bin/rust-lld"
aarch64_audit() {
    CARGO_TARGET_DIR="$(target_dir)/panic-audit-aarch64" \
        RUSTFLAGS="-C linker=$lld -C linker-flavor=ld.lld -C link-arg=--entry=main -C link-arg=--error-limit=0 -L $stubs" \
        cargo build -p panic-audit --profile audit --target aarch64-linux-android "$@" 2>&1 || true
}
link="$(aarch64_audit)"
if ! rg -q 'undefined symbol: memcpy' <<<"$link" || rg -q 'tachyon_panic_path_reachable' <<<"$link"; then
    echo "check: AArch64 panic audit did not link cleanly" >&2
    exit 1
fi
if ! rg -q 'undefined symbol: tachyon_panic_path_reachable' <<<"$(aarch64_audit --features probe)"; then
    echo "check: AArch64 panic audit missed a deliberate panic" >&2
    exit 1
fi
# It must fail at the link, on the sentinel, not for any other reason.
if probe="$(cargo build -p panic-audit --profile audit --features probe 2>&1)" \
    || ! rg -q 'undefined (symbol|reference to).*tachyon_panic_path_reachable' <<<"$probe"; then
    echo "check: panic audit did not reject a deliberate panic at the link" >&2
    exit 1
fi

echo "check: ok"
