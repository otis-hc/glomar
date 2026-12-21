#!/usr/bin/env bash
# WebAssembly: lints every wasm target and runs the core tests on
# wasm32-wasip1 under Node's WASI. `NODE` names the binary: Node 26 or
# later, as Node 20.19's V8 (11.3) crashes in its GC about one run in three.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh
state="$(tree_state)"

wasm_dir="$(target_dir)/wasm"
node="${NODE:-node}"
if (($("$node" -p 'process.versions.node.split(".")[0]') < 26)); then
    echo "wasm: $("$node" --version) is too old; set NODE to Node 26 or later" >&2
    exit 1
fi
export CARGO_TARGET_WASM32_WASIP1_RUNNER="$node --no-warnings scripts/wasi-run.mjs"

for target in wasm32-wasip1 wasm32-wasip2; do
    CARGO_TARGET_DIR="$wasm_dir" cargo clippy -p glomar --lib --tests --target "$target"
done
CARGO_TARGET_DIR="$wasm_dir" cargo clippy -p glomar --lib --tests --features wasm-simd \
    --target wasm32-wasip1
CARGO_TARGET_DIR="$wasm_dir" cargo clippy -p glomar --lib --features wasm-js \
    --target wasm32-unknown-unknown
CARGO_TARGET_DIR="$wasm_dir-custom" RUSTFLAGS='--cfg getrandom_backend="custom"' \
    cargo clippy -p glomar --lib --no-default-features --features alloc --target wasm32v1-none

# Scalar, then with the SIMD128 tiers.
for features in "" wasm-simd; do
    # Every test on the default 1 MiB shadow stack, so each call fits there.
    CARGO_TARGET_DIR="$wasm_dir" cargo test -p glomar --lib --test zeroize --profile checked \
        --target wasm32-wasip1 --features "$features"
    # Release, as shipped, for the stack-residue test, which paints 1 MiB
    # below its caller.
    CARGO_TARGET_DIR="$wasm_dir" CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="-C link-arg=-zstack-size=$((8 << 20))" \
        cargo test -p glomar --release --lib --target wasm32-wasip1 --features "$features"
done
record_pass wasm "$state"
echo "wasm: ok"
