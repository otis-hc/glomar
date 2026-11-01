#!/usr/bin/env bash
# Criterion benches, with every provider on the OS CSPRNG.
# Arguments go to `cargo bench`; `BENCH_TARGET` picks providers.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

CARGO_TARGET_DIR="$(target_dir)/bench" RUSTFLAGS='--cfg glomar_rng="os"' exec cargo bench "$@"
