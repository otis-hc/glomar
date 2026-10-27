#!/usr/bin/env bash
# Criterion benches with tachyon's `SystemRandom` on the OS CSPRNG, as the
# other providers draw theirs, rather than the per-request reseeding DRBG.
# The cfg rebuilds everything, so it has its own target dir. Arguments go to
# `cargo bench`; `BENCH_TARGET` picks providers as before.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

CARGO_TARGET_DIR="$(target_dir)/bench" RUSTFLAGS='--cfg tachyon_rng="os"' exec cargo bench "$@"
