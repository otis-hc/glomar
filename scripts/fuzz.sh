#!/usr/bin/env bash
# Fuzzing, one target at a time.
#
#   scripts/fuzz.sh                  every target, 60 s each
#   scripts/fuzz.sh 600              every target, 600 s each
#   scripts/fuzz.sh 3600 x25519 ...  only the named targets
#
# New target: `cargo +nightly fuzz add <name>`, then write fuzz/fuzz_targets/<name>.rs.
# Crashes land in fuzz/artifacts/<target>/; reproduce with
# `cargo +nightly fuzz run <target> <artifact>`.
set -euo pipefail
cd "$(dirname "$0")/.."

seconds="${1:-60}"
shift || true
if (($#)); then
    targets=("$@")
else
    mapfile -t targets < <(cargo +nightly fuzz list)
fi

for target in "${targets[@]}"; do
    echo "fuzz: $target (${seconds}s)"
    cargo +nightly fuzz run "$target" -- -max_total_time="$seconds"
done

echo "fuzz: ok"
