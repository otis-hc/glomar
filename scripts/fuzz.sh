#!/usr/bin/env bash
# Usage: scripts/fuzz.sh [seconds per target, default 60] [target...]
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
