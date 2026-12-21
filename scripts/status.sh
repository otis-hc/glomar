#!/usr/bin/env bash
# Which gates passed on the tree as it is now (scripts/lib.sh's tree_state).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

state="$(tree_state)"
stamps="$(target_dir)/gate-stamps"
for name in check check-quick panic ct cross wasm api-compat; do
    if [[ ! -e $stamps/$name ]]; then
        printf '%-12s never\n' "$name"
        continue
    fi
    read -r passed date <"$stamps/$name"
    if [[ $passed == "$state" ]]; then
        printf '%-12s fresh  %s\n' "$name" "$date"
    else
        printf '%-12s stale  %s\n' "$name" "$date"
    fi
done
