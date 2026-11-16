#!/usr/bin/env bash
# Which gates passed on the tree as it is now (scripts/lib.sh's tree_state).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

state="$(tree_state)"
stamps="$(target_dir)/gate-stamps"
for gate in check check-quick ct cross api-compat; do
    if [[ ! -e $stamps/$gate ]]; then
        printf '%-12s never\n' "$gate"
        continue
    fi
    read -r passed date <"$stamps/$gate"
    if [[ $passed == "$state" ]]; then
        printf '%-12s fresh  %s\n' "$gate" "$date"
    else
        printf '%-12s stale  %s\n' "$gate" "$date"
    fi
done
