#!/usr/bin/env bash
# Constant-time gate: tools/ct-audit per configuration, through
# tools/asm-audit.py and Valgrind. A probe with planted leaks must fail both.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

export CARGO_TARGET_DIR
CARGO_TARGET_DIR="$(target_dir)/ct-audit"
bin="$CARGO_TARGET_DIR/ct/ct-audit"

# A block ending between `bt` and its `jcc` leaves VEX unable to fold the flags
# thunk, so Memcheck taints the branch with the flags `bt` preserves. VEX's
# longest blocks make that split rarest; the probe below proves detection holds.
valgrind=(valgrind -q --vex-guest-max-insns=100)

# opt-level lto codegen-units target-cpu
configs=(
    "3 false 16 x86-64" # cargo's default release profile
    "3 fat 1 x86-64"    # this workspace's release profile
    "3 fat 1 x86-64-v3"
    "3 fat 1 native"
    "2 thin 16 x86-64-v2"
    "s fat 1 x86-64"
    "z false 16 x86-64"
    "1 false 16 x86-64"
)
# Dispatch on a modern host never reaches the portable tier, so also audit a
# build with detection compiled out. Baseline x86-64 has no AVX2 or AES-NI.
portable="--cfg glomar_static_dispatch"

build() {
    local opt=$1 lto=$2 units=$3 cpu=$4
    shift 4
    CARGO_PROFILE_CT_OPT_LEVEL=$opt CARGO_PROFILE_CT_LTO=$lto \
        CARGO_PROFILE_CT_CODEGEN_UNITS=$units \
        RUSTFLAGS="--cfg glomar_audit -C target-cpu=$cpu ${tier_flag:-}" \
        cargo build -q -p ct-audit --profile ct "$@"
}

echo "ct: probe"
build 3 fat 1 x86-64 --features probe
report="$(python3 -I tools/asm-audit.py "$bin" src/audit.rs tools/ct-audit/src/main.rs || true)"
for planted in "kernel_probe_branch:conditional branch" "op_probe_division:div " \
    "op_probe_indirect:unresolved indirect (call|jmp)"; do
    probe=${planted%%:*} reason=${planted#*:}
    if ! rg -qU "^\s+$reason[^\n]*\n\s+in [^\n]*\b$probe\$" <<<"$report"; then
        echo "ct: asm-audit missed $probe ($reason)" >&2
        exit 1
    fi
done
# A distinct exit code: the binary's own failures exit with 1.
status=0
leaks="$("${valgrind[@]}" --error-exitcode=99 "$bin" 2>&1)" || status=$?
if ((status != 99)) || ! rg -qU 'Conditional jump or move depends on uninitialised[^\n]*\n[^\n]*kernel_probe_branch' <<<"$leaks"; then
    echo "ct: Valgrind missed the planted secret branch (exit $status)" >&2
    exit 1
fi

for config in "${configs[@]}" "3 fat 1 x86-64 portable"; do
    read -r opt lto units cpu tier <<<"$config"
    tier_flag=
    [[ ${tier:-} == portable ]] && tier_flag=$portable
    config="$opt $lto $units $cpu"
    echo "ct: opt-level=$opt lto=$lto codegen-units=$units target-cpu=$cpu ${tier:-}"
    build $config
    # opt-levels 1 and z keep fixed-count loops.
    loops=()
    [[ $opt == 1 || $opt == z ]] && loops=(--loops)
    if ! report="$(python3 -I tools/asm-audit.py "${loops[@]}" "$bin" src/audit.rs)"; then
        rg -v '^asm-audit: ok' <<<"$report" >&2
        exit 1
    fi
    rg '^asm-audit: reviewed' <<<"$report" || true
    "${valgrind[@]}" --error-exitcode=1 "$bin"
done

echo "ct: ok"
