#!/usr/bin/env bash
# Constant-time gate: tools/ct-audit per configuration, through
# tools/asm-audit and Valgrind. A probe with planted leaks must fail both.
# asm-audit checks x86-64 against Intel's DOIT table and AArch64 against
# Arm's DIT list.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

export CARGO_TARGET_DIR
CARGO_TARGET_DIR="$(target_dir)/ct-audit"
bin="$CARGO_TARGET_DIR/ct/ct-audit"

# Each value made public on purpose is reviewed in tools/declassify.allow.
if ! diff <(rg --count-matches 'declassify\(' src -g '!src/platform/ct.rs' -g '!src/audit.rs' \
    -g '!**/tests.rs' | LC_ALL=C sort) \
    <(rg -v '^(#|$)' tools/declassify.allow | awk '{print $1 ":" $2}' | LC_ALL=C sort); then
    echo "ct: declassify call sites differ from tools/declassify.allow" >&2
    exit 1
fi

# A block ending between `bt` and its `jcc` leaves VEX unable to fold the flags
# thunk, so Memcheck taints the branch with the flags `bt` preserves. VEX's
# longest blocks make that split rarest; the probe below proves detection holds.
valgrind=(valgrind -q --vex-guest-max-insns=100)

x86=false
[[ "$(uname -m)" == x86_64 ]] && x86=true
base=generic
$x86 && base=x86-64

# opt-level lto codegen-units target-cpu [variant]
configs=(
    "3 false 16 $base" # cargo's default release profile
    "3 fat 1 $base"    # this workspace's release profile
    "3 fat 1 native"
    "s fat 1 $base"
    "z false 16 $base"
    "1 false 16 $base"
    "3 fat 1 $base portable"
    "3 fat 1 $base overflow-checks"
)
# AVX-512 targets let LLVM pick VNNI, VBMI, FP16, SSE4a and gathers anywhere.
$x86 && configs+=("3 fat 1 x86-64-v3" "2 thin 16 x86-64-v2" "3 fat 1 x86-64-v4"
    "3 fat 1 sapphirerapids" "3 fat 1 znver5")
# SVE targets let LLVM vectorise loops with SVE; Apple's, with FP16 and SHA-3.
$x86 || configs+=("3 fat 1 neoverse-v2" "3 false 16 neoverse-v1" "3 fat 1 apple-m4")
configs+=("0 false 16 $base debug")
# Dispatch on a modern host never reaches the portable tier, so also audit a
# build with detection compiled out. Baseline x86-64 has no AVX2 or AES-NI.
# Overflow checks must add no branch on secrets. The debug build gets Valgrind
# only: unoptimised `core` keeps a `div` by a public constant (`chunks_exact`)
# and calls through vtables, which asm-audit rejects.
declare -A variants=(
    [portable]="--cfg glomar_static_dispatch"
    [overflow-checks]="-C overflow-checks=on"
    [debug]="-C overflow-checks=on -C debug-assertions=on"
)

# Valgrind has no AVX-512, so builds that enable it get asm-audit only.
avx512() {
    rustc --print cfg -C target-cpu="$1" | rg -q '^target_feature="avx512f"$'
}

# Memcheck errors, as opposed to Valgrind's own messages.
errors='== (Conditional jump or move|Use of uninitialised value|Syscall param|Invalid (read|write))'

# Valgrind on the binary. A build for a CPU beyond the baseline may use
# instructions this Valgrind cannot decode (SVE, SHA-512 and SHA-3 on older
# releases), which stops it with SIGILL; with no memcheck error before that,
# the build gets asm-audit only. On the baseline, dispatch must pick only
# what Valgrind reports, so SIGILL fails there.
memcheck() {
    local cpu=$1 status=0 output
    output="$("${valgrind[@]}" --error-exitcode=1 "$bin" 2>&1)" || status=$?
    ((status == 0)) && return
    if [[ $cpu != "$base" ]] && rg -q 'SIGILL' <<<"$output" && ! rg -q "$errors" <<<"$output"; then
        echo "ct: Valgrind stopped at an instruction it cannot run: target-cpu=$cpu gets asm-audit only"
        return
    fi
    printf '%s\n' "$output" >&2
    exit 1
}

build() {
    local opt=$1 lto=$2 units=$3 cpu=$4
    shift 4
    CARGO_PROFILE_CT_OPT_LEVEL=$opt CARGO_PROFILE_CT_LTO=$lto \
        CARGO_PROFILE_CT_CODEGEN_UNITS=$units \
        RUSTFLAGS="--cfg glomar_audit -C target-cpu=$cpu ${variant_flags:-}" \
        cargo build -q -p ct-audit --profile ct "$@"
}

echo "ct: probe"
build 3 fat 1 "$base" --features probe
report="$(python3 -I tools/asm-audit "$bin" src/audit.rs tools/ct-audit/src/main.rs || true)"
for planted in "kernel_probe_branch:conditional branch" "op_probe_division:u?div " \
    "op_probe_indirect:unresolved indirect (call|jmp|br|blr)"; do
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

for config in "${configs[@]}"; do
    read -r opt lto units cpu variant <<<"$config"
    variant_flags=${variant:+${variants[$variant]}}
    config="$opt $lto $units $cpu"
    echo "ct: opt-level=$opt lto=$lto codegen-units=$units target-cpu=$cpu ${variant:-}"
    build $config
    if [[ $opt != 0 ]]; then
        # opt-levels 1 and z keep fixed-count loops.
        loops=()
        [[ $opt == 1 || $opt == z ]] && loops=(--loops)
        if ! report="$(python3 -I tools/asm-audit "${loops[@]}" "$bin" src/audit.rs)"; then
            rg -v '^asm-audit: ok' <<<"$report" >&2
            exit 1
        fi
        rg '^asm-audit: reviewed' <<<"$report" || true
    fi
    if $x86 && avx512 "$cpu"; then
        echo "ct: Valgrind skipped: target-cpu=$cpu enables AVX-512"
    else
        memcheck "$cpu"
    fi
done

echo "ct: ok"
