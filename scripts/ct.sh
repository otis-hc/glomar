#!/usr/bin/env bash
# Constant-time gate: tools/ct-audit per configuration, through
# tools/asm-audit and Valgrind. A probe with planted leaks must fail both.
# asm-audit checks x86-64 against Intel's DOIT table and AArch64 against
# Arm's DIT list. The debug build also records which declassify sites run
# and which functions ct-audit never links (tools/ct-coverage.allow).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

state="$(tree_state)"
export CARGO_TARGET_DIR
CARGO_TARGET_DIR="$(target_dir)/ct-audit"
bin="$CARGO_TARGET_DIR/ct/ct-audit"

declassify_gate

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
# Builds Valgrind cannot run: AVX-512, or an instruction it cannot decode
# (SVE, SHA-512 and SHA-3 on older releases), which stops it with SIGILL.
# Any other skip fails.
declare -A skips
if $x86; then
    skips=([x86-64-v4]=avx512 [sapphirerapids]=avx512 [znver5]=avx512)
    avx512 native && skips[native]=avx512
else
    skips=([neoverse-v2]=sigill [neoverse-v1]=sigill [apple-m4]=sigill [native]=sigill)
fi
skipped=()

# Memcheck errors, as opposed to Valgrind's own messages.
errors='== (Conditional jump or move|Use of uninitialised value|Syscall param|Invalid (read|write))'

# Valgrind's verdict depends only on the binary, Valgrind and the CPU, so a
# binary that passed is not run again.
memo_dir="$CARGO_TARGET_DIR/valgrind-passed"
memo_key() {
    {
        sha256sum <"$bin"
        valgrind --version
        printf '%s\n' "${valgrind[@]}"
        rg -m1 '^(flags|Features)' /proc/cpuinfo
    } | sha256sum | cut -c1-16
}

# Valgrind on the binary. $1: target-cpu; $2, if given, a file the binary
# writes, which the memo keeps. A declared SIGILL with no memcheck error
# before it leaves the build to asm-audit; on the baseline, dispatch must
# pick only what Valgrind runs.
memcheck() {
    local cpu=$1 status=0 output memo
    shift
    memo="$memo_dir/$(memo_key)"
    if [[ -e $memo ]]; then
        echo "ct: Valgrind passed this binary before"
        [[ $# == 0 ]] || cp "$memo" "$1"
        return
    fi
    output="$("${valgrind[@]}" --error-exitcode=1 "$bin" "$@" 2>&1)" || status=$?
    if ((status == 0)); then
        mkdir -p "$memo_dir"
        if (($#)); then cp "$1" "$memo"; else : >"$memo"; fi
        return
    fi
    if rg -q 'SIGILL' <<<"$output" && ! rg -q "$errors" <<<"$output"; then
        if [[ ${skips[$cpu]:-} == sigill ]]; then
            echo "ct: Valgrind stopped at an instruction it cannot run: target-cpu=$cpu gets asm-audit only"
            skipped+=("$cpu (SIGILL)")
            return
        fi
        echo "ct: Valgrind cannot run target-cpu=$cpu (SIGILL), which is not declared in skips" >&2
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
python3 -I tools/asm-audit --self-test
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
if ((status != 99)); then
    echo "ct: Valgrind passed the probe (exit $status)" >&2
    exit 1
fi
for planted in "kernel_probe_branch:Conditional jump or move depends on uninitialised" \
    "op_probe_lookup:Use of uninitialised value of size"; do
    probe=${planted%%:*} reason=${planted#*:}
    # Within the error's first three frames: inlined callees come first.
    if ! rg -qU "$reason[^\n]*(\n[^\n]*){0,2}\n[^\n]*\b$probe\b" <<<"$leaks"; then
        echo "ct: Valgrind missed $probe ($reason)" >&2
        exit 1
    fi
done

for config in "${configs[@]}"; do
    read -r opt lto units cpu variant <<<"$config"
    variant_flags=${variant:+${variants[$variant]}}
    config="$opt $lto $units $cpu"
    echo "ct: opt-level=$opt lto=$lto codegen-units=$units target-cpu=$cpu ${variant:-}"
    if [[ $variant == debug ]]; then
        rlib="$(build $config --message-format=json-render-diagnostics | artifact_rlib glomar)"
    else
        build $config
    fi
    if [[ $opt != 0 ]]; then
        # opt-levels 1 and z keep fixed-count loops.
        loops=()
        [[ $opt == 1 || $opt == z ]] && loops=(--loops)
        if ! report="$(python3 -I tools/asm-audit "${loops[@]}" "$bin" src/audit.rs)"; then
            rg -v '^asm-audit: ok' <<<"$report" >&2
            exit 1
        fi
        rg '^asm-audit: (reviewed|proven)' <<<"$report" || true
    fi
    if $x86 && avx512 "$cpu"; then
        if [[ ${skips[$cpu]:-} != avx512 ]]; then
            echo "ct: target-cpu=$cpu enables AVX-512, which Valgrind cannot run; declare it in skips" >&2
            exit 1
        fi
        echo "ct: Valgrind skipped: target-cpu=$cpu enables AVX-512"
        skipped+=("$cpu (AVX-512)")
    elif [[ $variant == debug ]]; then
        memcheck "$cpu" "$CARGO_TARGET_DIR/declassified"
        # The sites marked `ct` in tools/declassify.allow, exactly, ran.
        if ! diff <(awk '!/^(#|$)/ && $4 == "ct" {print $1, $2}' tools/declassify.allow | LC_ALL=C sort) \
            <(python3 -I tools/declassify-sites.py "$CARGO_TARGET_DIR/declassified"); then
            echo "ct: declassify sites run by ct-audit differ from those marked ct in tools/declassify.allow" >&2
            exit 1
        fi
        coverage=tools/ct-coverage.allow
        $x86 || coverage=tools/ct-coverage-aarch64.allow
        if [[ ! -e $coverage ]]; then
            echo "ct: no $coverage; write it from tools/ct-coverage.py --list" >&2
            exit 1
        fi
        python3 -I tools/ct-coverage.py "$rlib" "$bin" "$coverage"
    else
        memcheck "$cpu"
    fi
done

((${#skipped[@]})) && echo "ct: Valgrind skipped, as declared: ${skipped[*]}"
record_pass ct "$state"
echo "ct: ok"
