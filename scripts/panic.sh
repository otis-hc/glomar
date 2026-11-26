#!/usr/bin/env bash
# Panic freedom on this host. tools/panic-audit links only if no panic path
# survives optimisation, with overflow checks on and off; panic-scan also
# scans glomar's whole rlib (functions the harness never links), and a `std`
# build of it. A probe with a planted panic must fail both, and every public
# function must be called by panic-audit (panic-coverage).
#   --quick  the default config only; no coverage
# Other targets' rlibs: cross.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

quick=false
[[ ${1:-} == --quick ]] && quick=true
state="$(tree_state)"
target="$(target_dir)"

# <name> <codegen-units> <opt-level> [RUSTFLAGS]
configs=("default 1 3")
if ! $quick; then
    configs+=(
        "default 16 3"
        "soft 1 3 --cfg glomar_static_dispatch"
        "size 1 s"
        "std 1 3"
    )
    case "$(uname -m)" in
        x86_64) configs+=("x86-64-v3 1 3 -C target-cpu=x86-64-v3"
            "x86-64-v4 1 3 -C target-cpu=x86-64-v4") ;;
        aarch64) configs+=("neoverse-v2 1 3 -C target-cpu=neoverse-v2") ;;
    esac
fi

# Whether a build with these RUSTFLAGS uses only features this CPU has.
runs_here() {
    local cpu=native flag
    for flag in "$@"; do
        [[ $flag == target-cpu=* ]] && cpu=${flag#target-cpu=}
    done
    ! comm -23 <(rustc --print cfg -C target-cpu="$cpu" | rg '^target_feature=' | sort) \
        <(rustc --print cfg -C target-cpu=native | rg '^target_feature=' | sort) | rg -q .
}

# $1: "<overflow-checks> <config>". Prints the environment for cargo, one
# variable per line.
build_env() {
    local overflow name units opt flags dir
    read -r overflow name units opt flags <<<"$1"
    dir="$target/panic-audit-$name"
    [[ $overflow == on ]] && dir+=-overflow-checks
    printf '%s\n' "CARGO_TARGET_DIR=$dir" "CARGO_PROFILE_AUDIT_CODEGEN_UNITS=$units" \
        "CARGO_PROFILE_AUDIT_OPT_LEVEL=$opt" \
        "RUSTFLAGS=$flags -C symbol-mangling-version=v0 -C overflow-checks=$overflow"
}

# $1: as build_env's. The `std` config builds glomar alone, with its default
# features.
audit() {
    local -a env
    local out rlib package=(-p panic-audit) flags
    mapfile -t env < <(build_env "$1")
    [[ $1 == *" std "* ]] && package=(-p glomar --lib)
    if ! out="$(env "${env[@]}" cargo build -q "${package[@]}" --profile audit \
        --message-format=json-render-diagnostics 2>&1)"; then
        rg -v '^\{' <<<"$out" >&2
        echo "panic: panic-audit ($1) failed" >&2
        return 1
    fi
    rlib="$(artifact_rlib glomar <<<"$out")"
    gate panic-scan "$rlib" >/dev/null || {
        echo "panic: panic-scan ($1) failed" >&2
        return 1
    }
    # Linking is the proof; the binary runs only where the CPU has the
    # target's features.
    flags=${env[3]#RUSTFLAGS=}
    if [[ $1 != *" std "* ]] && runs_here $flags; then
        "${env[0]#CARGO_TARGET_DIR=}/audit/panic-audit"
    fi
}

audits=()
for overflow in off on; do
    for config in "${configs[@]}"; do
        audits+=("$overflow $config")
    done
done
# One glomar build peaks at about 1 GiB.
run_parallel "$(parallel_jobs 1400)" audit "${audits[@]}"

# A deliberate panic in panic-audit must fail at the link, on the sentinel,
# and its object must fail panic-scan.
mapfile -t default_env < <(build_env "off default 1 3")
default_dir=${default_env[0]#CARGO_TARGET_DIR=}
if probe="$(env "${default_env[@]}" cargo rustc -p panic-audit --profile audit --features probe \
    -- --emit="obj=$default_dir/probe.o,link" 2>&1)" \
    || ! rg -q 'undefined (symbol|reference to).*glomar_panic_path_reachable' <<<"$probe"; then
    echo "panic: panic-audit did not reject a deliberate panic at the link" >&2
    exit 1
fi
# The panic handler reaches the sentinel in any build; the probe's panic is
# in `main`.
if scan="$(gate panic-scan --any "$default_dir/probe.o" 2>&1)" \
    || ! rg -q '^(panic-scan: |    -> )main$' <<<"$scan"; then
    echo "panic: panic-scan missed a deliberate panic" >&2
    exit 1
fi

if $quick; then
    echo "panic: quick ok"
    exit
fi

# rustdoc's list of public functions (nightly JSON) against the symbols of
# panic-audit built at opt-level 0, on the default config's glomar.
coverage_dir="$target/panic-coverage"
RUSTDOCFLAGS="-Z unstable-options --output-format json" CARGO_TARGET_DIR="$coverage_dir" \
    cargo +nightly doc -q --no-deps -p glomar
env "${default_env[@]}" cargo rustc -q -p panic-audit --profile audit -- -C opt-level=0 \
    --emit="obj=$coverage_dir/panic-audit.o" -C link-arg=-Wl,--unresolved-symbols=ignore-all
gate panic-coverage "$coverage_dir/doc/glomar.json" "$coverage_dir/panic-audit.o"

record_pass panic "$state"
echo "panic: ok"
