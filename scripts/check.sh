#!/usr/bin/env bash
# Full gate for the host this runs on. Other targets: cross.sh.
#   --quick  formatting, the allowlists, clippy, tests and panic-audit's
#            default configs; scripts/status.sh shows what is stale.
# Tests build with the `checked` profile: optimised, with debug assertions
# and overflow checks.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

quick=false
[[ ${1:-} == --quick ]] && quick=true
state="$(tree_state)"
target="$(target_dir)"

# vendor/ and vectors/ match their manifests exactly.
for d in vendor vectors; do
    (cd "$d" && sha256sum --quiet -c "$d.sha256" \
        && diff <(find . -type f ! -name '*.sha256' | LC_ALL=C sort) \
            <(awk '{print $2}' "$d.sha256" | LC_ALL=C sort))
done

cargo fmt --all --check
# Every unsafe site is reviewed in tools/unsafe.allow. Any lint level that
# lets unsafe code compile counts; a module-wide one would hide its blocks,
# and so would one item-level allow over several, so each file's `unsafe`
# blocks, fns, impls and attributes must number its allows.
unsafe_lint='(allow|expect|warn)\([^)]*\bunsafe_code'
unsafe_token='^\s*([^/\s].*)?\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b|\()'
if rg -U --type rust "#!\[[^\]]*$unsafe_lint" .; then
    echo "check: unsafe_code relaxed for a whole module" >&2
    exit 1
fi
reviewed_unsafe="$(rg -v '^(#|$)' tools/unsafe.allow | awk '{print $1 ":" $2}' | LC_ALL=C sort)"
for pattern in "$unsafe_lint" "$unsafe_token"; do
    if ! diff <(rg --count-matches -U --type rust "$pattern" . | sed 's|^\./||' | LC_ALL=C sort) \
        <(printf '%s\n' "$reviewed_unsafe"); then
        echo "check: unsafe sites differ from tools/unsafe.allow ($pattern)" >&2
        exit 1
    fi
done
declassify_gate

cargo clippy --workspace --all-targets --exclude panic-audit --exclude ct-audit --exclude jitter-dump
cargo clippy -p glomar-ssh -p glomar-pgp --all-targets --all-features
cargo clippy -p panic-audit --profile audit
for features in "" "--features probe"; do
    CARGO_TARGET_DIR="$target/ct-audit-clippy" RUSTFLAGS="--cfg glomar_audit" \
        cargo clippy -p ct-audit -p glomar --all-targets $features
done
CARGO_TARGET_DIR="$target/ct-audit-clippy" RUSTFLAGS="--cfg glomar_audit" \
    cargo clippy -p jitter-dump --all-targets
cargo test --workspace --profile checked --exclude panic-audit --exclude ct-audit --exclude jitter-dump

# Panic freedom: links only if no panic path survives optimisation, with
# overflow checks on and off. tools/panic-scan.py also scans glomar's whole
# rlib (functions the harness never links), and a `std` build of it.
# One glomar build peaks at about 1 GiB.
audit_configs=("default 1 3")
$quick || audit_configs+=(
    "default 16 3"
    "soft 1 3 --cfg glomar_static_dispatch"
    "size 1 s"
    "std 1 3"
)
if ! $quick; then
    case "$(uname -m)" in
        x86_64) audit_configs+=("x86-64-v3 1 3 -C target-cpu=x86-64-v3"
            "x86-64-v4 1 3 -C target-cpu=x86-64-v4") ;;
        aarch64) audit_configs+=("neoverse-v2 1 3 -C target-cpu=neoverse-v2") ;;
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
# $1: "<overflow-checks> <config>". Prints the environment and arguments for
# cargo; the `std` config builds glomar alone, with its default features.
audit_build() {
    local overflow name units opt flags dir
    read -r overflow name units opt flags <<<"$1"
    dir="$target/panic-audit-$name"
    [[ $overflow == on ]] && dir+=-overflow-checks
    printf '%s\n' "CARGO_TARGET_DIR=$dir" "CARGO_PROFILE_AUDIT_CODEGEN_UNITS=$units" \
        "CARGO_PROFILE_AUDIT_OPT_LEVEL=$opt" \
        "RUSTFLAGS=$flags -C symbol-mangling-version=v0 -C overflow-checks=$overflow"
}
panic_audit() {
    local -a env
    local out rlib package=(-p panic-audit) flags
    mapfile -t env < <(audit_build "$1")
    [[ $1 == *" std "* ]] && package=(-p glomar --lib)
    if ! out="$(env "${env[@]}" cargo build -q "${package[@]}" --profile audit \
        --message-format=json-render-diagnostics 2>&1)"; then
        rg -v '^\{' <<<"$out" >&2
        echo "check: panic-audit ($1) failed" >&2
        return 1
    fi
    rlib="$(artifact_rlib glomar <<<"$out")"
    python3 -I tools/panic-scan.py "$rlib" >/dev/null || {
        echo "check: panic-scan ($1) failed" >&2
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
    for config in "${audit_configs[@]}"; do
        audits+=("$overflow $config")
    done
done
run_parallel "$(parallel_jobs 1400)" panic_audit "${audits[@]}"

# A deliberate panic in panic-audit must fail at the link, on the sentinel,
# and its object must fail panic-scan.
mapfile -t default_env < <(audit_build "off default 1 3")
default_dir=${default_env[0]#CARGO_TARGET_DIR=}
if probe="$(env "${default_env[@]}" cargo rustc -p panic-audit --profile audit --features probe \
    -- --emit="obj=$default_dir/probe.o,link" 2>&1)" \
    || ! rg -q 'undefined (symbol|reference to).*glomar_panic_path_reachable' <<<"$probe"; then
    echo "check: panic audit did not reject a deliberate panic at the link" >&2
    exit 1
fi
# The panic handler reaches the sentinel in any build; the probe's panic is
# in `main`.
if scan="$(python3 -I tools/panic-scan.py --any "$default_dir/probe.o" 2>&1)" \
    || ! rg -q '^(panic-scan: |    -> )main$' <<<"$scan"; then
    echo "check: panic-scan missed a deliberate panic" >&2
    exit 1
fi

if $quick; then
    record_pass check-quick "$state"
    echo "check: quick ok"
    exit
fi

# Every public function and trait-impl method must be called by panic-audit:
# tools/panic-coverage.py matches rustdoc's list (nightly JSON) against the
# symbols of panic-audit built at opt-level 0, on the default config's glomar.
coverage_dir="$target/panic-coverage"
RUSTDOCFLAGS="-Z unstable-options --output-format json" CARGO_TARGET_DIR="$coverage_dir" \
    cargo +nightly doc -q --no-deps -p glomar
env "${default_env[@]}" cargo rustc -q -p panic-audit --profile audit -- -C opt-level=0 \
    --emit="obj=$coverage_dir/panic-audit.o" -C link-arg=-Wl,--unresolved-symbols=ignore-all
python3 -I tools/panic-coverage.py "$coverage_dir/doc/glomar.json" "$coverage_dir/panic-audit.o"

# The features off by default.
cargo test -p glomar-ssh -p glomar-pgp --profile checked --all-features
# Release with fat LTO, as shipped, with the tests too slow for debug builds;
# the stack-residue test runs only here, as debug assertions keep every move.
cargo test -p glomar --release --lib -- --include-ignored
# Ignored wherever debug assertions are on.
cargo test -p glomar-rustls --test handshake --profile checked -- --ignored
cargo audit -q
cargo audit -q -f fuzz/Cargo.lock
# The workspace's rust-version.
msrv="$(rg -o '^rust-version = "\K[^"]+' -P Cargo.toml)"
CARGO_TARGET_DIR="$target/msrv" cargo "+$msrv" check -q --workspace --lib
# Dispatch, the SIMD moves and the wipes, for every input
# (src/platform/cpu/verify.rs). Fewer harnesses than this means some were
# lost; raise it with each new one.
case "$(uname -m)" in
    x86_64) kani_harnesses=67 ;;
    *) kani_harnesses=50 ;;
esac
kani="$(cargo kani -p glomar --lib -j "$(parallel_jobs 1500)" --output-format terse 2>&1)" || {
    printf '%s\n' "$kani" | tail -40 >&2
    exit 1
}
verified="$(rg -o 'Complete - \K\d+(?= successfully verified harnesses)' -P <<<"$kani")"
if ((${verified:-0} < kani_harnesses)); then
    echo "check: Kani verified ${verified:-0} harnesses, expected at least $kani_harnesses" >&2
    exit 1
fi

# Every lib test on the software tiers (src/platform/cpu/mod.rs).
CARGO_TARGET_DIR="$target/soft" RUSTFLAGS="--cfg glomar_static_dispatch" \
    cargo clippy -p glomar --all-targets
CARGO_TARGET_DIR="$target/soft" RUSTFLAGS="--cfg glomar_static_dispatch" \
    cargo test -p glomar --lib --profile checked
# `SystemRandom`'s other sources (src/rand.rs). `drbg` with `std` and `os`
# without it build as the defaults do.
for rng in ":--no-default-features" "os:" "drbg:--no-default-features"; do
    flags=${rng%%:*} features=${rng#*:}
    CARGO_TARGET_DIR="$target/rng" RUSTFLAGS="${flags:+--cfg glomar_rng=\"$flags\"}" \
        cargo clippy -p glomar --lib --tests $features
    CARGO_TARGET_DIR="$target/rng" RUSTFLAGS="${flags:+--cfg glomar_rng=\"$flags\"}" \
        cargo test -p glomar --lib --profile checked $features -- rand::
done

record_pass check "$state"
record_pass check-quick "$state"
echo "check: ok"
