# Sourced by scripts/*.sh.

target_dir() {
    cargo metadata --format-version 1 --no-deps \
        | rg -o '"target_directory":"[^"]*"' \
        | cut -d'"' -f4
}

# `-cpu max` has every Arm feature glomar dispatches on.
aarch64_env() {
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64 -cpu max -L /usr/aarch64-linux-gnu"
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
}

# $1: s390x or powerpc64
big_endian_env() {
    local triple="$1-unknown-linux-gnu" var
    var=$(tr 'a-z-' 'A-Z_' <<<"$triple")
    export "CARGO_TARGET_${var}_LINKER=$1-linux-gnu-gcc"
    export "CARGO_TARGET_${var}_RUNNER=qemu-${1/powerpc64/ppc64} -L /usr/$1-linux-gnu"
    export "CC_${triple//-/_}=$1-linux-gnu-gcc"
}

# What a gate checked: the commit, every change to it, untracked files and
# the toolchain.
tree_state() {
    {
        git rev-parse HEAD
        git diff HEAD --binary
        git ls-files -oz --exclude-standard | xargs -0r sha256sum
        rustc -vV
        uname -m
    } | sha256sum | cut -c1-16
}

# $1: gate, $2: tree_state from the start of its run. Records the pass for
# scripts/status.sh, unless the tree changed while the gate ran.
record_pass() {
    local dir
    dir="$(target_dir)/gate-stamps"
    if [[ "$(tree_state)" != "$2" ]]; then
        echo "$1: the tree changed during the run, so no pass is recorded" >&2
        return
    fi
    mkdir -p "$dir"
    printf '%s %s\n' "$2" "$(date -u +%FT%TZ)" >"$dir/$1"
}

# Builds needing about $1 MiB each that fit at once in available memory,
# between 1 and the CPU count.
parallel_jobs() {
    local fit
    fit=$(awk -v need="$1" '/^MemAvailable:/ { print int($2 / 1024 / need) }' /proc/meminfo)
    ((fit < 1)) && fit=1
    ((fit > $(nproc))) && fit=$(nproc)
    echo "$fit"
}

# $1: jobs at once, $2: a function, then one argument per call. Runs them
# all and fails if any failed.
run_parallel() {
    local max=$1 fn=$2 running=0 failed=0 arg
    shift 2
    for arg in "$@"; do
        if ((running == max)); then
            wait -n || failed=1
            running=$((running - 1))
        fi
        "$fn" "$arg" &
        running=$((running + 1))
    done
    for (( ; running > 0; running--)); do
        wait -n || failed=1
    done
    return "$failed"
}

# The rlib of crate $1 in cargo's JSON messages on stdin (a dependency's
# has a hash; the package built, none).
artifact_rlib() {
    rg -o "\"[^\"]*/lib$1(-[0-9a-f]+)?\\.rlib\"" | tail -1 | tr -d '"'
}

# Each value made public on purpose is reviewed in tools/declassify.allow,
# per function and call count.
declassify_gate() {
    if ! diff <(python3 -I tools/declassify-sites.py) \
        <(rg -v '^(#|$)' tools/declassify.allow | awk '{print $1, $2, $3}' | LC_ALL=C sort); then
        echo "declassify call sites differ from tools/declassify.allow" >&2
        return 1
    fi
}
