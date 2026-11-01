# Sourced by scripts/*.sh.

target_dir() {
    cargo metadata --format-version 1 --no-deps \
        | rg -o '"target_directory":"[^"]*"' \
        | cut -d'"' -f4
}

aarch64_env() {
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
}

aarch64_runner() {
    echo "qemu-aarch64 -cpu $1 -L /usr/aarch64-linux-gnu"
}

# $1: s390x or powerpc64
big_endian_env() {
    local triple="$1-unknown-linux-gnu" var
    var=$(tr 'a-z-' 'A-Z_' <<<"$triple")
    export "CARGO_TARGET_${var}_LINKER=$1-linux-gnu-gcc"
    export "CARGO_TARGET_${var}_RUNNER=qemu-${1/powerpc64/ppc64} -L /usr/$1-linux-gnu"
    export "CC_${triple//-/_}=$1-linux-gnu-gcc"
}
