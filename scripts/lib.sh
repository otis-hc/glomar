# Shared helpers for scripts/*.sh; source, don't execute.

# Honours CARGO_TARGET_DIR and any other cargo configuration.
target_dir() {
    cargo metadata --format-version 1 --no-deps \
        | rg -o '"target_directory":"[^"]*"' \
        | cut -d'"' -f4
}

# AArch64 Linux, cross-built with the Debian toolchain (gcc-aarch64-linux-gnu,
# libc6-dev-arm64-cross) and run under qemu-user.
aarch64_env() {
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
}

# The test runner for QEMU CPU model $1.
aarch64_runner() {
    echo "qemu-aarch64 -cpu $1 -L /usr/aarch64-linux-gnu"
}

# Big-endian Linux $1 (s390x or powerpc64), cross-built with the Debian
# toolchain (gcc-$1-linux-gnu, libc6-dev-<arch>-cross) and run under
# qemu-user.
big_endian_env() {
    local triple="$1-unknown-linux-gnu" var
    var=$(tr 'a-z-' 'A-Z_' <<<"$triple")
    export "CARGO_TARGET_${var}_LINKER=$1-linux-gnu-gcc"
    export "CARGO_TARGET_${var}_RUNNER=qemu-${1/powerpc64/ppc64} -L /usr/$1-linux-gnu"
    export "CC_${triple//-/_}=$1-linux-gnu-gcc"
}
