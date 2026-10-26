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
