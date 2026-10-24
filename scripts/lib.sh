# Shared helpers for scripts/*.sh; source, don't execute.

# Honours CARGO_TARGET_DIR and any other cargo configuration.
target_dir() {
    cargo metadata --format-version 1 --no-deps \
        | rg -o '"target_directory":"[^"]*"' \
        | cut -d'"' -f4
}
