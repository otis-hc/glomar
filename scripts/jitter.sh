#!/usr/bin/env bash
# SP 800-90B data for Drbg's CPU-jitter noise source. Run it on the hardware
# being assessed: in a VM or emulator the cycle counter is the hypervisor's.
#
#   scripts/jitter.sh <out-dir>
#
# Writes <out-dir>/raw.bin, 1 000 000 samples (§3.1.1), and
# <out-dir>/restart.bin, 1000 restarts of 1000 samples (§3.1.4), each restart
# a fresh process. With NIST's tools on PATH
# (https://github.com/usnistgov/SP800-90B_EntropyAssessment), it then runs
# ea_non_iid, and ea_restart with that initial entropy estimate.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

out="${1:?usage: scripts/jitter.sh <out-dir>}"
mkdir -p "$out"
dir="$(target_dir)/jitter-dump"
CARGO_TARGET_DIR="$dir" RUSTFLAGS="--cfg tachyon_audit" cargo build -q -p jitter-dump --release
bin="$dir/release/jitter-dump"

"$bin" 1000000 >"$out/raw.bin"
for _ in $(seq 1000); do "$bin" 1000; done >"$out/restart.bin"

if ! command -v ea_non_iid >/dev/null || ! command -v ea_restart >/dev/null; then
    echo "jitter: wrote $out/raw.bin and $out/restart.bin; ea_non_iid / ea_restart not on PATH"
    exit 0
fi
ea_non_iid -v "$out/raw.bin" 8 | tee "$out/non-iid.txt"
# The word size printed is the bits actually used, below 8 if some are stuck.
h_initial=$(rg -o 'min\(H_original, [0-9]+ X H_bitstring\): ([0-9.]+)' -r '$1' "$out/non-iid.txt")
ea_restart -v "$out/restart.bin" 8 "$h_initial" | tee "$out/restart.txt"
