#!/usr/bin/env bash
# Timing side channels in RSA decryption (Bleichenbacher, Manger, Marvin):
# Hubert Kario's marvin-toolkit against tools/marvin-time on this host. Run
# it on hardware, idle; on SMT hosts, leave the sibling thread idle too.
#
# Usage: scripts/marvin.sh <toolkit-dir> <out-dir> <bits> <mode> <repeat>
#
# <toolkit-dir> is a marvin-toolkit checkout after its step0.sh and step1.sh
# (a venv with tlsfuzzer, and the keys); both install from GitHub and PyPI,
# so run them on a disposable machine. <bits> is 2048 or 4096; <mode> as
# tools/marvin-time takes it; <repeat> ciphertexts per probe. The probes are
# the toolkit's step2-alt.sh set for PKCS#1 v1.5 and step2-oaep-alt.sh's
# for OAEP. Prints report.txt's summary: the sign and Friedman tests'
# p-values, and the worst pair's differences with their 95% confidence
# intervals. Friedman's p > 0.05 means no leak detected at this sample size,
# and the intervals bound what could still hide.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

usage="usage: scripts/marvin.sh <toolkit-dir> <out-dir> <bits> <mode> <repeat>"
toolkit="$(realpath "${1:?$usage}")"
out="$(realpath -m "${2:?$usage}")/rsa${3:?$usage}_${4:?$usage}"
bits=$3 mode=$4 repeat=${5:?$usage}
k=$((bits / 8))

dir="$(target_dir)/marvin-time"
CARGO_TARGET_DIR="$dir" cargo build -q -p marvin-time --release
bin="$dir/release/marvin-time"

case $mode in
    pkcs1 | session)
        probes=(no_structure no_padding=48 signature_padding=8
            "valid_repeated_byte_payload=$((k - 10)) 0xff"
            "valid_repeated_byte_payload=$((k - 10)) 0x01"
            valid=48 header_only no_header_with_payload=48 "zero_byte_in_padding=48 4"
            valid=0 valid=192 "valid=$((k - 10))") ;;
    oaep-*)
        probes=(no_structure valid=0 "too_short_payload=0 1" "too_short_payload=0 3"
            "too_short_payload=0 7" "too_short_payload=0 15" no_padding=48
            signature_padding=8 "valid_repeated_byte_payload=$((k - 11)) 0x00") ;;
    *) echo "$usage" >&2; exit 1 ;;
esac

rm -rf "$out"
mkdir -p "$(dirname "$out")"
python=("$toolkit/marvin-venv/bin/python")
export PYTHONPATH="$toolkit/tlsfuzzer"
(cd "$toolkit" && "${python[@]}" ./step2.py -c "rsa$bits/cert.pem" -k "rsa$bits/key.pem" -o "$out" \
    --repeat "$repeat" --verbose "${probes[@]}" >/dev/null)
openssl pkcs8 -topk8 -nocrypt -in "$toolkit/rsa$bits/key.pem" -outform DER -out "$out/key.der"

# One core, the same one throughout.
taskset -c 1 "$bin" "$mode" "$out/key.der" "$out/ciphers.bin" "$out/times.bin"

"${python[@]}" "$toolkit/tlsfuzzer/tlsfuzzer/extract.py" -l "$out/log.csv" -o "$out" \
    --raw-times "$out/times.bin" --binary 8 --endian little --clock-frequency 1000 >/dev/null
"${python[@]}" "$toolkit/tlsfuzzer/tlsfuzzer/analysis.py" -o "$out" --no-ecdf-plot \
    --no-scatter-plot --no-conf-interval-plot >/dev/null
echo "marvin: rsa$bits $mode, $repeat per probe, $(nproc) CPUs, $(uname -m)"
sed -n '2,13p' "$out/report.txt"
