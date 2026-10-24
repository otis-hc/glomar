#!/usr/bin/env bash
# Rebuilds vendor/ (fiat-crypto and s2n-bignum code that ships) and vectors/
# (test data that does not) from pinned upstream commits.
#
#   tools/vendor.sh          regenerate vendor/ and vectors/
#   tools/vendor.sh --check  regenerate into a temp dir and diff
#
# The one transformation of fiat-crypto's generated Rust deletes its
# `#[allow(...)]` attribute lines, which have no `reason` (the crate forbids
# that); src/curve25519/fiat.rs re-allows the same lints with one. No other
# line changes; vendor/UPSTREAM.sha256 pins the originals.
#
# s2n-bignum's assembly is C-preprocessed here, once, for ELF (GCC's cpp), so
# it links through `global_asm!` with no build script. Every global symbol
# gains a `tachyon_` prefix, so it cannot clash with another copy of
# s2n-bignum (e.g. aws-lc's) in the same binary, and `.intel_syntax noprefix`
# goes: it is `global_asm!`'s default, and rustc rejects the directive.
# Instructions are untouched.
set -euo pipefail
cd "$(dirname "$0")/.."

FIAT_COMMIT=1e721c6f18c43b90922e7bc57fd64848e5cff2be
WYCHEPROOF_COMMIT=d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9
ACVP_COMMIT=975de31eb83d87039ec88934fdc47d8c312b892d
S2N_COMMIT=330672965f9ee29eaa27df14c484806d7b8ef0bc

FIAT_FILES=(curve25519_64 curve25519_scalar_64)
FIAT_LICENSES=(COPYRIGHT AUTHORS LICENSE-MIT LICENSE-APACHE LICENSE-BSD-1)
S2N_FUNCTIONS=(
    curve25519/curve25519_x25519 curve25519/curve25519_x25519base
    curve25519/edwards25519_scalarmulbase curve25519/edwards25519_scalarmuldouble
    p256/p256_scalarmul
    p384/p384_montjscalarmul p384/bignum_tomont_p384 p384/bignum_montinv_p384
    p384/bignum_montmul_p384 p384/bignum_demont_p384
    p521/p521_jscalarmul p521/bignum_inv_p521 p521/bignum_mul_p521
)
WYCHEPROOF_FILES=(
    x25519_test ed25519_test
    ecdh_secp256r1_ecpoint_test ecdh_secp384r1_ecpoint_test ecdh_secp521r1_ecpoint_test
    aes_gcm_test aes_gcm_siv_test aes_ccm_test aead_aes_siv_cmac_test aes_cmac_test
    aes_cbc_pkcs5_test aes_xts_test aes_wrap_test
)
ACVP_DIRS=(
    SHA2-224-1.0 SHA2-256-1.0 SHA2-384-1.0 SHA2-512-1.0 SHA2-512-224-1.0 SHA2-512-256-1.0
    SHA3-224-2.0 SHA3-256-2.0 SHA3-384-2.0 SHA3-512-2.0
    SHAKE-128-1.0 SHAKE-256-1.0
    EDDSA-KeyGen-1.0 EDDSA-SigGen-1.0 EDDSA-SigVer-1.0
    ACVP-AES-ECB-1.0 ACVP-AES-CBC-1.0 ACVP-AES-CFB128-1.0 ACVP-AES-CTR-1.0 ACVP-AES-XTS-2.0
    ACVP-AES-GCM-1.0 ACVP-AES-GCM-SIV-1.0 ACVP-AES-CCM-1.0 CMAC-AES-1.0 ACVP-AES-KW-1.0
)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# fetch <github repo> <commit> <dir> <sparse paths...>
fetch() {
    local repo=$1 commit=$2 dir="$work/src/$3"
    shift 3
    git init -q "$dir"
    git -C "$dir" remote add origin "https://github.com/$repo.git"
    git -C "$dir" sparse-checkout set --no-cone "$@"
    git -C "$dir" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$dir" checkout -q FETCH_HEAD
}

out="$work/out"
mkdir -p "$out"/vendor/{fiat-crypto,s2n-bignum/x86_64,s2n-bignum/aarch64} "$out"/vectors/{wycheproof,acvp}

fetch mit-plv/fiat-crypto "$FIAT_COMMIT" fiat \
    $(printf '/fiat-rust/src/%s.rs ' "${FIAT_FILES[@]}") $(printf '/%s ' "${FIAT_LICENSES[@]}")
: >"$out/vendor/UPSTREAM.sha256"
for f in "${FIAT_FILES[@]}"; do
    (cd "$work/src/fiat" && sha256sum "fiat-rust/src/$f.rs") >>"$out/vendor/UPSTREAM.sha256"
    rg -v '^\s*#!?\[allow\([a-z_]+\)\]$' "$work/src/fiat/fiat-rust/src/$f.rs" \
        >"$out/vendor/fiat-crypto/$f.rs"
done
for f in "${FIAT_LICENSES[@]}"; do
    cp "$work/src/fiat/$f" "$out/vendor/fiat-crypto/"
done

fetch awslabs/s2n-bignum "$S2N_COMMIT" s2n '/include/*' '/LICENSE' '/NOTICE' \
    $(for f in "${S2N_FUNCTIONS[@]}"; do echo "/x86/$f.S /x86/${f}_alt.S /arm/$f.S"; done)
s2n="$work/src/s2n"
# s2n_asm <x86|arm> <comment marker> <function path> <output>
s2n_asm() {
    local arch=$1 comment=$2 path=$3 dst=$4
    (cd "$s2n" && sha256sum "$arch/$path.S") >>"$out/vendor/UPSTREAM.sha256"
    local asm
    asm=$(cpp -P -undef -nostdinc -x assembler-with-cpp -D__ELF__ -DS2N_BN_HIDE_SYMBOLS \
        -I"$s2n/include" "$s2n/$arch/$path.S" | rg -v '^\s*\.intel_syntax noprefix$')
    for sym in $(rg -o '^\s*\.globl (\w+)$' -r '$1' <<<"$asm"); do
        asm=$(sed -E "s/\b$sym\b/tachyon_$sym/g" <<<"$asm")
    done
    {
        echo "$comment s2n-bignum $arch/$path.S at $S2N_COMMIT, preprocessed by tools/vendor.sh."
        echo "$comment SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0"
        echo "$asm"
    } >"$dst"
}
for f in "${S2N_FUNCTIONS[@]}"; do
    name=$(basename "$f")
    s2n_asm arm // "$f" "$out/vendor/s2n-bignum/aarch64/$name.s"
    s2n_asm x86 '#' "$f" "$out/vendor/s2n-bignum/x86_64/$name.s"
    if [[ -f "$s2n/x86/${f}_alt.S" ]]; then
        s2n_asm x86 '#' "${f}_alt" "$out/vendor/s2n-bignum/x86_64/${name}_alt.s"
    fi
done
cp "$s2n/LICENSE" "$s2n/NOTICE" "$out/vendor/s2n-bignum/"

fetch C2SP/wycheproof "$WYCHEPROOF_COMMIT" wycheproof \
    $(printf "/testvectors_v1/%s.json " "${WYCHEPROOF_FILES[@]}") '/LICENSE'
for f in "${WYCHEPROOF_FILES[@]}"; do
    cp "$work/src/wycheproof/testvectors_v1/$f.json" "$out/vectors/wycheproof/"
done
cp "$work/src/wycheproof/LICENSE" "$out/vectors/wycheproof/"

fetch usnistgov/ACVP-Server "$ACVP_COMMIT" acvp '/README.md' \
    $(for d in "${ACVP_DIRS[@]}"; do
        echo "/gen-val/json-files/$d/prompt.json /gen-val/json-files/$d/expectedResults.json"
    done)
for d in "${ACVP_DIRS[@]}"; do
    mkdir -p "$out/vectors/acvp/$d"
    cp "$work/src/acvp/gen-val/json-files/$d"/{prompt,expectedResults}.json "$out/vectors/acvp/$d/"
done
# The NIST software notice asks to be kept intact with every copy.
sed -n '/^## License/,/^## Contributions/p' "$work/src/acvp/README.md" | sed '$d' \
    >"$out/vectors/acvp/NOTICE.md"

for d in vendor vectors; do
    (cd "$out/$d" && find . -type f ! -name '*.sha256' | sort | xargs sha256sum >"$d.sha256")
done

if [[ "${1:-}" == "--check" ]]; then
    diff -r vendor "$out/vendor"
    diff -r vectors "$out/vectors"
    echo "vendor: reproducible from pinned upstream"
else
    rm -rf vendor vectors
    cp -r "$out/vendor" "$out/vectors" .
    echo "vendor: regenerated"
fi
