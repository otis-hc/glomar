#!/usr/bin/env bash
# Rebuilds vendor/ (fiat-crypto and s2n-bignum code that ships) and vectors/
# (test data that does not) from pinned upstream commits.
#
#   tools/vendor.sh          regenerate vendor/ and vectors/
#   tools/vendor.sh --check  regenerate into a temp dir and diff
#
# The one transformation of fiat-crypto's generated Rust deletes its
# `#[allow(...)]` attribute lines, which have no `reason` (the crate forbids
# that); src/fiat.rs re-allows the same lints with one. No other line
# changes; vendor/UPSTREAM.sha256 pins the originals.
#
# fiat-crypto publishes no Rust for FIAT_GENERATED's moduli, so its generator
# makes them: the `standalone-sid` artifact of the CI run that checked every
# proof at FIAT_COMMIT. GitHub serves artifacts only to signed-in users, so
# download it from the run page and pass its path:
#
#   FIAT_GENERATOR=~/Downloads/standalone-sid.zip tools/vendor.sh
#
# Before it generates anything, it must reproduce every FIAT_FILES file byte
# for byte, bar the header line naming the binary. It runs in Docker, without
# network, on Debian sid (it links glibc 2.42).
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
# RFC 9180's test vectors, from its draft's repository, for tachyon-rustls's HPKE.
HPKE_COMMIT=b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb
# draft-ietf-hpke-pq-05's test vectors (post-quantum KEMs, SHA-3 KDFs), from
# its repository, for tachyon-rustls's HPKE.
HPKE_PQ_COMMIT=11b5b9541e9976fc9ce25902011d20dacc089066
S2N_COMMIT=330672965f9ee29eaa27df14c484806d7b8ef0bc
# PKCS#1 v1.5 implicit-rejection vectors: Appendix B of this draft.
RSA_GUIDANCE=draft-irtf-cfrg-rsa-guidance-08
RSA_GUIDANCE_SHA256=e449bac303df7beba4d5f132d1e4ee6458bb183f2c02f44f0cfd1ea083472ae7
# X-Wing known-answer tests: Appendix C of this draft.
XWING=draft-connolly-cfrg-xwing-kem-11
XWING_SHA256=1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786
# MLKEM768-P256, MLKEM768-X25519 and MLKEM1024-P384 known-answer tests:
# Appendix A of this draft.
CONCRETE_KEMS=draft-irtf-cfrg-concrete-hybrid-kems-03
CONCRETE_KEMS_SHA256=2292aa51d2b0e3bfe5f46ae67d945855c6fe8df7792f1e9af3cc7477a7b098b5
# TurboSHAKE known-answer tests: Section 5 of this RFC.
TURBOSHAKE=rfc9861
TURBOSHAKE_SHA256=ce6d2bc42c4f69e435fec1c3f237e100181c35c188fc672736c92d764e65899d

FIAT_FILES=(
    curve25519_64 curve25519_scalar_64 p448_solinas_64
    p256_64 p256_scalar_64 p384_64 p384_scalar_64 p521_64
    secp256k1_montgomery_64 secp256k1_montgomery_scalar_64 poly1305_64
)
FIAT_RUN=39253469796
FIAT_GENERATOR_SHA256=ae8f0329f551f56bcbb3f765e2f2c5a00a9f91ed493fd29bf94d5e4c1407d825
FIAT_IMAGE=debian@sha256:92d7265e51d67d3a2094c1aad9faa88c74cf9d52e6c354200e429cd60237cc55
# <file> <word-by-word-montgomery arguments>: the group orders of edwards448
# (RFC 8032 §5.2) and P-521 (RFC 5903 §3.3), with the operations of fiat's
# other scalar files.
FIAT_MONTGOMERY_OPS="mul square add sub opp from_montgomery to_montgomery nonzero selectznz \
to_bytes from_bytes one msat divstep divstep_precomp"
FIAT_GENERATED=(
    "curve448_scalar_64 curve448_scalar 64 '2^446 - 13818066809895115352007386748515426880336692474882178609894547503885'"
    "p521_scalar_64 p521_scalar 64 '2^521 - 657877501894328237357444332315020117536923257219387276263472201219398408051703'"
)
FIAT_LICENSES=(COPYRIGHT AUTHORS LICENSE-MIT LICENSE-APACHE LICENSE-BSD-1)
# Only functions whose proofs include a `_SUBROUTINE_SAFE` theorem (memory
# safety and constant time) on every architecture they are vendored for; s2n_asm
# enforces it.
S2N_FUNCTIONS=(
    curve25519/edwards25519_scalarmulbase curve25519/edwards25519_scalarmuldouble
    p384/p384_montjscalarmul p384/bignum_tomont_p384 p384/bignum_montinv_p384
    p384/bignum_montmul_p384 p384/bignum_deamont_p384
    p521/p521_jscalarmul p521/bignum_inv_p521 p521/bignum_mul_p521
)
# X25519's AArch64 word forms have no safety proof; its byte forms, which x86
# lacks, do.
S2N_X86_FUNCTIONS=(curve25519/curve25519_x25519 curve25519/curve25519_x25519base)
S2N_ARM_FUNCTIONS=(curve25519/curve25519_x25519_byte curve25519/curve25519_x25519base_byte)
WYCHEPROOF_FILES=(
    x25519_test ed25519_test x448_test ed448_test
    ecdh_secp256r1_ecpoint_test ecdh_secp384r1_ecpoint_test ecdh_secp521r1_ecpoint_test
    ecdh_secp256k1_test
    ecdsa_secp256r1_sha256_test ecdsa_secp256r1_sha256_p1363_test
    ecdsa_secp384r1_sha256_test ecdsa_secp384r1_sha384_test ecdsa_secp384r1_sha384_p1363_test
    ecdsa_secp521r1_sha512_test ecdsa_secp521r1_sha512_p1363_test
    ecdsa_secp256k1_sha256_test ecdsa_secp256k1_sha256_p1363_test
    hmac_sha1_test hmac_sha224_test hmac_sha256_test hmac_sha384_test hmac_sha512_test
    hmac_sha3_224_test hmac_sha3_256_test hmac_sha3_384_test hmac_sha3_512_test
    hkdf_sha1_test hkdf_sha256_test hkdf_sha384_test hkdf_sha512_test
    aes_gcm_test aes_gcm_siv_test aes_ccm_test aead_aes_siv_cmac_test aes_cmac_test
    aes_cbc_pkcs5_test aes_xts_test aes_wrap_test aes_kwp_test aes_gmac_test
    kmac128_no_customization_test kmac256_no_customization_test
    chacha20_poly1305_test xchacha20_poly1305_test
    rsa_signature_2048_sha256_test rsa_signature_2048_sha512_test rsa_signature_3072_sha384_test
    rsa_signature_4096_sha512_test rsa_signature_8192_sha256_test
    rsa_pss_2048_sha256_mgf1_32_test rsa_pss_2048_sha384_mgf1_48_test
    rsa_pss_4096_sha512_mgf1_64_test
    rsa_pkcs1_2048_sig_gen_test rsa_pkcs1_3072_sig_gen_test rsa_pkcs1_4096_sig_gen_test
    rsa_oaep_2048_sha1_mgf1sha1_test rsa_oaep_2048_sha256_mgf1sha256_test
    rsa_oaep_2048_sha384_mgf1sha384_test rsa_oaep_3072_sha512_mgf1sha512_test
    rsa_oaep_4096_sha256_mgf1sha256_test rsa_pkcs1_2048_test rsa_pkcs1_4096_test
    mlkem_512_test mlkem_768_test mlkem_1024_test
    mlkem_512_encaps_test mlkem_768_encaps_test mlkem_1024_encaps_test
    mldsa_44_verify_test mldsa_65_verify_test mldsa_87_verify_test
)
ACVP_DIRS=(
    SHA2-224-1.0 SHA2-256-1.0 SHA2-384-1.0 SHA2-512-1.0 SHA2-512-224-1.0 SHA2-512-256-1.0
    SHA3-224-2.0 SHA3-256-2.0 SHA3-384-2.0 SHA3-512-2.0
    SHAKE-128-1.0 SHAKE-256-1.0 cSHAKE-128-1.0 cSHAKE-256-1.0 KMAC-128-1.0 KMAC-256-1.0
    EDDSA-KeyGen-1.0 EDDSA-SigGen-1.0 EDDSA-SigVer-1.0
    ACVP-AES-ECB-1.0 ACVP-AES-CBC-1.0 ACVP-AES-CFB128-1.0 ACVP-AES-CTR-1.0 ACVP-AES-XTS-2.0
    ACVP-AES-GCM-1.0 ACVP-AES-GCM-SIV-1.0 ACVP-AES-CCM-1.0 CMAC-AES-1.0 ACVP-AES-KW-1.0
    ACVP-AES-KWP-1.0 ACVP-AES-GMAC-1.0
    RSA-SigVer-FIPS186-5 RSA-SigGen-FIPS186-5 RSA-SignaturePrimitive-2.0
    RSA-DecryptionPrimitive-Sp800-56Br2
    HMAC-SHA-1-2.0 HMAC-SHA2-224-2.0 HMAC-SHA2-256-2.0 HMAC-SHA2-384-2.0 HMAC-SHA2-512-2.0
    HMAC-SHA3-224-2.0 HMAC-SHA3-256-2.0 HMAC-SHA3-384-2.0 HMAC-SHA3-512-2.0
    KDA-HKDF-Sp800-56Cr2 hmacDRBG-1.0
    ECDSA-KeyGen-FIPS186-5 ECDSA-KeyVer-FIPS186-5 ECDSA-SigGen-FIPS186-5 ECDSA-SigVer-FIPS186-5
    ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203
    ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204
    SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205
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
mkdir -p "$out"/vendor/{fiat-crypto,s2n-bignum/x86_64,s2n-bignum/aarch64} "$out"/vectors/{wycheproof,acvp,cfrg-hpke,hpke-pq}

: "${FIAT_GENERATOR:?set it to standalone-sid.zip from https://github.com/mit-plv/fiat-crypto/actions/runs/$FIAT_RUN}"
echo "$FIAT_GENERATOR_SHA256  $FIAT_GENERATOR" | sha256sum --quiet -c
unzip -q -d "$work/generator" "$FIAT_GENERATOR" fiat_crypto
chmod +x "$work/generator/fiat_crypto"
# fiat_gen <strategy> <arguments, shell-quoted as in fiat's headers> <output>
fiat_gen() {
    docker run --rm --network none --read-only --memory 3g --ulimit stack=1073741824 \
        -v "$work/generator:/fiat:ro" -e PATH=/fiat:/usr/bin:/bin "$FIAT_IMAGE" \
        sh -c "fiat_crypto $1 $2" >"$3"
    if [[ "$(sed -n 2p "$3")" != "//! Autogenerated: fiat_crypto $1 $2" ]]; then
        echo "vendor: unexpected fiat generator header in $3" >&2
        exit 1
    fi
}
strip_allows() {
    rg -v '^\s*#!?\[allow\([a-z_]+\)\]$' "$1" >"$2"
}

fetch mit-plv/fiat-crypto "$FIAT_COMMIT" fiat \
    $(printf '/fiat-rust/src/%s.rs ' "${FIAT_FILES[@]}") $(printf '/%s ' "${FIAT_LICENSES[@]}")
: >"$out/vendor/UPSTREAM.sha256"
for f in "${FIAT_FILES[@]}"; do
    upstream="$work/src/fiat/fiat-rust/src/$f.rs"
    (cd "$work/src/fiat" && sha256sum "fiat-rust/src/$f.rs") >>"$out/vendor/UPSTREAM.sha256"
    strip_allows "$upstream" "$out/vendor/fiat-crypto/$f.rs"
    cmd=$(rg -o -r '$1 $2' "^//! Autogenerated: 'src/ExtractionOCaml/([a-z_]+)' (.*)$" "$upstream")
    strategy=${cmd%% *}
    fiat_gen "${strategy//_/-}" "${cmd#* }" "$work/$f.rs"
    if ! diff -q <(sed 2d "$upstream") <(sed 2d "$work/$f.rs") >/dev/null; then
        echo "vendor: the fiat generator does not reproduce $f.rs" >&2
        exit 1
    fi
done
mkdir "$work/generated"
for entry in "${FIAT_GENERATED[@]}"; do
    f=${entry%% *}
    fiat_gen word-by-word-montgomery "--lang Rust --inline ${entry#* } $FIAT_MONTGOMERY_OPS" \
        "$work/generated/$f.rs"
    (cd "$work" && sha256sum "generated/$f.rs") >>"$out/vendor/UPSTREAM.sha256"
    strip_allows "$work/generated/$f.rs" "$out/vendor/fiat-crypto/$f.rs"
done
for f in "${FIAT_LICENSES[@]}"; do
    cp "$work/src/fiat/$f" "$out/vendor/fiat-crypto/"
done

fetch awslabs/s2n-bignum "$S2N_COMMIT" s2n '/include/*' '/LICENSE' '/NOTICE' \
    $(for f in "${S2N_FUNCTIONS[@]}" "${S2N_X86_FUNCTIONS[@]}"; do
        n=$(basename "$f")
        echo "/x86/$f.S /x86/${f}_alt.S /x86/proofs/$n.ml /x86/proofs/${n}_alt.ml"
    done) \
    $(for f in "${S2N_FUNCTIONS[@]}" "${S2N_ARM_FUNCTIONS[@]}"; do
        echo "/arm/$f.S /arm/proofs/$(basename "$f").ml"
    done)
s2n="$work/src/s2n"
# s2n_asm <x86|arm> <comment marker> <function path> <output .s>
# Also writes <output>.sizes: the byte size of each argument's buffer, in
# order, as the safety proof bounds them; `link_asm!` checks its declaration
# against it.
s2n_asm() {
    local arch=$1 comment=$2 path=$3 dst=$4 name safe args readable arg size sizes=()
    name=$(basename "$path")
    # The theorem's statement: from its `let` to the term's closing backquote.
    safe=$(awk -v t="let ${name^^}_SUBROUTINE_SAFE " \
        'index($0, t) == 1 { p = 1 } p { sub("//.*", ""); print } p && /`,/ { exit }' \
        "$s2n/$arch/proofs/$name.ml" | tr '\n' ' ')
    if [[ -z "$safe" ]]; then
        echo "vendor: $arch/$path has no memory-safety proof" >&2
        exit 1
    fi
    # The proof bounds every access by `memaccess_inbounds e2 [readable] [writable]`.
    args=$(rg -o 'C_ARGUMENTS \[([^]]*)\]' -r '$1' <<<"$safe")
    readable=$(rg -o 'memaccess_inbounds e2\s*\[([^]]*)\]' -r '$1' <<<"$safe" || true)
    for arg in ${args//;/ }; do
        size=$(rg -o "(^|;)\s*$arg,\s*([0-9]+( \* [0-9]+)?)\s*(;|$)" -r '$2' <<<"$readable" || true)
        if [[ -z "$size" ]]; then
            echo "vendor: $arch/$path: no bound for \`$arg\` in its safety proof" >&2
            exit 1
        fi
        sizes+=($((size)))
    done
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
    {
        echo "// From the safety proof of s2n-bignum $arch/$path.S at $S2N_COMMIT."
        echo "[$(IFS=,; echo "${sizes[*]}")]"
    } >"${dst%.s}.sizes"
}
for f in "${S2N_FUNCTIONS[@]}" "${S2N_ARM_FUNCTIONS[@]}"; do
    s2n_asm arm // "$f" "$out/vendor/s2n-bignum/aarch64/$(basename "$f").s"
done
for f in "${S2N_FUNCTIONS[@]}" "${S2N_X86_FUNCTIONS[@]}"; do
    name=$(basename "$f")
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

fetch cfrg/draft-irtf-cfrg-hpke "$HPKE_COMMIT" hpke /test-vectors.json /LICENSE.md /CONTRIBUTING.md
cp "$work/src/hpke"/{test-vectors.json,LICENSE.md,CONTRIBUTING.md} "$out/vectors/cfrg-hpke/"
fetch hpkewg/hpke-pq "$HPKE_PQ_COMMIT" hpke-pq /test-vectors.json /LICENSE.md /CONTRIBUTING.md
cp "$work/src/hpke-pq"/{test-vectors.json,LICENSE.md,CONTRIBUTING.md} "$out/vectors/hpke-pq/"

fetch usnistgov/ACVP-Server "$ACVP_COMMIT" acvp '/README.md' \
    $(for d in "${ACVP_DIRS[@]}"; do
        echo "/gen-val/json-files/$d/prompt.json /gen-val/json-files/$d/expectedResults.json"
    done)
for d in "${ACVP_DIRS[@]}"; do
    mkdir -p "$out/vectors/acvp/$d"
    cp "$work/src/acvp/gen-val/json-files/$d"/{prompt,expectedResults}.json "$out/vectors/acvp/$d/"
done
guidance="$work/$RSA_GUIDANCE.txt"
curl -sfL --proto '=https' -o "$guidance" "https://www.ietf.org/archive/id/$RSA_GUIDANCE.txt"
echo "$RSA_GUIDANCE_SHA256  $guidance" | sha256sum --quiet -c
mkdir -p "$out/vectors/rsa-guidance"
sed -n '/^Appendix B\.  Test Vectors$/,/^Author.s Address$/p' "$guidance" | sed '$d' \
    >"$out/vectors/rsa-guidance/$RSA_GUIDANCE-appendix-b.txt"
{
    echo "From $RSA_GUIDANCE (https://www.ietf.org/archive/id/$RSA_GUIDANCE.txt):"
    echo
    sed -n '/^Copyright Notice$/,/^Table of Contents$/p' "$guidance" | sed '$d' \
        | rg -v '^(Kario  |Internet-Draft  )|\f' | cat -s
} >"$out/vectors/rsa-guidance/NOTICE.md"
xwing="$work/$XWING.txt"
curl -sfL --proto '=https' -o "$xwing" "https://www.ietf.org/archive/id/$XWING.txt"
echo "$XWING_SHA256  $xwing" | sha256sum --quiet -c
mkdir -p "$out/vectors/xwing"
sed -n '/^Appendix C\.  Test vectors/,/^Appendix D\./p' "$xwing" | sed '$d' \
    >"$out/vectors/xwing/$XWING-appendix-c.txt"
{
    echo "From $XWING (https://www.ietf.org/archive/id/$XWING.txt):"
    echo
    sed -n '/^Copyright Notice$/,/^Table of Contents$/p' "$xwing" | sed '$d' \
        | rg -v '^(Connolly, et al\.  |Internet-Draft  )|\f' | cat -s
} >"$out/vectors/xwing/NOTICE.md"
concrete="$work/$CONCRETE_KEMS.txt"
curl -sfL --proto '=https' -o "$concrete" "https://www.ietf.org/archive/id/$CONCRETE_KEMS.txt"
echo "$CONCRETE_KEMS_SHA256  $concrete" | sha256sum --quiet -c
mkdir -p "$out/vectors/concrete-hybrid-kems"
sed -n '/^Appendix A\.  Test Vectors$/,/^Acknowledgments$/p' "$concrete" | sed '$d' \
    >"$out/vectors/concrete-hybrid-kems/$CONCRETE_KEMS-appendix-a.txt"
{
    echo "From $CONCRETE_KEMS (https://www.ietf.org/archive/id/$CONCRETE_KEMS.txt):"
    echo
    sed -n '/^Copyright Notice$/,/^Table of Contents$/p' "$concrete" | sed '$d' \
        | rg -v '^(Connolly & Barnes  |Internet-Draft  )|\f' | cat -s
} >"$out/vectors/concrete-hybrid-kems/NOTICE.md"
turboshake="$work/$TURBOSHAKE.txt"
curl -sfL --proto '=https' -o "$turboshake" "https://www.rfc-editor.org/rfc/$TURBOSHAKE.txt"
echo "$TURBOSHAKE_SHA256  $turboshake" | sha256sum --quiet -c
mkdir -p "$out/vectors/turboshake"
sed -n '/^5\.  Test Vectors$/,/^6\.  IANA Considerations$/p' "$turboshake" | sed '$d' \
    >"$out/vectors/turboshake/$TURBOSHAKE-section-5.txt"
{
    echo "From RFC 9861 (https://www.rfc-editor.org/rfc/$TURBOSHAKE.txt):"
    echo
    sed -n '/^Copyright Notice$/,/^Table of Contents$/p' "$turboshake" | sed '$d' | cat -s
} >"$out/vectors/turboshake/NOTICE.md"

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
