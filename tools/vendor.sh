#!/usr/bin/env bash
# Rebuilds vendor/ and vectors/ from pinned upstream; --check diffs instead.
#
# Usage: FIAT_GENERATOR=<standalone-sid.zip> tools/vendor.sh [--check]
#
# FIAT_GENERATOR is the artifact of the CI run that checked fiat's proofs at
# FIAT_COMMIT; it must reproduce every FIAT_FILES file before generating the
# moduli fiat does not publish. fiat's Rust changes twice: its reason-less
# `#[allow(...)]` lines go (src/fiat.rs re-allows them with one), and
# tools/fiat-wrap.py turns its `+`, `-` and `*` into wrapping operations.
set -euo pipefail
cd "$(dirname "$0")/.."

FIAT_COMMIT=1e721c6f18c43b90922e7bc57fd64848e5cff2be
WYCHEPROOF_COMMIT=d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9
ACVP_COMMIT=975de31eb83d87039ec88934fdc47d8c312b892d
# RFC 9180's test vectors, from its draft's repository, for HPKE.
HPKE_COMMIT=b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb
# draft-ietf-hpke-pq-05's test vectors (post-quantum KEMs, SHA-3 KDFs), from
# its repository, for HPKE.
HPKE_PQ_COMMIT=11b5b9541e9976fc9ce25902011d20dacc089066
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
# Composite ML-DSA (glomar-ssh): Appendix E of this RFC, and the example keys
# of this draft, mapped to `<name> <field> <hex>` lines.
COMPOSITE_SIGS=rfc10073
COMPOSITE_SIGS_SHA256=f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0
SSH_COMPOSITE=draft-ietf-sshm-composite-sigs-01
SSH_COMPOSITE_SHA256=a051dafecc672c5a13dae5b694e7b97ca5b85d84aee241097de38821e1ae5136
# TurboSHAKE known-answer tests: Section 5 of this RFC.
TURBOSHAKE=rfc9861
TURBOSHAKE_SHA256=ce6d2bc42c4f69e435fec1c3f237e100181c35c188fc672736c92d764e65899d
# OpenPGP (glomar-pgp): the sample keys and messages of Appendix A of RFC 9580
# and RFC 9980 and of draft-wussler-openpgp-forwarding-00, and rPGP 0.21.1's
# interoperability samples (its tests/rfc9580, made by other implementations).
OPENPGP=rfc9580
OPENPGP_SHA256=36540e57b63d24c0b17be0748b704bdeed3d643ce99a4fb1abb6469c1eb1ff18
OPENPGP_PQC=rfc9980
OPENPGP_PQC_SHA256=3d2b30bdaecaf28bfde85545bd24e661a97f1e7b371a963778d4314a678c93ac
OPENPGP_FORWARDING=draft-wussler-openpgp-forwarding-00
OPENPGP_FORWARDING_SHA256=80504759a88214e6c1ad8f33893fdd1e6508464a7e7e956b542afe952bda98a6
RPGP_COMMIT=56a40045e1d7516e5ec02244ea2884c92bece45f
# A PGP 2.6.3i v3 RSA key (passphrase "password"), from RNP's test data.
RNP_COMMIT=75190f6f16d11b8b804b03565ac577de3566403f
# LibrePGP Kyber keys and messages from GnuPG's own test suite.
GNUPG_COMMIT=a17cd7e9089bb4b89cb0edc5731778c4d1906a0f
# The Twofish team's known answers from their AES submission (1998): variable
# key, variable text and the table test. The Monte Carlo files are left out.
TWOFISH_KAT_SHA256=b2d05566e5651585a45b06648b4bede3cd0703e05316db2c047f1e2d188875e5
# NTT's Camellia known answers (CRYPTREC submission): 30 keys, 128 plaintexts
# each.
CAMELLIA_KAT_SHA256=035c98319fa10e93f86f0fd2f1739c28b23d90d3cf15aa4e8b925b0513765b7e
# The Skein team's NIST round 3 package (v1.3, public domain): its Threefish
# traces, round by round, for every block size.
SKEIN_SHA256=121b73a4d5300b4977d3757064a29ba5e11c0fb01786171b2bc729ef099b89ad
# NTRU Prime's round-3 NIST submission: the first two entries of each
# parameter set's kat_kem.rsp (the full files are 100 entries, ~10 MB).
NTRUPRIME=ntruprime-20201007
NTRUPRIME_SHA256=280e5dad090144446a49cc0e283163b8167a7961f5ccb183817501fcc3b695ce
# HQC's reference implementation (public domain): the first two entries of
# each parameter set's PQCkemKAT_32.rsp (100 entries, up to 4 MB).
HQC_TAG=v5.1.0
HQC1_KAT_SHA256=c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e
HQC3_KAT_SHA256=7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff
HQC5_KAT_SHA256=e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb
# FrodoKEM's reference implementation (MIT): the first two entries of each
# parameter set's PQCkemKAT_*.rsp (100 entries, up to 17 MB).
FRODO_COMMIT=e1edeb3af1fae0d5727683bd2f5465280ec2437a
# Elligator 2 map and inverse vectors, from Monocypher's test suite.
MONOCYPHER_COMMIT=ee7f34bee15e8fd29846f81d46debfaf7899827e
# The BLAKE2 team's known answers; only BLAKE2b's and BLAKE2s's are kept.
BLAKE2_COMMIT=ed1974ea83433eba7b2d95c5dcd9ac33cb847913
# The Ascon team's known answers (ascon-c, CC0) for Ascon-AEAD128 and
# Ascon-Hash256 as SP 800-232 specifies them.
ASCON_C_COMMIT=446347f21b209f3921c65ece70027c366cbe1693
# SHA-1 collision detection: tools/sha1dc-gen.py turns lib/ubc_check.c into
# Rust, and the first 320 bytes of SHAttered's PDFs (its colliding blocks)
# are the test vectors.
SHA1DC_COMMIT=a06f1adbe5522f3c939cd6a3f13d5ec7f4c1a988
# s2n-bignum's scalar multiplications, field inversions and Jacobian point
# operations for x86-64 and AArch64: the machine code its HOL Light proofs
# are about, taken from each proof by tools/s2n-asm.py, which refuses a
# function without a constant-time and memory-safety theorem in the form the
# binding relies on. Each is <arch>/<directory>/<function>: X25519's AArch64
# proofs are of its byte forms, and only the `_alt` point operations' have
# their bytes, P-521's addition none. The `.S` is read for a constant table
# only, which the proof takes from the object assembled from it.
S2N_COMMIT=421518da1a826fff2e412254ae2be79ab61ac1cc
S2N_FUNCTIONS=(
    {x86,arm}/p256/p256_montjscalarmul {x86,arm}/p384/p384_montjscalarmul {x86,arm}/p521/p521_jscalarmul
    {x86,arm}/p256/bignum_montinv_p256 {x86,arm}/p384/bignum_montinv_p384 {x86,arm}/p521/bignum_inv_p521
    x86/p256/p256_montjadd arm/p256/p256_montjadd_alt x86/p256/p256_montjdouble arm/p256/p256_montjdouble_alt
    x86/p384/p384_montjadd arm/p384/p384_montjadd_alt x86/p384/p384_montjdouble arm/p384/p384_montjdouble_alt
    x86/p521/p521_jadd x86/p521/p521_jdouble
    x86/curve25519/curve25519_x25519 arm/curve25519/curve25519_x25519_byte
    x86/curve25519/curve25519_x25519base arm/curve25519/curve25519_x25519base_byte
    {x86,arm}/curve25519/edwards25519_scalarmulbase {x86,arm}/curve25519/edwards25519_scalarmuldouble
)

FIAT_FILES=(
    curve25519_64 curve25519_scalar_64 p448_solinas_64
    p256_64 p256_scalar_64 p384_64 p384_scalar_64 p521_64
    secp256k1_montgomery_64 secp256k1_montgomery_scalar_64 poly1305_64
    sm2_64 sm2_scalar_64
)
FIAT_RUN=39253469796
FIAT_GENERATOR_SHA256=ae8f0329f551f56bcbb3f765e2f2c5a00a9f91ed493fd29bf94d5e4c1407d825
FIAT_IMAGE=debian@sha256:92d7265e51d67d3a2094c1aad9faa88c74cf9d52e6c354200e429cd60237cc55
# <file> <word-by-word-montgomery arguments>: the group orders of edwards448
# (RFC 8032 §5.2) and P-521 (RFC 5903 §3.3), and the primes and group orders
# of brainpoolP256r1, P384r1 and P512r1 (RFC 5639 §3.4, §3.6, §3.7) and of
# GOST's curves (RFC 7836 Appendix A, RFC 4357 §11.4), with the operations of
# fiat's other scalar files.
FIAT_MONTGOMERY_OPS="mul square add sub opp from_montgomery to_montgomery nonzero selectznz \
to_bytes from_bytes one msat divstep divstep_precomp"
FIAT_GENERATED=(
    "curve448_scalar_64 curve448_scalar 64 '2^446 - 13818066809895115352007386748515426880336692474882178609894547503885'"
    "p521_scalar_64 p521_scalar 64 '2^521 - 657877501894328237357444332315020117536923257219387276263472201219398408051703'"
    "brainpool_p256r1_64 brainpool_p256r1 64 76884956397045344220809746629001649093037950200943055203735601445031516197751"
    "brainpool_p256r1_scalar_64 brainpool_p256r1_scalar 64 76884956397045344220809746629001649092737531784414529538755519063063536359079"
    "brainpool_p384r1_64 brainpool_p384r1 64 21659270770119316173069236842332604979796116387017648600081618503821089934025961822236561982844534088440708417973331"
    "brainpool_p384r1_scalar_64 brainpool_p384r1_scalar 64 21659270770119316173069236842332604979796116387017648600075645274821611501358515537962695117368903252229601718723941"
    "brainpool_p512r1_64 brainpool_p512r1 64 8948962207650232551656602815159153422162609644098354511344597187200057010413552439917934304191956942765446530386427345937963894309923928536070534607816947"
    "brainpool_p512r1_scalar_64 brainpool_p512r1_scalar 64 8948962207650232551656602815159153422162609644098354511344597187200057010413418528378981730643524959857451398370029280583094215613882043973354392115544169"
    "gost_p512_64 gost_p512 64 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006083527"
    "gost256c_64 gost256c 64 57896044618658097711785492504343953926634992332820282019728792003956564823193"
    "gost256d_64 gost256d 64 70390085352083305199547718019018437841079516630045180471284346843705633502619"
    "gost512b_64 gost512b 64 6703903964971298549787012499102923063739682910296196688861780721860882015036773488400937149083451713845015929093243025426876941405973284973216824503042159"
    "gost256a_scalar_64 gost256a_scalar 64 28948022309329048855892746252171976963338560298092253442512153408785530358887"
    "gost256b_scalar_64 gost256b_scalar 64 115792089237316195423570985008687907853073762908499243225378155805079068850323"
    "gost256c_scalar_64 gost256c_scalar 64 57896044618658097711785492504343953927102133160255826820068844496087732066703"
    "gost256d_scalar_64 gost256d_scalar 64 70390085352083305199547718019018437840920882647164081035322601458352298396601"
    "gost512a_scalar_64 gost512a_scalar 64 13407807929942597099574024998205846127479365820592393377723561443721764030073449232318290585817636498049628612556596899500625279906416653993875474742293109"
    "gost512b_scalar_64 gost512b_scalar 64 6703903964971298549787012499102923063739682910296196688861780721860882015036922585419853748190383615062910947743405567510148398820717100282856877776119229"
    "gost512c_scalar_64 gost512c_scalar 64 3351951982485649274893506249551461531869841455148098344430890360930441007518362115868300084349221274418848205850841645514717116281909345935543464929272813"
)
# The prime of GOST's CryptoPro-A and id-tc26-gost-3410-2012-256-paramSetA, with
# the operations and limbs of fiat's p521_64. fiat can't synthesize 2^512 - 569.
FIAT_SOLINAS_OPS="carry_mul carry_square carry add sub opp selectznz to_bytes from_bytes relax"
FIAT_SOLINAS=(
    "gost_p256_64 gost_p256 64 5 '2^256 - 617'"
)
# UMAC's primes (RFC 4418 §5.3, §5.4), with only what src/umac/field.rs uses:
# fiat can't synthesize sub or opp for a one-word modulus.
FIAT_UMAC_OPS="mul add to_montgomery"
FIAT_UMAC=(
    "umac_p36_64 umac_p36 64 '2^36 - 5'"
    "umac_p64_64 umac_p64 64 '2^64 - 59'"
    "umac_p128_64 umac_p128 64 '2^128 - 159'"
)
FIAT_LICENSES=(COPYRIGHT AUTHORS LICENSE-MIT LICENSE-APACHE LICENSE-BSD-1)
WYCHEPROOF_FILES=(
    x25519_test ed25519_test x448_test ed448_test
    ecdh_secp256r1_ecpoint_test ecdh_secp384r1_ecpoint_test ecdh_secp521r1_ecpoint_test
    ecdh_secp256k1_test
    ecdsa_secp256r1_sha256_test ecdsa_secp256r1_sha256_p1363_test
    ecdsa_secp384r1_sha256_test ecdsa_secp384r1_sha384_test ecdsa_secp384r1_sha384_p1363_test
    ecdsa_secp521r1_sha512_test ecdsa_secp521r1_sha512_p1363_test
    ecdsa_secp256k1_sha256_test ecdsa_secp256k1_sha256_p1363_test
    ecdh_brainpoolP256r1_test ecdh_brainpoolP384r1_test ecdh_brainpoolP512r1_test
    ecdsa_brainpoolP256r1_sha256_test ecdsa_brainpoolP256r1_sha256_p1363_test
    ecdsa_brainpoolP384r1_sha384_test ecdsa_brainpoolP384r1_sha384_p1363_test
    ecdsa_brainpoolP512r1_sha512_test ecdsa_brainpoolP512r1_sha512_p1363_test
    ecdsa_brainpoolP256r1_sha3_256_test ecdsa_brainpoolP512r1_sha3_512_test
    dsa_2048_224_sha224_test dsa_2048_224_sha224_p1363_test
    dsa_2048_224_sha256_test dsa_2048_224_sha256_p1363_test
    dsa_2048_256_sha256_test dsa_2048_256_sha256_p1363_test
    dsa_3072_256_sha256_test dsa_3072_256_sha256_p1363_test
    hmac_sha1_test hmac_sha224_test hmac_sha256_test hmac_sha384_test hmac_sha512_test
    hmac_sha3_224_test hmac_sha3_256_test hmac_sha3_384_test hmac_sha3_512_test
    hkdf_sha1_test hkdf_sha256_test hkdf_sha384_test hkdf_sha512_test
    aes_gcm_test aes_gcm_siv_test aes_ccm_test aead_aes_siv_cmac_test aes_eax_test aes_cmac_test
    aes_cbc_pkcs5_test aes_xts_test aes_wrap_test aes_kwp_test aes_gmac_test
    camellia_cbc_pkcs5_test
    kmac128_no_customization_test kmac256_no_customization_test
    chacha20_poly1305_test xchacha20_poly1305_test
    rsa_signature_2048_sha224_test rsa_signature_2048_sha256_test rsa_signature_2048_sha512_test
    rsa_signature_2048_sha3_256_test rsa_signature_2048_sha3_512_test rsa_signature_3072_sha384_test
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
    ACVP-AES-GCM-1.0 ACVP-AES-GCM-SIV-1.0 ACVP-AES-CCM-1.0 CMAC-AES-1.0 CMAC-TDES-1.0
    ACVP-AES-KW-1.0 ACVP-AES-KWP-1.0 ACVP-AES-GMAC-1.0
    ACVP-TDES-ECB-1.0 ACVP-TDES-CBC-1.0 ACVP-TDES-CFB64-1.0 ACVP-TDES-CFB8-1.0
    ACVP-TDES-CFB1-1.0 ACVP-TDES-OFB-1.0 ACVP-TDES-CTR-1.0
    RSA-SigVer-FIPS186-5 RSA-SigGen-FIPS186-5 RSA-SignaturePrimitive-2.0
    RSA-DecryptionPrimitive-Sp800-56Br2
    HMAC-SHA-1-2.0 HMAC-SHA2-224-2.0 HMAC-SHA2-256-2.0 HMAC-SHA2-384-2.0 HMAC-SHA2-512-2.0
    HMAC-SHA3-224-2.0 HMAC-SHA3-256-2.0 HMAC-SHA3-384-2.0 HMAC-SHA3-512-2.0
    KDA-HKDF-Sp800-56Cr2 hmacDRBG-1.0 ctrDRBG-1.0
    ECDSA-KeyGen-FIPS186-5 ECDSA-KeyVer-FIPS186-5 ECDSA-SigGen-FIPS186-5 ECDSA-SigVer-FIPS186-5
    ML-KEM-keyGen-FIPS203 ML-KEM-encapDecap-FIPS203
    ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204
    SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205
    Ascon-AEAD128-SP800-232 Ascon-Hash256-SP800-232 Ascon-XOF128-SP800-232 Ascon-CXOF128-SP800-232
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
mkdir -p "$out"/vendor/{fiat-crypto,sha1dc,s2n-bignum/x86_64,s2n-bignum/aarch64} "$out"/vectors/{wycheproof,acvp,cfrg-hpke,hpke-pq,blake2,sha1dc}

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
# $1: fiat's output, $2: the vendored file
adapt() {
    rg -v '^\s*#!?\[allow\([a-z_]+\)\]$' "$1" >"$work/stripped.rs"
    python3 -I tools/fiat-wrap.py "$work/stripped.rs" "$2"
}

fetch mit-plv/fiat-crypto "$FIAT_COMMIT" fiat \
    $(printf '/fiat-rust/src/%s.rs ' "${FIAT_FILES[@]}") $(printf '/%s ' "${FIAT_LICENSES[@]}")
: >"$out/vendor/UPSTREAM.sha256"
for f in "${FIAT_FILES[@]}"; do
    upstream="$work/src/fiat/fiat-rust/src/$f.rs"
    (cd "$work/src/fiat" && sha256sum "fiat-rust/src/$f.rs") >>"$out/vendor/UPSTREAM.sha256"
    adapt "$upstream" "$out/vendor/fiat-crypto/$f.rs"
    cmd=$(rg -o -r '$1 $2' "^//! Autogenerated: 'src/ExtractionOCaml/([a-z_]+)' (.*)$" "$upstream")
    strategy=${cmd%% *}
    fiat_gen "${strategy//_/-}" "${cmd#* }" "$work/$f.rs"
    if ! diff -q <(sed 2d "$upstream") <(sed 2d "$work/$f.rs") >/dev/null; then
        echo "vendor: the fiat generator does not reproduce $f.rs" >&2
        exit 1
    fi
done
mkdir "$work/generated"
# generated <strategy> <file> <arguments>
generated() {
    fiat_gen "$1" "--lang Rust --inline $3" "$work/generated/$2.rs"
    (cd "$work" && sha256sum "generated/$2.rs") >>"$out/vendor/UPSTREAM.sha256"
    adapt "$work/generated/$2.rs" "$out/vendor/fiat-crypto/$2.rs"
}
for entry in "${FIAT_GENERATED[@]/%/ $FIAT_MONTGOMERY_OPS}" "${FIAT_UMAC[@]/%/ $FIAT_UMAC_OPS}"; do
    generated word-by-word-montgomery "${entry%% *}" "${entry#* }"
done
for entry in "${FIAT_SOLINAS[@]/%/ $FIAT_SOLINAS_OPS}"; do
    generated unsaturated-solinas "${entry%% *}" "${entry#* }"
done
for f in "${FIAT_LICENSES[@]}"; do
    cp "$work/src/fiat/$f" "$out/vendor/fiat-crypto/"
done

fetch cr-marcstevens/sha1collisiondetection "$SHA1DC_COMMIT" sha1dc \
    /lib/ubc_check.c /LICENSE.txt /test/shattered-1.pdf /test/shattered-2.pdf
(cd "$work/src" && sha256sum sha1dc/lib/ubc_check.c) >>"$out/vendor/UPSTREAM.sha256"
python3 -I tools/sha1dc-gen.py "$work/src/sha1dc/lib/ubc_check.c" "$out/vendor/sha1dc/ubc_check.rs"
cp "$work/src/sha1dc/LICENSE.txt" "$out/vendor/sha1dc/"
for i in 1 2; do
    head -c 320 "$work/src/sha1dc/test/shattered-$i.pdf" >"$out/vectors/sha1dc/shattered-$i.prefix"
done
cp "$work/src/sha1dc/LICENSE.txt" "$out/vectors/sha1dc/"

declare -A s2n_dirs=([x86]=x86_64 [arm]=aarch64)
fetch awslabs/s2n-bignum "$S2N_COMMIT" s2n /LICENSE /NOTICE /non_ct_functions.txt \
    $(for f in "${S2N_FUNCTIONS[@]}"; do echo "/${f%%/*}/proofs/${f##*/}.ml /$f.S"; done)
for f in "${S2N_FUNCTIONS[@]}"; do
    arch=${f%%/*} name=${f##*/}
    if rg -q "^${f#*/}o:" "$work/src/s2n/non_ct_functions.txt"; then
        echo "vendor: s2n-bignum lists ${f#*/} as not constant time" >&2
        exit 1
    fi
    proof="$arch/proofs/$name.ml"
    (cd "$work/src/s2n" && sha256sum "$proof") >>"$out/vendor/UPSTREAM.sha256"
    vendored="$out/vendor/s2n-bignum/${s2n_dirs[$arch]}/$name"
    header="s2n-bignum $proof at $S2N_COMMIT, by tools/s2n-asm.py"
    python3 -I tools/s2n-asm.py "$arch" "$work/src/s2n/$proof" "$work/src/s2n/$f.S" "$name" "$vendored" \
        "$header"
    if [[ -e $vendored.table ]]; then
        (cd "$work/src/s2n" && sha256sum "$f.S") >>"$out/vendor/UPSTREAM.sha256"
    fi
done
cp "$work/src/s2n"/{LICENSE,NOTICE} "$out/vendor/s2n-bignum/"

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
composite="$work/$COMPOSITE_SIGS.txt"
ssh_composite="$work/$SSH_COMPOSITE.txt"
curl -sfL --proto '=https' -o "$composite" "https://www.rfc-editor.org/rfc/$COMPOSITE_SIGS.txt"
curl -sfL --proto '=https' -o "$ssh_composite" "https://www.ietf.org/archive/id/$SSH_COMPOSITE.txt"
echo "$COMPOSITE_SIGS_SHA256  $composite" | sha256sum --quiet -c
echo "$SSH_COMPOSITE_SHA256  $ssh_composite" | sha256sum --quiet -c
mkdir -p "$out/vectors/composite-sigs"
python3 -I tools/composite-vectors.py "$composite" "$ssh_composite" \
    "$out/vectors/composite-sigs/vectors.txt"
{
    for doc in "$COMPOSITE_SIGS https://www.rfc-editor.org/rfc/$COMPOSITE_SIGS.txt $composite" \
        "$SSH_COMPOSITE https://www.ietf.org/archive/id/$SSH_COMPOSITE.txt $ssh_composite"; do
        read -r name url file <<<"$doc"
        echo "From $name ($url):"
        echo
        sed -n '/^Copyright Notice$/,/^Table of Contents$/p' "$file" | sed '$d' \
            | rg -v '^(Ounsworth, et al\.  |RFC 10073  |Miller  |Internet-Draft  )|\f' | cat -s
        echo
    done
} >"$out/vectors/composite-sigs/NOTICE.md"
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

twofish="$work/twofish-kat.zip"
curl -sfL --proto '=https' -o "$twofish" https://www.schneier.com/code/twofish-kat.zip
echo "$TWOFISH_KAT_SHA256  $twofish" | sha256sum --quiet -c
mkdir -p "$out/vectors/twofish"
unzip -q -d "$out/vectors/twofish" "$twofish" README ECB_VK.TXT ECB_VT.TXT ECB_TBL.TXT
mkdir -p "$out/vectors/camellia"
curl -sfL --proto '=https' -o "$out/vectors/camellia/t_camellia.txt" \
    https://info.isl.ntt.co.jp/crypt/eng/camellia/dl/cryptrec/t_camellia.txt
echo "$CAMELLIA_KAT_SHA256  $out/vectors/camellia/t_camellia.txt" | sha256sum --quiet -c
skein="$work/skein.zip"
curl -sfL --proto '=https' -o "$skein" https://www.schneier.com/code/skein.zip
echo "$SKEIN_SHA256  $skein" | sha256sum --quiet -c
mkdir -p "$out/vectors/skein"
unzip -q -j -d "$out/vectors/skein" "$skein" NIST/CD/KAT_MCT/skein_golden_kat_short_internals.txt

ntruprime="$work/$NTRUPRIME.tar.gz"
curl -sfL --proto '=https' -o "$ntruprime" "https://ntruprime.cr.yp.to/nist/$NTRUPRIME.tar.gz"
echo "$NTRUPRIME_SHA256  $ntruprime" | sha256sum --quiet -c
tar -xzf "$ntruprime" -C "$work" "$NTRUPRIME/KAT/kem"
mkdir -p "$out/vectors/ntruprime"
for kat in "$work/$NTRUPRIME/KAT/kem"/*/kat_kem.rsp; do
    set_name=$(basename "$(dirname "$kat")")
    awk '/^count = 2$/ { exit } { print }' "$kat" >"$out/vectors/ntruprime/$set_name.rsp"
done
cat >"$out/vectors/ntruprime/NOTICE.md" <<EOF
From the NTRU Prime team's round-3 NIST PQC submission,
https://ntruprime.cr.yp.to/nist/$NTRUPRIME.tar.gz (KAT/kem/*/kat_kem.rsp),
cut to their first two entries.
EOF

mkdir -p "$out/vectors/hqc"
for level in 1 3 5; do
    kat="$work/hqc-$level.rsp"
    sha256="HQC${level}_KAT_SHA256"
    curl -sfL --proto '=https' -o "$kat" \
        "https://gitlab.com/pqc-hqc/hqc/-/raw/$HQC_TAG/kats/ref/hqc-$level/PQCkemKAT_32.rsp"
    echo "${!sha256}  $kat" | sha256sum --quiet -c
    awk '/^count = 2$/ { exit } { print }' "$kat" >"$out/vectors/hqc/hqc-$level.rsp"
done
cat >"$out/vectors/hqc/NOTICE.md" <<EOF
From the HQC team's reference implementation, released into the public domain,
https://gitlab.com/pqc-hqc/hqc/-/tree/$HQC_TAG/kats/ref (hqc-*/PQCkemKAT_32.rsp),
cut to their first two entries.
EOF

fetch microsoft/PQCrypto-LWEKE "$FRODO_COMMIT" frodo /LICENSE /FrodoKEM/KAT/ /eFrodoKEM/KAT/
mkdir -p "$out/vectors/frodokem"
declare -A frodo_sizes=([19888]=640 [31296]=976 [43088]=1344)
for variant in FrodoKEM eFrodoKEM; do
    for size in "${!frodo_sizes[@]}"; do
        for xof in aes shake; do
            kat="$work/src/frodo/$variant/KAT/PQCkemKAT_$size$([[ $xof == shake ]] && echo _shake).rsp"
            awk '/^count = 2$/ { exit } { print }' "$kat" \
                >"$out/vectors/frodokem/${variant,,}-${frodo_sizes[$size]}-$xof.rsp"
        done
    done
done
cp "$work/src/frodo/LICENSE" "$out/vectors/frodokem/"
cat >"$out/vectors/frodokem/NOTICE.md" <<EOF
From Microsoft's FrodoKEM reference implementation (MIT, see LICENSE),
https://github.com/microsoft/PQCrypto-LWEKE/tree/$FRODO_COMMIT
({FrodoKEM,eFrodoKEM}/KAT/PQCkemKAT_*.rsp), cut to their first two entries.
EOF

mkdir -p "$out/vectors/openpgp"
# openpgp <document> <sha256> <url> <first line> <line after> <page break regex>
openpgp() {
    local doc="$work/$1.txt"
    curl -sfL --proto '=https' -o "$doc" "$3"
    echo "$2  $doc" | sha256sum --quiet -c
    sed -n "/^$4/,/^$5/p" "$doc" | sed '$d' | rg -v "$6" | cat -s \
        >"$out/vectors/openpgp/$1-appendix-a.txt"
    {
        echo "From $1 ($3):"
        echo
        sed -n '/^Copyright Notice$/,/^Table of Contents$/p' "$doc" | sed '$d' | rg -v "$6" | cat -s
    } >"$out/vectors/openpgp/$1-NOTICE.md"
}
openpgp "$OPENPGP" "$OPENPGP_SHA256" "https://www.rfc-editor.org/rfc/$OPENPGP.txt" \
    'Appendix A\.  Test Vectors$' 'Appendix B\.' '\f'
openpgp "$OPENPGP_PQC" "$OPENPGP_PQC_SHA256" "https://www.rfc-editor.org/rfc/$OPENPGP_PQC.txt" \
    'Appendix A\.  Test Vectors$' 'Acknowledgments$' '\f'
openpgp "$OPENPGP_FORWARDING" "$OPENPGP_FORWARDING_SHA256" \
    "https://www.ietf.org/archive/id/$OPENPGP_FORWARDING.txt" \
    'Appendix A\.  Test vectors$' 'Contributors$' '^(Wussler  |Internet-Draft  )|\f'
fetch rpgp/rpgp "$RPGP_COMMIT" rpgp /tests/rfc9580 /LICENSE-MIT /LICENSE-APACHE
mkdir -p "$out/vectors/rpgp"
cp -r "$work/src/rpgp/tests/rfc9580" "$work/src/rpgp"/LICENSE-{MIT,APACHE} "$out/vectors/rpgp/"
fetch rnpgp/rnp "$RNP_COMMIT" rnp /src/tests/data/keyrings/4 /LICENSE.md
mkdir -p "$out/vectors/rnp"
cp "$work/src/rnp"/{src/tests/data/keyrings/4/rsav3-s.asc,src/tests/data/keyrings/4/info.txt,LICENSE.md} \
    "$out/vectors/rnp/"

fetch gpg/gnupg "$GNUPG_COMMIT" gnupg /COPYING '/tests/openpgp/privkeys/*.key' \
    '/tests/openpgp/samplekeys/pqc-sample-*' '/tests/openpgp/samplemsgs/pqc-sample-*'
mkdir -p "$out/vectors/gnupg/kyber"
cp "$work/src/gnupg"/{COPYING,tests/openpgp/samplekeys/pqc-sample-?.key.asc,tests/openpgp/samplemsgs/pqc-sample-?.enc.asc} \
    "$out/vectors/gnupg/kyber/"
for grip in \
    19C87B74004E9839F3D56992B0A9943BF90B56F7 2F4CD0990D56D41A74456668469E3139A7960CD4 \
    513906BEA5A40F25C9D6EBBCEF62D0784E7235A5 6EC551A7895031EE4543A1C789E16E6A6C229CFC \
    7C31A4A632A49C4E8B1C8CBA53976ADFF714510F 8B2E1355C97C34E0AC1CBC9DFDF2526BFE8990A7 \
    8F9ABF3E5BBFC50D168DD524EB8F7263E7B33859 A1598F57316F7FEC3F946895E35A7D2EAE8D3A13 \
    D54E9B75C3541D95C45E430DAC9645E9FB62C668 EAD718DCE3D2F33A20BFC8BA617844DEF3FFAF3A; do
    cp "$work/src/gnupg/tests/openpgp/privkeys/$grip.key" "$out/vectors/gnupg/kyber/"
done

fetch LoupVaillant/Monocypher "$MONOCYPHER_COMMIT" monocypher \
    /tests/gen/vectors/elligator_dir /tests/gen/vectors/elligator_inv /LICENCE.md
mkdir -p "$out/vectors/monocypher"
cp "$work/src/monocypher"/{tests/gen/vectors/elligator_dir,tests/gen/vectors/elligator_inv,LICENCE.md} \
    "$out/vectors/monocypher/"

fetch BLAKE2/BLAKE2 "$BLAKE2_COMMIT" blake2 /testvectors/blake2-kat.json /COPYING
python3 -I -c '
import json, sys
kats = json.load(open(sys.argv[1]))
with open(sys.argv[2], "w") as f:
    json.dump([k for k in kats if k["hash"] in ("blake2b", "blake2s")], f, indent=1)
    f.write("\n")' "$work/src/blake2/testvectors/blake2-kat.json" "$out/vectors/blake2/blake2-kat.json"
cp "$work/src/blake2/COPYING" "$out/vectors/blake2/"

fetch ascon/ascon-c "$ASCON_C_COMMIT" ascon \
    /crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt \
    /crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt \
    /crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt \
    /crypto_cxof/asconcxof128/LWC_CXOF_KAT_128_512.txt /LICENSE
mkdir -p "$out/vectors/ascon"
cp "$work/src/ascon"/{crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt,crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt} \
    "$work/src/ascon"/{crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt,crypto_cxof/asconcxof128/LWC_CXOF_KAT_128_512.txt,LICENSE} \
    "$out/vectors/ascon/"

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
