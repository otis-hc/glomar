//! Entry points for `tools/ct-audit` and `tools/jitter-dump`. Compiled only
//! with `--cfg glomar_audit`; never part of the public API.
//!
//! Each `kernel_*` must compile to straight-line code; each `op_*` is a whole
//! operation on secrets. `tools/asm-audit.py` finds them by name in the linked
//! binary, so they stay `#[inline(never)]`. [`run`] calls all of them, so
//! Valgrind also checks them with tainted secrets.

use crate::bignum::Modulus;
use crate::block::BlockCipher;
use crate::curve448::{
    self, edwards::Point as Point448, field::Fe as Fe448, scalar::Scalar as Scalar448,
};
use crate::curve25519::ed25519::{ExpandedSecret, halves};
use crate::curve25519::edwards::{self, Niels, Point};
use crate::curve25519::field::Fe;
use crate::curve25519::scalar::Scalar;
use crate::curve25519::{x25519, x25519_base};
use crate::digest::{
    self, AsconXofContext, ParallelXofContext, SHA3_256, SHA256, SHA512, SHAKE128, SHAKE256,
    XofContext,
};
use crate::field::{Field, Scalar as _, words_from_be, words_to_be};
use crate::montgomery::{cswap, ladder_step};
use crate::platform::ct::{Blinded, Choice, Select, declassify};
use crate::platform::dit;
pub use crate::platform::valgrind::{poison, running_on_valgrind, unpoison};
use crate::rand::ctr_drbg::CtrDrbg;
use crate::rand::hmac_drbg::HmacDrbg;
use crate::rand::jitter;
use crate::rsa::crt::{Crt, N_LIMBS, PRIME_LIMBS};
use crate::weierstrass::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use crate::weierstrass::ecdsa::{candidate, sign_with_nonce};
use crate::weierstrass::p256::{self, P256};
use crate::weierstrass::p384::P384;
use crate::weierstrass::p521::{self, P521};
use crate::weierstrass::point::Point as WPoint;
use crate::weierstrass::secp256k1::Secp256k1;
use crate::weierstrass::sm2::{self, Sm2};
use crate::weierstrass::{Curve, shared_point};
use crate::{
    aead, aes, chacha, cipher, cmac, gmac, hkdf, hmac, key_wrap, kmac, poly1305, polyval, umac,
};
use crate::{argon2, blake2};
use crate::{hqc, mldsa, mlkem, ntruprime, slhdsa};
use slhdsa::ParameterSet::{Sha2_128f, Sha2_192f, Shake128f};

/// The bytes of [`run`]'s scratch buffer: SLH-DSA's largest signature here,
/// too large for the stack.
pub const SCRATCH_LEN: usize = Sha2_192f.sig_len();

/// Two P-521 and two p448 field elements from `secret`.
fn wide_fields(secret: &[u8; 64]) -> ((p521::Fe, p521::Fe), (Fe448, Fe448)) {
    let [_, s1] = halves(secret);
    (
        (
            p521::Fe::from_be_ct(&cycled::<66>(secret)).0,
            p521::Fe::from_be_ct(&cycled::<66>(&s1)).0,
        ),
        (
            Fe448::from_le(&cycled(secret)),
            Fe448::from_le(&cycled(&s1)),
        ),
    )
}

/// The array of `$entry`s, zeros for those not at `$shard` modulo
/// `$shards`.
macro_rules! sharded {
    ($shard:expr, $shards:expr; $($entry:expr),+ $(,)?) => {{
        let mut position = 0usize;
        let mut mine = || {
            let mine = position.checked_rem($shards) == Some($shard);
            position = position.wrapping_add(1);
            mine
        };
        [$(if mine() { $entry } else { [0; 32] }),+]
    }};
}

/// Runs every kernel and operation on `secret`, and returns outputs that are
/// meant to be revealed.
///
/// `public` holds the non-secret operands; `scratch`, at least
/// [`SCRATCH_LEN`] bytes. So that Valgrind can check them in parallel
/// processes, only the entries at `shard` modulo `shards` run; `(0, 1)` runs
/// all.
#[must_use]
pub fn run(
    secret: &[u8; 64],
    public: &[u8; 32],
    scratch: &mut [u8],
    (shard, shards): (usize, usize),
) -> [[u8; 32]; 60] {
    let [s0, s1] = halves(secret);
    let (fe0, fe1) = (Fe::from_bytes(&s0), Fe::from_bytes(&s1));
    let bit = Choice::from_bit(s0[0] & 1);
    let k0 = Scalar::from_bytes_wide(secret);
    let k1 = Scalar::from_bytes_mod_order(&s1);
    let (p0, p1) = (Point::mul_base(k0), Point::mul_base(k1));
    let ((x2, z2), _) = kernel_ladder_step(fe0, (fe1, fe0), (fe0, fe1));
    let (p256_a, p256_b) = (p256::Fe::from_be_ct(&s0).0, p256::Fe::from_be_ct(&s1).0);
    let ((p521_a, p521_b), (p448_a, p448_b)) = wide_fields(secret);
    let (k256, k448) = (
        p256::Scalar::from_be_ct(&s0).0,
        curve448::scalar::from_wide_le(&cycled(secret)),
    );
    let (ed448_a, ed448_b) = (
        Point448::mul_base(&k448),
        Point448::mul_base(&k448.square()),
    );
    let g256 = WPoint::<P256>::from_affine(&P256::G);
    let (wp, wq) = (g256.mul(&k256), g256.mul(&k256.square()));

    sharded![shard, shards;
        kernel_fe_mul(fe0, fe1).to_bytes(),
        kernel_fe_square(fe0).to_bytes(),
        kernel_fe_add_sub(fe0, fe1).to_bytes(),
        {
            let (x, y) = kernel_fe_swap(fe0, fe1, bit);
            (x - y).to_bytes()
        },
        kernel_fe_encode(fe0),
        (x2 * z2).to_bytes(),
        kernel_scalar_mul_add(k0, k1, k0).to_bytes(),
        kernel_scalar_reduce(secret).to_bytes(),
        kernel_point_add_double(p0, p1).encode(),
        kernel_point_select(p0, p1, bit).encode(),
        Point::IDENTITY
            .add_affine(&op_select_signed(
                &[p0, p1, p0, p1, p0, p1, p0, p1].map(|p| Niels::from_point_slow(&p)),
                digit(s0[1]),
            ))
            .encode(),
        op_point_mul(k0).encode(),
        op_x25519(&s0, public),
        op_x25519_base(&s1),
        op_ed25519(&s0, public),
        op_hashes(secret),
        plane_bytes(kernel_aes_sbox(planes(secret))),
        kernel_polyval_soft(&s0),
        op_aes_soft(secret),
        op_aes(secret),
        op_aead(secret, public),
        op_chacha_poly1305(secret, public),
        op_cipher(secret, public),
        op_cipher_streaming(secret, public),
        op_threefish(secret, public),
        op_cmac(secret),
        op_key_wrap(secret),
        op_kwp(secret),
        op_gmac(secret, public),
        op_umac(secret, public),
        op_tls_cbc(secret, public),
        op_kmac_cshake(secret),
        be_bytes(&kernel_p256_fe(p256_a, p256_b)),
        be_bytes(&kernel_p521_fe(p521_a, p521_b)),
        be_bytes(&kernel_p448_fe(p448_a, p448_b)),
        affine_x(kernel_p256_point(wp, wq)),
        affine_x(kernel_secp256k1_point(
            WPoint::from_affine(&Secp256k1::G)
                .mul(&crate::weierstrass::secp256k1::Scalar::from_be_ct(&s0).0),
            WPoint::from_affine(&Secp256k1::G),
        )),
        {
            let ((x, z), _) = kernel_p448_ladder_step(p448_a, (p448_b, p448_a), (p448_a, p448_b));
            be_bytes(&x.mul(&z))
        },
        fold_slice(&kernel_ed448_point(ed448_a, ed448_b).encode()),
        be_bytes(&kernel_p256_scalar(k256, k256.square(), k256)),
        fold_slice(&curve448::scalar::to_le(&kernel_ed448_scalar(
            k448,
            k448.square(),
            k448,
        ))),
        op_ecdh(secret),
        op_ecdsa(secret, public),
        op_sm2(secret, public),
        op_x448(secret, public),
        op_ed448(secret, public),
        op_mac_kdf(secret, public),
        op_argon2i(secret, public),
        op_rsa(secret, public),
        op_rsa_padding(secret),
        op_ffc(secret, public),
        op_dhe(secret, public),
        op_ml_kem(secret, public),
        op_ntru_prime(secret, public),
        op_hqc(secret, public),
        op_ml_dsa(secret, public),
        op_slh_dsa(Sha2_128f, secret, public, scratch),
        op_slh_dsa(Sha2_192f, secret, public, scratch),
        op_slh_dsa(Shake128f, secret, public, scratch),
        op_drbg(secret),
    ]
}

/// Folds `bytes` into 32 bytes by XOR.
fn fold(out: &mut [u8; 32], bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        if let Some(o) = out.get_mut(i & 31) {
            *o ^= b;
        }
    }
}

#[inline(never)]
const fn kernel_aes_sbox(planes: [u64; 8]) -> [u64; 8] {
    aes::sbox(planes)
}

/// Eight 64-bit planes from `secret`, and 32 bytes back from them.
fn planes(secret: &[u8; 64]) -> [u64; 8] {
    let mut planes = [0; 8];
    for (plane, bytes) in planes.iter_mut().zip(secret.as_chunks::<8>().0) {
        *plane = u64::from_le_bytes(*bytes);
    }
    planes
}

fn plane_bytes(planes: [u64; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (o, plane) in out.as_chunks_mut::<8>().0.iter_mut().zip(planes) {
        *o = plane.to_le_bytes();
    }
    out
}

#[inline(never)]
fn kernel_polyval_soft(secret: &[u8; 32]) -> [u8; 32] {
    let [a, b] = halves_16(secret);
    let product = polyval::soft_dot(u128::from_le_bytes(a), u128::from_le_bytes(b));
    let mut out = [0; 32];
    out[..16].copy_from_slice(&product.to_le_bytes());
    out
}

fn halves_16(bytes: &[u8; 32]) -> [[u8; 16]; 2] {
    let mut out = [[0; 16]; 2];
    for (o, chunk) in out.iter_mut().zip(bytes.as_chunks::<16>().0) {
        *o = *chunk;
    }
    out
}

/// Bitsliced AES both ways on a run of blocks with a tail, if built in.
#[inline(never)]
fn op_aes_soft(secret: &[u8; 64]) -> [u8; 32] {
    let mut blocks = *secret
        .as_chunks::<16>()
        .0
        .first_chunk::<3>()
        .unwrap_or(&[[0; 16]; 3]);
    let mut out = [0; 32];
    if let Some(aes) = aes::Aes::soft(&secret[..32]) {
        aes.encrypt_blocks(&mut blocks);
        fold(&mut out, blocks.as_flattened());
        aes.decrypt_blocks(&mut blocks);
        fold(&mut out, blocks.as_flattened());
    }
    out
}

/// The CPU's AES both ways over bulk and tail lengths, and POLYVAL.
#[inline(never)]
fn op_aes(secret: &[u8; 64]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut blocks = [[0; 16]; 37];
    for (b, s) in blocks
        .iter_mut()
        .zip(secret.as_chunks::<16>().0.iter().cycle())
    {
        *b = *s;
    }
    for key in [&secret[..16], &secret[..24], &secret[..32]] {
        if let Some(aes) = aes::Aes::new(key) {
            aes.encrypt_blocks(&mut blocks);
            aes.decrypt_blocks(&mut blocks[..21]);
            fold(&mut out, blocks.as_flattened());
        }
    }
    let key = polyval::HashKey::polyval(blocks.first().unwrap_or(&[0; 16]), usize::MAX);
    let mut hash = key.start();
    hash.update(&blocks);
    fold(&mut out, &hash.finish());
    out
}

/// Every AEAD seals and opens a secret message under a secret key; the
/// verdict stays secret.
#[inline(never)]
fn op_aead(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    for algorithm in [
        &aead::AES_256_GCM,
        &aead::CAMELLIA_128_GCM,
        &aead::SM4_GCM,
        &aead::SM4_CCM,
        &aead::AES_128_GCM_SIV,
        &aead::AES_128_CCM_13_8,
        &aead::AES_192_OCB,
        &aead::AES_SIV_CMAC_256,
        &aead::AES_128_EAX,
        &aead::CHACHA20_POLY1305,
        &aead::XCHACHA20_POLY1305,
        &aead::AEGIS_128L,
        &aead::AEGIS_256,
        &aead::ASCON_AEAD128,
        &aead::ASCON_AEAD128_NONCE_MASKING_TAGLEN64,
    ] {
        let Ok(key) = aead::UnboundKey::new(
            algorithm,
            secret.get(..algorithm.key_len()).unwrap_or_default(),
        ) else {
            continue;
        };
        let nonce = || {
            aead::Nonce::try_assume_unique_for_key(
                public.get(..algorithm.nonce_len()).unwrap_or_default(),
            )
        };
        // Each tail around a block, and long enough for the fused kernels'
        // groups; then a forged tag.
        for len in [0, 1, 15, 16, 17, 600] {
            let mut data = [0u8; 600];
            data.iter_mut()
                .zip(secret.iter().rev().cycle())
                .for_each(|(d, s)| *d = *s);
            let data = data.get_mut(..len).unwrap_or_default();
            let (Ok(n1), Ok(n2), Ok(n3)) = (nonce(), nonce(), nonce()) else {
                continue;
            };
            let Ok(tag) = key.seal(n1, &public[..7], data) else {
                continue;
            };
            let mut forged = [0; aead::MAX_TAG_LEN];
            forged
                .iter_mut()
                .zip(tag.as_ref())
                .for_each(|(f, &t)| *f = t ^ 1);
            let Ok(forged) =
                aead::Tag::try_from(forged.get(..tag.as_ref().len()).unwrap_or_default())
            else {
                continue;
            };
            let ok = key.open_choice(n2, &public[..7], data, &tag);
            fold(&mut out, data);
            let rejected = key.open_choice(n3, &public[..7], data, &forged);
            fold(&mut out, tag.as_ref());
            fold(&mut out, &[ok.bit(), rejected.bit()]);
        }
    }
    out
}

/// Raw `ChaCha20` and `XChaCha20` over every SIMD group size with a partial
/// block, and a Poly1305 tag compared in constant time.
#[inline(never)]
fn op_chacha_poly1305(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let key = secret.first_chunk().unwrap_or(&[0; 32]);
    let mut data = [0u8; 1100];
    data.iter_mut()
        .zip(secret.iter().cycle())
        .for_each(|(d, s)| *d = *s);
    let nonce = public.first_chunk().unwrap_or(&[0; 12]);
    let _ = chacha::chacha20(key, nonce, 7, &mut data);
    fold(&mut out, &data);
    let xnonce = public.first_chunk().unwrap_or(&[0; 24]);
    let _ = chacha::xchacha20(key, xnonce, 0, &mut data[..333]);
    fold(&mut out, &data);
    // Partial blocks, and short ones that no SIMD group takes.
    for len in [0, 1, 63, 64, 65] {
        let _ = chacha::chacha20(key, nonce, 7, data.get_mut(..len).unwrap_or_default());
    }
    fold(&mut out, &data);
    // 1100 bytes reach the four-block kernels.
    for len in [0, 1, 15, 16, 17, 77, 1100] {
        if let Ok(k) = poly1305::Key::new(key) {
            let tag = poly1305::sign(k, data.get(..len).unwrap_or_default());
            let ok = crate::platform::ct::bytes_equal(tag.as_ref(), &secret[32..48]);
            fold(&mut out, tag.as_ref());
            fold(&mut out, &[ok.bit()]);
        }
    }
    out
}

/// `algorithm` in CBC and in CFB of its block size, both ways over 48 bytes.
fn cbc_and_cfb(
    algorithm: &'static cipher::Algorithm,
    secret: &[u8; 64],
    public: &[u8; 32],
    data: &mut [u8],
    out: &mut [u8; 32],
) {
    use cipher::{DecryptingKey, EncryptingKey, EncryptionContext, UnboundCipherKey};
    let wide = algorithm.block_len() == 16;
    let iv = || {
        if wide {
            EncryptionContext::Iv128(crate::iv::FixedLength::from(
                public.first_chunk::<16>().unwrap_or(&[0; 16]),
            ))
        } else {
            EncryptionContext::Iv64(crate::iv::FixedLength::from(
                public.first_chunk::<8>().unwrap_or(&[0; 8]),
            ))
        }
    };
    let raw = secret.get(..algorithm.key_len()).unwrap_or_default();
    let key = || UnboundCipherKey::new(algorithm, raw);
    for cbc in [true, false] {
        let (Ok(k1), Ok(k2)) = (key(), key()) else {
            continue;
        };
        let (Ok(e), Ok(d)) = (match (cbc, wide) {
            (true, _) => (EncryptingKey::cbc(k1), DecryptingKey::cbc(k2)),
            (false, true) => (EncryptingKey::cfb128(k1), DecryptingKey::cfb128(k2)),
            (false, false) => (EncryptingKey::cfb64(k1), DecryptingKey::cfb64(k2)),
        }) else {
            continue;
        };
        let blocks = data.get_mut(..48).unwrap_or_default();
        let _ = e.less_safe_encrypt(blocks, iv());
        fold(out, blocks);
        let _ = d.decrypt(blocks, iv().into());
    }
}

/// CTR, CFB128, CFB8, CFB1, OFB, CBC and ECB both ways, the legacy ciphers
/// (the 64-bit ones in CFB64 and with 8-byte PKCS#7), then XTS and PKCS#7
/// unpadding. Modes are picked by `match`, not function pointers, which
/// asm-audit cannot follow.
#[inline(never)]
fn op_cipher(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use cipher::{DecryptingKey, EncryptingKey, EncryptionContext, UnboundCipherKey};
    let mut out = [0; 32];
    let iv = || {
        EncryptionContext::Iv128(crate::iv::FixedLength::from(
            public.first_chunk::<16>().unwrap_or(&[0; 16]),
        ))
    };
    let key = || UnboundCipherKey::new(&cipher::AES_128, &secret[..16]);
    let mut data = [0u8; 600];
    data.iter_mut()
        .zip(secret.iter().cycle())
        .for_each(|(d, s)| *d = *s);
    for i in 0..7 {
        let context = || {
            if i == 6 {
                EncryptionContext::None
            } else {
                iv()
            }
        };
        let (Ok(k1), Ok(k2)) = (key(), key()) else {
            continue;
        };
        let (Ok(e), Ok(d)) = (match i {
            0 => (EncryptingKey::ctr(k1), DecryptingKey::ctr(k2)),
            1 => (EncryptingKey::cfb128(k1), DecryptingKey::cfb128(k2)),
            2 => (EncryptingKey::cfb8(k1), DecryptingKey::cfb8(k2)),
            3 => (EncryptingKey::cfb1(k1), DecryptingKey::cfb1(k2)),
            4 => (EncryptingKey::ofb(k1), DecryptingKey::ofb(k2)),
            5 => (EncryptingKey::cbc(k1), DecryptingKey::cbc(k2)),
            _ => (EncryptingKey::ecb(k1), DecryptingKey::ecb(k2)),
        }) else {
            continue;
        };
        // Stream modes take any length, block modes whole blocks.
        let lens: &[usize] = if i < 5 { &[1, 15, 17, 597] } else { &[16, 592] };
        for &len in lens {
            let _ = e.less_safe_encrypt(data.get_mut(..len).unwrap_or_default(), context());
            fold(&mut out, &data);
            let _ = d.decrypt(data.get_mut(..len).unwrap_or_default(), context().into());
        }
    }
    // The other 128-bit ciphers, every key size, in a block and a stream mode.
    for algorithm in [
        &cipher::SM4,
        &cipher::CAMELLIA_128,
        &cipher::CAMELLIA_192,
        &cipher::CAMELLIA_256,
        &cipher::TWOFISH_128,
        &cipher::TWOFISH_192,
        &cipher::TWOFISH_256,
    ] {
        cbc_and_cfb(algorithm, secret, public, &mut data, &mut out);
    }
    // The 64-bit ciphers, whose key schedules read S-boxes by secrets too.
    let iv64 = || {
        EncryptionContext::Iv64(crate::iv::FixedLength::from(
            public.first_chunk::<8>().unwrap_or(&[0; 8]),
        ))
    };
    for algorithm in [
        &cipher::DES_EDE3_FOR_LEGACY_USE_ONLY,
        &cipher::CAST5_128_FOR_LEGACY_USE_ONLY,
        &cipher::IDEA_128_FOR_LEGACY_USE_ONLY,
        &cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY,
    ] {
        cbc_and_cfb(algorithm, secret, public, &mut data, &mut out);
        let raw = secret.get(..algorithm.key_len()).unwrap_or_default();
        let key = || UnboundCipherKey::new(algorithm, raw);
        if let Ok(padded) = key().and_then(cipher::PaddedBlockDecryptingKey::cbc_pkcs7) {
            let ok = padded
                .decrypt(data.get_mut(..40).unwrap_or_default(), iv64().into())
                .is_ok();
            fold(&mut out, &data);
            fold(&mut out, &[u8::from(ok)]);
        }
    }
    let tweak = public.first_chunk::<16>().unwrap_or(&[0; 16]);
    let (valid, len) = cipher::audit_xts_and_unpad(&secret[..32], tweak, &mut data[..581]);
    fold(&mut out, &data);
    fold(&mut out, &[valid.bit(), len.to_le_bytes()[0]]);
    out
}

/// The streaming API both ways, in two updates that split a block. CBC pads
/// on `finish` and unpads on mask. Not ECB: its only constructor draws an
/// unused random IV, which at `opt-level = "z"` links the RNG in; it shares
/// CBC's buffering and padding.
#[inline(never)]
fn op_cipher_streaming(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use cipher::{EncryptionContext, StreamingDecryptingKey as D, StreamingEncryptingKey as E};
    let mut out = [0; 32];
    let iv = *public.first_chunk::<16>().unwrap_or(&[0; 16]);
    let mut plain = [0u8; 597];
    plain
        .iter_mut()
        .zip(secret.iter().cycle())
        .for_each(|(d, s)| *d = *s);
    let (mut sealed, mut opened) = ([0u8; 640], [0u8; 640]);
    for i in 0..6 {
        let key = || cipher::UnboundCipherKey::new(&cipher::AES_128, &secret[..16]);
        let context = || EncryptionContext::Iv128(iv.into());
        let (Ok(k1), Ok(k2)) = (key(), key()) else {
            continue;
        };
        let Ok(mut e) = (match i {
            0 => E::less_safe_ctr(k1, context()),
            1 => E::less_safe_cfb128(k1, context()),
            2 => E::less_safe_cfb8(k1, context()),
            3 => E::less_safe_cfb1(k1, context()),
            4 => E::less_safe_ofb(k1, context()),
            _ => E::less_safe_cbc_pkcs7(k1, context()),
        }) else {
            continue;
        };
        let len = in_two_pieces(&plain, &mut sealed, |piece, output| {
            e.update(piece, output).ok().map(|u| u.written().len())
        });
        let Ok((decryption, update)) = e.finish(sealed.get_mut(len..).unwrap_or_default()) else {
            continue;
        };
        let len = len.saturating_add(update.written().len());
        let ciphertext = sealed.get(..len).unwrap_or_default();
        fold(&mut out, ciphertext);

        let Ok(mut d) = (match i {
            0 => D::ctr(k2, decryption),
            1 => D::cfb128(k2, decryption),
            2 => D::cfb8(k2, decryption),
            3 => D::cfb1(k2, decryption),
            4 => D::ofb(k2, decryption),
            _ => D::cbc_pkcs7(k2, decryption),
        }) else {
            continue;
        };
        let len = in_two_pieces(ciphertext, &mut opened, |piece, output| {
            d.update(piece, output).ok().map(|u| u.written().len())
        });
        let _ = d.finish(opened.get_mut(len..).unwrap_or_default());
        fold(&mut out, &opened);
    }
    out
}

/// Feeds `input` to `update` split inside its second block, appending to
/// `output`; returns the bytes written.
fn in_two_pieces(
    input: &[u8],
    output: &mut [u8],
    mut update: impl FnMut(&[u8], &mut [u8]) -> Option<usize>,
) -> usize {
    let mut len = 0usize;
    for piece in [input.get(..17), input.get(17..)].into_iter().flatten() {
        let written = update(piece, output.get_mut(len..).unwrap_or_default());
        len = len.saturating_add(written.unwrap_or(0));
    }
    len
}

/// Threefish at every width, both ways, keyed and tweaked by `secret`.
#[inline(never)]
fn op_threefish(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use crate::hazmat::threefish::{Threefish256, Threefish512, Threefish1024};
    let mut out = [0; 32];
    let tweak = secret.first_chunk::<16>().unwrap_or(&[0; 16]);
    let mut wide = [0u8; 128];
    wide.iter_mut()
        .zip(secret.iter().chain(public).cycle())
        .for_each(|(w, s)| *w = *s);
    let key = Threefish1024::new(&wide);
    key.encrypt_block(tweak, &mut wide);
    fold(&mut out, &wide);
    key.decrypt_block(tweak, &mut wide);
    let key = Threefish512::new(secret);
    let mut block = *secret;
    key.encrypt_block(tweak, &mut block);
    key.decrypt_block(tweak, &mut block);
    fold(&mut out, &block);
    let key = Threefish256::new(secret.first_chunk().unwrap_or(&[0; 32]));
    let mut block = *public;
    key.encrypt_block(tweak, &mut block);
    key.decrypt_block(tweak, &mut block);
    fold(&mut out, &block);
    out
}

#[inline(never)]
fn op_cmac(secret: &[u8; 64]) -> [u8; 32] {
    let mut out = [0; 32];
    // Empty, whole-block (`K1`) and partial (`K2`) final blocks.
    for len in [0, 16, 17, 32] {
        if let Ok(key) = cmac::Key::new(cmac::AES_256, &secret[..32])
            && let Ok(tag) = cmac::sign(&key, secret[32..].get(..len).unwrap_or_default())
        {
            let ok = crate::platform::ct::bytes_equal(tag.as_ref(), &secret[..16]);
            fold(&mut out, tag.as_ref());
            fold(&mut out, &[ok.bit()]);
        }
    }
    out
}

#[inline(never)]
fn op_key_wrap(secret: &[u8; 64]) -> [u8; 32] {
    let mut data = [[0u8; 8]; 4];
    data.as_flattened_mut().copy_from_slice(&secret[32..]);
    let ok = key_wrap::audit_round_trip(&secret[..16], &mut data);
    let mut out = [0; 32];
    fold(&mut out, data.as_flattened());
    fold(&mut out, &[ok.bit()]);
    out
}

/// KWP's unwrap checks the length and padding it recovers on masks.
#[inline(never)]
fn op_kwp(secret: &[u8; 64]) -> [u8; 32] {
    let mut data = [[0u8; 8]; 4];
    data.as_flattened_mut().copy_from_slice(&secret[32..]);
    let (ok, len) = key_wrap::audit_padded_round_trip(&secret[..16], 27, &mut data);
    let mut out = [0; 32];
    fold(&mut out, data.as_flattened());
    fold(&mut out, &[ok.bit()]);
    fold(&mut out, &len.to_le_bytes());
    out
}

#[inline(never)]
fn op_gmac(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    for len in [0, 1, 17, 32] {
        let nonce = aead::Nonce::assume_unique_for_key(*public.first_chunk().unwrap_or(&[0; 12]));
        if let Ok(key) = gmac::Key::new(gmac::AES_256, &secret[..32])
            && let Ok(tag) = gmac::sign(&key, nonce, secret[32..].get(..len).unwrap_or_default())
        {
            let ok = crate::platform::ct::bytes_equal(tag.as_ref(), &secret[..16]);
            fold(&mut out, tag.as_ref());
            fold(&mut out, &[ok.bit()]);
        }
    }
    out
}

/// UMAC key setup, signing and verification over a secret key and message;
/// the nonce is public.
#[inline(never)]
fn op_umac(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let nonce = public.get(..8).unwrap_or_default();
    for (algorithm, len) in [(&umac::UMAC_64, 0), (&umac::UMAC_128, 33)] {
        if let Ok(key) = umac::Key::new(algorithm, &secret[..umac::KEY_LEN]) {
            let msg = secret[16..].get(..len).unwrap_or_default();
            if let Ok(tag) = umac::sign(&key, nonce, msg) {
                fold(&mut out, tag.as_ref());
            }
            let ok = umac::verify(&key, nonce, msg, &secret[48..]).is_ok();
            fold(&mut out, &[u8::from(ok)]);
        }
    }
    out
}

/// TLS 1.2 CBC records opened under secret keys: the plaintext, padding and
/// MAC are secret, the record's length public. Both block sizes and every
/// MAC; a random record exercises the same path as a valid one.
#[inline(never)]
fn op_tls_cbc(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use crate::tls_cbc::{self, Header, OpeningKey};
    let mut out = [0; 32];
    let header = Header {
        seq: u64::from_le_bytes(cycled(public)),
        content_type: 23,
        version: 0x0303,
    };
    for (algorithm, body_len) in [
        (&tls_cbc::AES_128_CBC_SHA, 32),
        (&tls_cbc::AES_256_CBC_SHA256, 304),
        (&tls_cbc::AES_256_CBC_SHA384, 64),
        (&tls_cbc::DES_EDE3_CBC_SHA, 280),
    ] {
        let mac_key = cycled::<48>(secret);
        let mac_key = mac_key.get(..algorithm.mac_key_len()).unwrap_or_default();
        let enc_key = cycled::<32>(&secret[16..]);
        let enc_key = enc_key.get(..algorithm.enc_key_len()).unwrap_or_default();
        let Ok(key) = OpeningKey::new(algorithm, mac_key, enc_key) else {
            continue;
        };
        let iv_len = algorithm.record_iv_len();
        let mut record = [0; 320];
        for (i, r) in record.iter_mut().enumerate() {
            *r = if i < iv_len {
                public.get(i).copied().unwrap_or_default()
            } else {
                secret.get(i & 63).copied().unwrap_or_default()
            };
        }
        let record = record
            .get_mut(..iv_len.wrapping_add(body_len))
            .unwrap_or_default();
        if let Ok(fragment) = key.open_in_place(header, record) {
            fold(&mut out, fragment);
        }
    }
    out
}

/// KMAC over a secret key and message, and cSHAKE over a secret input.
#[inline(never)]
fn op_kmac_cshake(secret: &[u8; 64]) -> [u8; 32] {
    let mut out = [0; 32];
    let key = kmac::Key::new(&kmac::KMAC256, &secret[..32], b"audit");
    let mut tag = [0; 32];
    if kmac::sign(&key, &secret[32..], &mut tag).is_ok() {
        fold(&mut out, &tag);
    }
    let mut xof = XofContext::new_cshake(&SHAKE256, b"", b"audit");
    xof.update(secret);
    xof.finish().squeeze(&mut tag);
    fold(&mut out, &tag);
    out
}

#[inline(never)]
fn kernel_fe_mul(a: Fe, b: Fe) -> Fe {
    a * b
}

#[inline(never)]
const fn kernel_fe_square(a: Fe) -> Fe {
    a.square()
}

#[inline(never)]
fn kernel_fe_add_sub(a: Fe, b: Fe) -> Fe {
    (a + b - a.negate()).relax().mul_121666()
}

/// The ladder's conditional swap of two `(X : Z)` pairs.
#[inline(never)]
fn kernel_fe_swap(a: Fe, b: Fe, choice: Choice) -> (Fe, Fe) {
    let (mut x, mut y) = ((a, b), (b, a));
    cswap(&mut x, &mut y, Blinded::new(choice.bit(), 0));
    (x.0, y.1)
}

#[inline(never)]
const fn kernel_fe_encode(a: Fe) -> [u8; 32] {
    Fe::from_bytes(&a.to_bytes()).to_bytes()
}

#[inline(never)]
fn kernel_ladder_step(x1: Fe, p2: (Fe, Fe), p3: (Fe, Fe)) -> ((Fe, Fe), (Fe, Fe)) {
    ladder_step(x1, p2, p3)
}

#[inline(never)]
fn kernel_scalar_mul_add(a: Scalar, b: Scalar, c: Scalar) -> Scalar {
    a * b + c
}

#[inline(never)]
fn kernel_scalar_reduce(wide: &[u8; 64]) -> Scalar {
    Scalar::from_bytes_wide(wide)
}

#[inline(never)]
fn kernel_point_add_double(p: Point, q: Point) -> Point {
    (p + q).double()
}

#[inline(never)]
fn kernel_point_select(p: Point, q: Point, choice: Choice) -> Point {
    Point::select(&p, &q, choice)
}

#[inline(never)]
fn op_select_signed(row: &[Niels; 8], digit: i8) -> Niels {
    edwards::select_signed(row, digit)
}

/// A digit in [-8, 7] from a secret byte.
const fn digit(byte: u8) -> i8 {
    (byte & 0x0f).cast_signed().wrapping_sub(8)
}

#[inline(never)]
fn op_point_mul(s: Scalar) -> Point {
    Point::mul_base(s)
}

#[inline(never)]
fn op_x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, point, &dit::enable())
}

#[inline(never)]
fn op_x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    x25519_base(scalar, &dit::enable())
}

/// Key derivation and hedged signing; the message is public, the noise
/// secret.
#[inline(never)]
fn op_ed25519(seed: &[u8; 32], msg: &[u8; 32]) -> [u8; 32] {
    let dit = dit::enable();
    let secret = ExpandedSecret::from_seed(seed, &dit);
    let public_key = secret.public_key(&dit);
    let noise = seed.map(|b| b.rotate_left(3));
    let [r, s] = halves(&secret.sign_hedged(&public_key, msg, &noise, &dit));
    let mut out = public_key;
    out.iter_mut()
        .zip(r.iter().zip(&s))
        .for_each(|(o, (r, s))| *o ^= r ^ s);
    // Verification's variable-time double-base multiplication, on public
    // operands, so asm-audit sees its code.
    let scalar = Scalar::from_bytes_mod_order(msg);
    let point = Point::mul_base_affine(scalar);
    let sum = Point::vartime_mul_double_base(scalar, scalar, point);
    out[0] ^= edwards::encode_affine(sum)[0];
    out
}

/// Every hash family on a secret message of public length.
#[inline(never)]
fn op_hashes(msg: &[u8; 64]) -> [u8; 32] {
    let mut out = [0; 32];
    for algorithm in [
        &digest::MD5_FOR_LEGACY_USE_ONLY,
        &digest::RIPEMD160,
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        &SHA256,
        &SHA512,
        &SHA3_256,
        &digest::BLAKE2B_512,
        &digest::BLAKE2S_256,
        &digest::ASCON_HASH256,
        &digest::SM3,
    ] {
        let digest = digest::digest(algorithm, msg);
        out.iter_mut()
            .zip(digest.as_ref())
            .for_each(|(o, d)| *o ^= d);
    }
    let mut xof = XofContext::new(&SHAKE128);
    xof.update(msg);
    let mut stream = [0; 32];
    xof.finish().squeeze(&mut stream);
    out.iter_mut().zip(stream).for_each(|(o, d)| *o ^= d);
    for mut xof in core::iter::once(AsconXofContext::new_xof128())
        .chain(AsconXofContext::new_cxof128(&msg[..16]))
    {
        xof.update(msg);
        xof.finish().squeeze(&mut stream);
        out.iter_mut().zip(stream).for_each(|(o, d)| *o ^= d);
    }

    // Four and eight states at once, across a block boundary.
    let mut four = ParallelXofContext::<4>::new(&SHAKE128);
    let _ = four.update([msg, msg, msg, msg]);
    let mut eight = ParallelXofContext::<8>::new(&SHAKE256);
    let _ = eight.update([&msg[..]; 8]);
    let mut streams = [[0u8; 200]; 8];
    {
        let [a, b, c, d, ..] = &mut streams;
        let _ = four.finish().squeeze([a, b, c, d]);
    }
    let _ = eight
        .finish()
        .squeeze(streams.each_mut().map(|s| &mut s[..]));
    for stream in &streams {
        fold(&mut out, stream);
    }
    out
}

/// `bytes` repeated to fill `N`.
fn cycled<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.iter_mut()
        .zip(bytes.iter().cycle())
        .for_each(|(o, &b)| *o = b);
    out
}

fn fold_slice(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    fold(&mut out, bytes);
    out
}

fn be_bytes<F: Field>(x: &F) -> [u8; 32] {
    fold_slice(&x.to_be())
}

fn affine_x<C: Curve>(p: WPoint<C>) -> [u8; 32] {
    be_bytes(&p.to_affine().0.x)
}

#[inline(never)]
fn kernel_p256_fe(a: p256::Fe, b: p256::Fe) -> p256::Fe {
    a.mul(&b).add(&a.square()).sub(&b.negate())
}

#[inline(never)]
fn kernel_p521_fe(a: p521::Fe, b: p521::Fe) -> p521::Fe {
    a.mul(&b).add(&a.square()).sub(&b.negate())
}

#[inline(never)]
fn kernel_p448_fe(a: Fe448, b: Fe448) -> Fe448 {
    a.mul(&b).add(&a.square()).sub(&b.negate())
}

/// Complete addition and doubling for `a = -3`.
#[inline(never)]
fn kernel_p256_point(p: WPoint<P256>, q: WPoint<P256>) -> WPoint<P256> {
    WPoint::select(&p.add(&q).double(), &q, Choice::from_bit(0))
}

/// Complete addition and doubling for `a = 0`.
#[inline(never)]
fn kernel_secp256k1_point(p: WPoint<Secp256k1>, q: WPoint<Secp256k1>) -> WPoint<Secp256k1> {
    p.add(&q).double()
}

#[inline(never)]
fn kernel_p448_ladder_step(
    x1: Fe448,
    p2: (Fe448, Fe448),
    p3: (Fe448, Fe448),
) -> ((Fe448, Fe448), (Fe448, Fe448)) {
    ladder_step(x1, p2, p3)
}

#[inline(never)]
fn kernel_ed448_point(p: Point448, q: Point448) -> Point448 {
    Point448::select(&p.add(&q).double(), &q, Choice::from_bit(0))
}

#[inline(never)]
fn kernel_p256_scalar(a: p256::Scalar, b: p256::Scalar, c: p256::Scalar) -> p256::Scalar {
    a.mul(&b).add(&c)
}

#[inline(never)]
fn kernel_ed448_scalar(a: Scalar448, b: Scalar448, c: Scalar448) -> Scalar448 {
    a.mul(&b).add(&c)
}

/// ECDH's secret step on every curve: `[d]Q` for a secret `d`, and its
/// x-coordinate. The peer point is public.
#[inline(never)]
fn op_ecdh(secret: &[u8; 64]) -> [u8; 32] {
    fn on<C: Curve>(secret: &[u8; 64], out: &mut [u8; 32]) {
        let d = cycled::<66>(secret);
        let (shared, _) = shared_point::<C>(
            d.get(..C::Scalar::LEN).unwrap_or_default(),
            &C::G,
            &dit::enable(),
        );
        fold(out, &be_bytes(&shared.x));
    }
    let mut out = [0; 32];
    on::<P256>(secret, &mut out);
    on::<P384>(secret, &mut out);
    on::<P521>(secret, &mut out);
    on::<Secp256k1>(secret, &mut out);
    on::<BrainpoolP256R1>(secret, &mut out);
    on::<BrainpoolP384R1>(secret, &mut out);
    on::<BrainpoolP512R1>(secret, &mut out);
    on::<Sm2>(secret, &mut out);
    out
}

/// ECDSA signing's secret steps on every curve: the hedged RFC 6979 nonce
/// from the key and noise, then `(r, s)`. The message hash is public.
#[inline(never)]
fn op_ecdsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    fn on<C: Curve>(secret: &[u8; 64], public: &[u8; 32], out: &mut [u8; 32]) {
        let key = cycled::<66>(secret);
        let key = key.get(..C::Scalar::LEN).unwrap_or_default();
        let (private, _) = C::Scalar::from_be_ct(key);
        let hash = C::Scalar::reduce_be(public);
        let mut drbg = HmacDrbg::new(&SHA256);
        drbg.update(&[secret, key, public]);
        let (nonce, _) = candidate::<C>(&mut drbg);
        let (r, s) = sign_with_nonce::<C>(&private, &nonce, &hash, &dit::enable());
        fold(out, &be_bytes(&r));
        fold(out, &be_bytes(&s));
    }
    let mut out = [0; 32];
    on::<P256>(secret, public, &mut out);
    on::<P384>(secret, public, &mut out);
    on::<P521>(secret, public, &mut out);
    on::<Secp256k1>(secret, public, &mut out);
    on::<BrainpoolP256R1>(secret, public, &mut out);
    on::<BrainpoolP384R1>(secret, public, &mut out);
    on::<BrainpoolP512R1>(secret, public, &mut out);
    out
}

/// SM2 signing with a secret key and hedge over a public digest; encryption
/// of a secret message with a secret `k` to `G`; then decryption with `k`
/// as the private key and `G` as `C1`, which gives the same shared point,
/// of that ciphertext, public once sent, and of a forgery. Decoding `C1` is
/// variable time on public bytes, so it stays out.
#[inline(never)]
fn op_sm2(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let dit = dit::enable();
    let (key, k) = secret.split_at(32);
    let mut out = [0; 32];
    let e = digest::digest(&digest::SM3, public);
    let mut sig = [[0; 32]; 2];
    let [r, s] = &mut sig;
    let signed = sm2::dsa::sign(key, &e, Some(k), r, s, &dit).is_some();
    fold(&mut out, sig.as_flattened());
    fold(&mut out, &[u8::from(signed)]);

    let msg = &secret[7..47];
    let mut ciphertext = [0; sm2::pke::OVERHEAD + 40];
    if let Ok(zero) = sm2::pke::encrypt_with(k, &Sm2::G, msg, &mut ciphertext, &dit) {
        fold(&mut out, &[zero.bit()]);
    }
    fold(&mut out, &ciphertext);
    unpoison(&mut ciphertext);
    let mut plaintext = [0; 40];
    for forge in [0, 1] {
        if let Some(last) = ciphertext.last_mut() {
            *last ^= forge;
        }
        let (c3, c2) = ciphertext[65..].split_at(32);
        let opened = sm2::pke::decrypt_with(k, &Sm2::G, c3, c2, &mut plaintext, &dit).is_ok();
        fold(&mut out, &plaintext);
        fold(&mut out, &[u8::from(opened)]);
    }
    out
}

#[inline(never)]
fn op_x448(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let scalar = cycled::<56>(secret);
    let dit = dit::enable();
    let mut out = fold_slice(&curve448::x448(&scalar, &cycled(public), &dit));
    fold(&mut out, &curve448::x448_base(&scalar, &dit));
    out
}

/// Key derivation and hedged signing; the message is public, the noise
/// secret.
#[inline(never)]
fn op_ed448(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let dit = dit::enable();
    let secret_key = curve448::ed448::ExpandedSecret::from_seed(&cycled(secret), &dit);
    let public_key = secret_key.public_key(&dit);
    let noise = cycled::<57>(&secret[7..]);
    let mut out = fold_slice(&public_key);
    fold(
        &mut out,
        &secret_key.sign_hedged(&public_key, public, &noise, &dit),
    );
    out
}

/// HMAC on a secret key and message, and HKDF from a secret.
#[inline(never)]
fn op_mac_kdf(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    struct Len;
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            80
        }
    }
    let mut out = [0; 32];
    for algorithm in [
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        hmac::HMAC_SHA256,
        hmac::HMAC_SHA3_256,
        hmac::HMAC_SM3,
    ] {
        let key = hmac::Key::new(algorithm, &secret[..32]);
        fold(&mut out, hmac::sign(&key, &secret[32..]).as_ref());
    }
    for algorithm in [&blake2::BLAKE2B, &blake2::BLAKE2S] {
        if let Ok(key) = blake2::Key::new(algorithm, &secret[..32], 32) {
            let tag = blake2::sign(&key, &secret[32..]);
            fold(&mut out, tag.as_ref());
        }
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, public).extract(secret);
    let mut okm = [0; 80];
    if let Ok(expanded) = prk.expand(&[public], Len) {
        let _ = expanded.fill(&mut okm);
    }
    fold(&mut out, &okm);
    out
}

/// Argon2i over a secret password, for two passes, the second combining
/// into memory by XOR; the salt and parameters are public. Argon2d and
/// Argon2id index memory by the password, by design.
#[inline(never)]
fn op_argon2i(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut memory = [argon2::Block::ZERO; 16];
    if let Ok(params) = argon2::Params::new(16, 2, 2) {
        let _ = argon2::Argon2::new(&argon2::ARGON2I, params)
            .with_secret_key(&secret[32..])
            .derive(public, &secret[..32], &mut out, &mut memory);
    }
    out
}

/// RSA signing's secret step (RFC 8017 §5.1.2): both CRT exponentiations,
/// with their Montgomery set-up, Garner's recombination, and blinding's
/// inversion, on odd 1024-bit moduli and exponents made from the secret.
/// Primality does not matter to timing; the key checks and the public
/// self-check are left out. The input is public.
#[inline(never)]
fn op_rsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let [s0, s1] = halves(secret);
    let limbs = |seed: &[u8], top: u8, bottom: u8| {
        let mut be = cycled::<128>(seed);
        if let Some((first, rest)) = be.split_first_mut() {
            *first = *first & 0x7f | top;
            if let Some(last) = rest.last_mut() {
                *last |= bottom;
            }
        }
        words_from_be::<PRIME_LIMBS>(&be)
    };
    let (p, q) = (limbs(&s0, 0x80, 1), limbs(&s1, 0x80, 1));
    let (dp, dq, q_inv) = (limbs(&s1, 0, 1), limbs(&s0, 0, 1), limbs(secret, 0, 0));
    let crt = Crt::new([&p, &q], [&dp, &dq], &q_inv, 1024);
    let m = crt.private_op(
        &words_from_be::<N_LIMBS>(&cycled::<256>(public)),
        &dit::enable(),
    );
    let mut out = [0; 256];
    words_to_be(&m.0, &mut out);
    let mut out = fold_slice(&out);
    // Blinding's inversion, of a secret below a secret modulus.
    let modulus = Modulus::new(&p, 1024);
    let (inverse, invertible) = modulus.invert(&modulus.reduce_once(&q));
    fold(&mut out, &be_words(&inverse));
    fold(&mut out, &[invertible.bit()]);
    out
}

fn be_words(x: &[u64]) -> [u8; 32] {
    let mut out = [0; 32];
    for word in x {
        fold(&mut out, &word.to_be_bytes());
    }
    out
}

/// RFC 6979 §A.2.2's 2048-bit DSA parameters, an ElGamal group too.
const FFC_P: [u8; 256] = crate::field::hex(concat!(
    "9db6fb5951b66bb6fe1e140f1d2ce5502374161fd6538df1648218642f0b5c48",
    "c8f7a41aadfa187324b87674fa1822b00f1ecf8136943d7c55757264e5a1a44f",
    "fe012e9936e00c1d3e9310b01c7d179805d3058b2a9f4bb6f9716bfe6117c6b5",
    "b3cc4d9be341104ad4a80ad6c94e005f4b993e14f091eb51743bf33050c38de2",
    "35567e1b34c3d6a5c0ceaa1a0f368213c3d19843d0b4b09dcb9fc72d39c8de41",
    "f1bf14d4bb4563ca28371621cad3324b6a2d392145bebfac748805236f5ca2fe",
    "92b871cd8f9c36d3292b5509ca8caa77a2adfc7bfd77dda6f71125a7456fea15",
    "3e433256a2261c6a06ed3693797e7995fad5aabbcfbe3eda2741e375404ae25b",
));
const FFC_Q: [u8; 32] =
    crate::field::hex("f2c3119374ce76c9356990b465374a17f23f9ed35089bd969f61c6dde9998c1f");
const FFC_G: [u8; 256] = crate::field::hex(concat!(
    "5c7ff6b06f8f143fe8288433493e4769c4d988ace5be25a0e24809670716c613",
    "d7b0cee6932f8faa7c44d2cb24523da53fbe4f6ec3595892d1aa58c4328a06c4",
    "6a15662e7eaa703a1decf8bbb2d05dbe2eb956c142a338661d10461c0d135472",
    "085057f3494309ffa73c611f78b32adbb5740c361c9f35be90997db2014e2ef5",
    "aa61782f52abeb8bd6432c4dd097bc5423b285dafb60dc364e8161f4a2a35aca",
    "3a10b1c4d203cc76a470a33afdcbdd92959859abd8b56e1725252d78eac66e71",
    "ba9ae3f1dd2487199874393cd4d832186800654760e1e34c09e4d155179f9ec0",
    "dc4473f996bdce6eed1cabed8b6f116f7ad9cf505df0f998e34ab27514b0ffe7",
));

/// DSA signing (the hedged RFC 6979 nonce, `g^k`, `k^-1` and `s`) with a
/// secret key and noise, and ElGamal decryption (`c1^(p - 1 - x)`, the
/// implicit-rejection key and the padding) with a secret key. Parameters,
/// hash and ciphertext are public.
#[inline(never)]
fn op_ffc(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let [x, z] = halves(secret);
    if let Ok(params) = crate::signature::DsaParameters::new(&FFC_P, &FFC_Q, &FFC_G) {
        let mut rs = [0; 64];
        let hash = digest::digest(&SHA256, public);
        crate::signature::dsa::audit_sign(params, &x, &hash, &z, &mut rs);
        fold(&mut out, &rs);
    }
    // Below `p`, whose top byte is nonzero.
    let x = cycled::<255>(secret);
    let (c1, c2) = (cycled::<255>(public), cycled::<200>(public));
    let mut plaintext = [0; 256];
    crate::elgamal::audit_decrypt(&FFC_P, &FFC_G, &x, [&c1[..], &c2[..]], &mut plaintext);
    fold(&mut out, &plaintext);
    out
}

/// Finite-field DH in `ffdhe2048`: key import (its range check's verdict
/// is revealed), `g^x` and `y^x` with a secret short exponent. The peer key
/// is public.
#[inline(never)]
fn op_dhe(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    // Below `q`: 29 bytes, ffdhe2048's exponent length.
    let x = secret.get(..29).unwrap_or_default();
    if let Ok(key) = crate::dhe::PrivateKey::from_private_key(&crate::dhe::FFDHE2048, x) {
        if let Ok(y) = key.compute_public_key() {
            fold(&mut out, y.as_ref());
        }
        let peer = cycled::<255>(public);
        if let Ok(z) = key.agree(&peer, |z| {
            let mut folded = [0; 32];
            fold(&mut folded, z);
            folded
        }) {
            fold(&mut out, &z);
        }
    }
    out
}

/// RSA decryption's padding checks (RFC 8017 §7.1.2 step 3, §7.2.2 step 3)
/// on a secret block that starts as both schemes require, so the scans run
/// past their first checks. Only the verdict and the message's offset are
/// revealed, as the API does: the timing side of Bleichenbacher's, Manger's
/// and Marvin's attacks. The session-key decoding reveals nothing; implicit
/// rejection, under a secret key, only the offset of its chosen message,
/// which the move of the message into place doesn't reveal either.
#[inline(never)]
fn op_rsa_padding(secret: &[u8; 64]) -> [u8; 32] {
    let mut em = cycled::<256>(secret);
    let [first, second, ..] = &mut em;
    (*first, *second) = (0, 2);
    let (pkcs1_valid, pkcs1_start) = crate::rsa::eme::pkcs1_decode(&em);
    let mut session_key = cycled::<32>(secret);
    crate::rsa::eme::pkcs1_decode_session_key(&em, &mut session_key);
    let mut implicit = em;
    let implicit_start =
        crate::rsa::eme::pkcs1_decode_implicit(&mut implicit, &cycled(&secret[3..]));
    // The result's move into place, by the secret offset.
    crate::rsa::eme::shift_out(&mut implicit, implicit_start);
    let (oaep_valid, oaep_start) = crate::rsa::eme::oaep_decode(&SHA256, b"", &mut em);
    let mut out = fold_slice(&em);
    fold(&mut out, &session_key);
    fold(&mut out, &implicit);
    fold(&mut out, &implicit_start.to_le_bytes()[..2]);
    // Offsets are below 2^16; folding whole `usize`s gets vectorised.
    let ([p0, p1, ..], [o0, o1, ..]) = (pkcs1_start.to_le_bytes(), oaep_start.to_le_bytes());
    fold(
        &mut out,
        &[pkcs1_valid.bit(), oaep_valid.bit(), p0, p1, o0, o1],
    );
    out
}

/// ML-KEM key generation from secret seeds, encapsulation of a secret
/// message, and decapsulation of that ciphertext and of a forged one
/// (implicit rejection), on every parameter set. Ciphertexts are public.
#[inline(never)]
fn op_ml_kem(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use mlkem::ParameterSet::{MlKem512, MlKem768, MlKem1024};
    let [d, z] = halves(secret);
    let m = cycled::<32>(&secret[5..]);
    let mut out = [0; 32];
    for set in [MlKem512, MlKem768, MlKem1024] {
        let mut dk = [0; mlkem::MAX_DK_LEN];
        let dk = dk.get_mut(..set.dk_len()).unwrap_or_default();
        let mut ek = mlkem::PublicKey::new();
        set.keygen(&d, &z, dk, &mut ek, &dit::enable());
        let mut c = [0; mlkem::MAX_CT_LEN];
        let c = c.get_mut(..set.ct_len()).unwrap_or_default();
        fold(&mut out, &set.encaps(&ek, &m, c, &dit::enable()));
        declassify(c);
        let secret = set.decaps(dk, &ek, c, &dit::enable());
        fold(&mut out, &secret.unwrap_or_default());
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        let secret = set.decaps(dk, &ek, c, &dit::enable());
        fold(&mut out, &secret.unwrap_or_default());
    }
    out
}

/// NTRU Prime key generation and encapsulation on secret randomness (SHAKE256
/// of a seed), and decapsulation of that ciphertext and of a forged one
/// (implicit rejection), on every parameter set. Keys and ciphertexts are
/// public.
#[inline(never)]
fn op_ntru_prime(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    struct Shake(crate::keccak::sponge::Squeeze<{ crate::keccak::sponge::RATE_256 }>);
    impl ntruprime::Randomness for Shake {
        fn fill(&mut self, out: &mut [u8]) {
            self.0.squeeze(out);
        }
    }
    let [seed, encapsulation_seed] = halves(secret);
    let mut out = [0; 32];
    for set in ntruprime::ParameterSet::ALL {
        let params = set.params();
        let mut sk = [0; ntruprime::MAX_SK_LEN];
        let sk = sk.get_mut(..params.sk_len()).unwrap_or_default();
        params.keygen(&mut Shake(crate::keccak::sponge::shake256(&[&seed])), sk);
        let (mut pk, mut cache) = ([0; ntruprime::MAX_PK_LEN], [0; 32]);
        if let Some((key, hash)) = params.public_parts(sk) {
            crate::platform::array::copy(&mut pk, key);
            cache = *hash;
        }
        let pk = pk.get_mut(..params.pk_len()).unwrap_or_default();
        declassify(pk);
        declassify(&mut cache);
        let mut c = [0; ntruprime::MAX_CT_LEN];
        let c = c.get_mut(..params.ct_len()).unwrap_or_default();
        let mut rng = Shake(crate::keccak::sponge::shake256(&[&encapsulation_seed]));
        fold(&mut out, &params.encap(&mut rng, pk, &cache, c));
        declassify(c);
        fold(&mut out, &params.decap(sk, c));
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        fold(&mut out, &params.decap(sk, c));
    }
    out
}

/// HQC key generation from a secret seed, encapsulation of secret `m` and
/// salt, and decapsulation of that ciphertext and of a forged one (implicit
/// rejection), on every parameter set. Keys and ciphertexts are public.
#[inline(never)]
fn op_hqc(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let [seed, _] = halves(secret);
    let randomness = cycled::<{ hqc::MAX_K + hqc::SALT_LEN }>(&secret[32..]);
    let mut out = [0; 32];
    for set in hqc::ParameterSet::ALL {
        let params = set.params();
        let mut ek = [0; hqc::MAX_EK_LEN];
        let ek = ek.get_mut(..params.ek_len()).unwrap_or_default();
        let mut key = hqc::Secret::EMPTY;
        params.keygen(&seed, ek, &mut key);
        declassify(ek);
        let ek_hash = hqc::hash_ek(ek);
        let (m, salt) = randomness.split_at(params.k());
        let salt = salt.get(..hqc::SALT_LEN).unwrap_or_default();
        let mut c = [0; hqc::MAX_CT_LEN];
        let c = c.get_mut(..params.ct_len()).unwrap_or_default();
        fold(&mut out, &params.encaps(ek, &ek_hash, m, salt, c));
        declassify(c);
        fold(&mut out, &params.decaps(ek, &ek_hash, &key, c));
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        fold(&mut out, &params.decaps(ek, &ek_hash, &key, c));
    }
    out
}

/// ML-DSA key generation from a secret seed, hedged signing of a public
/// message, and the private key's consistency check, on every parameter
/// set.
#[inline(never)]
fn op_ml_dsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use mldsa::ParameterSet::{MlDsa44, MlDsa65, MlDsa87};
    let [xi, rnd] = halves(secret);
    let mut out = [0; 32];
    for set in [MlDsa44, MlDsa65, MlDsa87] {
        let (mut pk, mut sk) = ([0; mldsa::MAX_PK_LEN], [0; mldsa::MAX_SK_LEN]);
        let pk = pk.get_mut(..set.pk_len()).unwrap_or_default();
        let sk = sk.get_mut(..set.sk_len()).unwrap_or_default();
        set.keygen(&xi, pk, sk, &dit::enable());
        let mu = mldsa::message_representative(mldsa::secret_key_hash(sk), &[], public);
        let mut sig = [0; MlDsa87.sig_len()];
        let sig = sig.get_mut(..set.sig_len()).unwrap_or_default();
        let signed = set.sign(sk, &mu.unwrap_or([0; 64]), &rnd, sig, &dit::enable());
        fold(&mut out, sig);
        fold(
            &mut out,
            &[
                u8::from(signed),
                u8::from(set.public_key(sk, pk, &dit::enable())),
            ],
        );
    }
    out
}

/// SLH-DSA key generation from secret `SK.seed` and `SK.prf` (`PK.seed` is
/// public), and randomized signing of a public message. [`run`] covers the
/// SHA-256, SHA-512 and SHAKE256 instances, on the fast sets, as Valgrind is
/// slow. Signs into `sig`.
#[inline(never)]
fn op_slh_dsa(
    set: slhdsa::ParameterSet,
    secret: &[u8; 64],
    public: &[u8; 32],
    sig: &mut [u8],
) -> [u8; 32] {
    let mut out = [0; 32];
    let n = set.n();
    let mut seed = cycled::<{ slhdsa::MAX_SEED_LEN }>(secret);
    if let Some(pk_seed) = seed.get_mut(n.wrapping_mul(2)..) {
        pk_seed.iter_mut().zip(public).for_each(|(s, &p)| *s = p);
    }
    let mut sk = [0; 128];
    let sk = sk.get_mut(..set.sk_len()).unwrap_or_default();
    set.keygen(
        seed.get(..set.seed_len()).unwrap_or_default(),
        sk,
        &dit::enable(),
    );
    let sig = sig.get_mut(..set.sig_len()).unwrap_or_default();
    let addrnd = secret.get(32..32usize.wrapping_add(n)).unwrap_or_default();
    set.sign(sk, &[&[0, 0], public], addrnd, sig, &dit::enable());
    fold(&mut out, sig);
    out
}

/// The DRBG tree on secret seeds: the root's `HMAC_DRBG` and a leaf's
/// `CTR_DRBG` through instantiate, reseed and generate, and the jitter
/// source's health tests on secret samples.
#[inline(never)]
fn op_drbg(secret: &[u8; 64]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut root = HmacDrbg::instantiate(&SHA512, &[secret]);
    root.reseed(secret, &[]);
    root.generate(&mut out, &[]);
    let mut leaf = CtrDrbg::instantiate(&cycled(secret));
    leaf.reseed(&cycled(&out));
    let mut block = [0; 40];
    leaf.generate(&mut block, None);
    fold(&mut out, &block);
    let samples = secret
        .as_chunks::<8>()
        .0
        .iter()
        .map(|s| u64::from_le_bytes(*s));
    if let Some(first) = out.first_mut() {
        *first ^= u8::from(jitter::health_passes(samples));
    }
    out
}

/// Raw samples of [`Drbg`](crate::rand::Drbg)'s CPU-jitter noise source,
/// `accesses` memory updates each, for SP 800-90B assessment. `false`
/// where there is no cycle counter.
pub fn jitter_samples(out: &mut [u64], accesses: usize) -> bool {
    jitter::samples(out, accesses)
}

/// The jitter source's memory updates per sample.
pub const JITTER_ACCESSES: usize = jitter::ACCESSES;

/// Raw samples per bit of min-entropy the jitter source credits.
pub const JITTER_SAMPLES_PER_BIT: u32 = jitter::SAMPLES_PER_BIT;

/// One full output of the jitter entropy source: its health tests and
/// conditioning over every sample. `false` if a health test failed.
#[must_use]
pub fn jitter_entropy() -> bool {
    let mut out = [0; jitter::OUTPUT_LEN];
    jitter::entropy(&mut out).is_ok()
}

#[cfg(all(debug_assertions, feature = "std"))]
static DECLASSIFIED: std::sync::Mutex<std::collections::BTreeSet<(&str, u32)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Notes a `declassify` call site as run, for `scripts/ct.sh`'s check of
/// which sites the audit reaches.
#[cfg(all(debug_assertions, feature = "std"))]
pub(crate) fn record_declassify(site: &'static core::panic::Location<'static>) {
    if let Ok(mut sites) = DECLASSIFIED.lock() {
        sites.insert((site.file(), site.line()));
    }
}

/// The `declassify` call sites run so far, as file and line.
#[cfg(all(debug_assertions, feature = "std"))]
#[must_use]
pub fn declassified() -> std::vec::Vec<(&'static str, u32)> {
    DECLASSIFIED
        .lock()
        .map(|sites| sites.iter().copied().collect())
        .unwrap_or_default()
}
