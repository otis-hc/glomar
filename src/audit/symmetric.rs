//! Block ciphers and their modes, AEADs, MACs, hashes, KDFs and the DRBGs.

use super::{cycled, fold, unpoison};
use crate::block::BlockCipher;
use crate::digest::{
    AsconXofContext, ParallelXofContext, SHA3_256, SHA256, SHA512, SHAKE128, SHAKE256, XofContext,
};
use crate::hazmat::salsa;
use crate::rand::ctr_drbg::CtrDrbg;
use crate::rand::hmac_drbg::HmacDrbg;
use crate::rand::jitter;
use crate::{
    aead, aes, argon2, blake2, chacha, cipher, cmac, digest, gmac, hkdf, hmac, key_wrap, kmac,
    poly1305, polyval, umac,
};

#[inline(never)]
pub(super) const fn kernel_aes_sbox(planes: [u64; 8]) -> [u64; 8] {
    aes::sbox(planes)
}

/// Eight 64-bit planes from `secret`, and 32 bytes back from them.
pub(super) fn planes(secret: &[u8; 64]) -> [u64; 8] {
    let mut planes = [0; 8];
    for (plane, bytes) in planes.iter_mut().zip(secret.as_chunks::<8>().0) {
        *plane = u64::from_le_bytes(*bytes);
    }
    planes
}

pub(super) fn plane_bytes(planes: [u64; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (o, plane) in out.as_chunks_mut::<8>().0.iter_mut().zip(planes) {
        *o = plane.to_le_bytes();
    }
    out
}

#[inline(never)]
pub(super) fn kernel_polyval_soft(secret: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn op_aes_soft(secret: &[u8; 64]) -> [u8; 32] {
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
pub(super) fn op_aes(secret: &[u8; 64]) -> [u8; 32] {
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
/// verdict stays secret. Associated data is public where the AEAD takes any.
#[inline(never)]
pub(super) fn op_aead(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    for algorithm in [
        &aead::AES_256_GCM,
        &aead::XAES_256_GCM,
        &aead::CAMELLIA_128_GCM,
        &aead::CAMELLIA_192_CCM_8,
        &aead::CAMELLIA_256_OCB,
        &aead::CAMELLIA_192_EAX,
        &aead::TWOFISH_256_GCM,
        &aead::TWOFISH_256_OCB,
        &aead::TWOFISH_256_EAX,
        &aead::SM4_GCM,
        &aead::SM4_CCM,
        &aead::ARIA_128_GCM,
        &aead::SEED_GCM,
        &aead::SEED_CCM,
        &aead::KUZNYECHIK_MGM,
        &aead::MAGMA_MGM,
        &aead::AES_128_GCM_SIV,
        &aead::AES_128_CCM_13_8,
        &aead::AES_192_OCB,
        &aead::AES_SIV_CMAC_256,
        &aead::AES_128_EAX,
        &aead::CHACHA20_POLY1305,
        &aead::XCHACHA20_POLY1305,
        &aead::XSALSA20_POLY1305,
        &aead::SALSA20_POLY1305,
        &aead::AEGIS_128L,
        &aead::AEGIS_128X2,
        &aead::AEGIS_128X4,
        &aead::AEGIS_256,
        &aead::AEGIS_256X2,
        &aead::AEGIS_256X4,
        &aead::ASCON_AEAD128,
        &aead::ASCON_AEAD128_NONCE_MASKING_TAGLEN64,
    ] {
        let Ok(key) = aead::UnboundKey::new(
            algorithm,
            secret.get(..algorithm.key_len()).unwrap_or_default(),
        ) else {
            continue;
        };
        // MGM takes only nonces whose first bit is clear.
        let mut iv = *public;
        iv[0] &= 0x7f;
        let nonce = || {
            aead::Nonce::try_assume_unique_for_key(
                iv.get(..algorithm.nonce_len()).unwrap_or_default(),
            )
        };
        let aad = if algorithm.max_aad_len() == 0 {
            &[][..]
        } else {
            public.get(..7).unwrap_or_default()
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
            let Ok(tag) = key.seal(n1.as_ref(), aad, data) else {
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
            let ok = key.open_choice(n2.as_ref(), aad, data, &tag);
            fold(&mut out, data);
            let rejected = key.open_choice(n3.as_ref(), aad, data, &forged);
            fold(&mut out, tag.as_ref());
            fold(&mut out, &[ok.bit(), rejected.bit()]);
        }
    }
    out
}

/// AES-CBC-HMAC-SHA2, secretstream and `NaCl` boxes, sealing and opening
/// secret messages under secret keys, then a forgery; associated data is
/// public, verdicts stay secret. IVs, headers and the ephemeral key come
/// from the inputs, as the RNG's thread-local setup allocates.
#[inline(never)]
pub(super) fn op_aead_constructions(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use crate::aead::{Aad, cbc_hmac, secretstream};
    use crate::agreement::{PrivateKey, X25519};
    use crate::crypto_box;
    let mut out = [0; 32];
    let message = || Buffer::from_iter(secret.iter().rev().take(37));
    let aad = || Aad::from(public.get(..7).unwrap_or_default());

    for algorithm in [
        &cbc_hmac::AES_128_CBC_HMAC_SHA_256,
        &cbc_hmac::AES_192_CBC_HMAC_SHA_384,
        &cbc_hmac::AES_256_CBC_HMAC_SHA_512,
    ] {
        let Ok(key) = cbc_hmac::Key::new(
            algorithm,
            secret.get(..algorithm.key_len()).unwrap_or_default(),
        ) else {
            continue;
        };
        let mut sealed = message();
        let iv = *public.first_chunk().unwrap_or(&[0; cbc_hmac::IV_LEN]);
        if key.seal_with_iv(&iv, aad().as_ref(), &mut sealed).is_err() {
            continue;
        }
        let mut forged = sealed;
        if let Ok(opened) = key.open_in_place(&iv, aad(), sealed.as_mut()) {
            fold(&mut out, opened);
        }
        forge(&mut out, forged.as_mut());
        let _ = key.open_in_place(&iv, aad(), forged.as_mut());
    }

    let stream_key = secret.first_chunk().unwrap_or(&[0; secretstream::KEY_LEN]);
    let header = public
        .first_chunk()
        .unwrap_or(&[0; secretstream::HEADER_LEN]);
    let mut sealing = secretstream::SealingStream::with_header(stream_key, header);
    if let Ok(mut opening) = secretstream::OpeningStream::new(stream_key, header) {
        for tag in [
            secretstream::MessageTag::Rekey,
            secretstream::MessageTag::Final,
        ] {
            let mut sealed = message();
            if sealing
                .seal_in_place_append_tag(tag, aad(), &mut sealed)
                .is_err()
            {
                continue;
            }
            // A failed open leaves the stream as it was.
            let mut forged = sealed;
            forge(&mut out, forged.as_mut());
            let _ = opening.open_in_place(aad(), forged.as_mut());
            if let Ok((_, opened)) = opening.open_in_place(aad(), sealed.as_mut()) {
                fold(&mut out, opened);
            }
        }
        sealing.rekey();
        opening.rekey();
    }

    let private_key = cycled::<32>(secret.get(32..).unwrap_or_default());
    let Ok(recipient) = PrivateKey::from_private_key(&X25519, &private_key) else {
        return out;
    };
    let Ok(public_key) = recipient.compute_public_key() else {
        return out;
    };
    let mut public_key = cycled::<32>(public_key.as_ref());
    unpoison(&mut public_key);
    let ephemeral_key = cycled::<32>(secret.get(16..48).unwrap_or_default());
    let Ok(ephemeral) = PrivateKey::from_private_key(&X25519, &ephemeral_key) else {
        return out;
    };
    let mut sealed = message();
    if crypto_box::seal_in_place_with(ephemeral, &public_key, &mut sealed).is_ok() {
        let mut forged = sealed;
        if let Ok(opened) = crypto_box::open_in_place(&recipient, sealed.as_mut()) {
            fold(&mut out, opened);
        }
        forge(&mut out, forged.as_mut());
        let _ = crypto_box::open_in_place(&recipient, forged.as_mut());
    }
    if let Ok(key) = crypto_box::precompute(&recipient, public.as_slice())
        && let Ok(nonce) =
            aead::Nonce::try_assume_unique_for_key(public.get(..24).unwrap_or_default())
    {
        let mut sealed = message();
        if let Ok(tag) = key.seal_in_place_separate_tag(nonce, Aad::empty(), sealed.as_mut()) {
            fold(&mut out, sealed.as_mut());
            fold(&mut out, tag.as_ref());
        }
    }
    out
}

/// Room for a 37-byte message plus the largest overhead (`crypto_box`, 48),
/// so sealing never allocates: asm-audit rejects calls to `malloc`.
#[derive(Clone, Copy)]
struct Buffer {
    bytes: [u8; 96],
    len: usize,
}

impl<'a> FromIterator<&'a u8> for Buffer {
    fn from_iter<I: IntoIterator<Item = &'a u8>>(iter: I) -> Self {
        let mut buffer = Self {
            bytes: [0; 96],
            len: 0,
        };
        buffer.extend(iter);
        buffer
    }
}

impl<'a> Extend<&'a u8> for Buffer {
    fn extend<I: IntoIterator<Item = &'a u8>>(&mut self, iter: I) {
        let free = self.bytes.get_mut(self.len..).unwrap_or_default();
        let written = free.iter_mut().zip(iter).map(|(b, &i)| *b = i).count();
        self.len = self.len.saturating_add(written);
    }
}

impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }
}

/// Folds `sealed` into `out`, then flips its last bit.
fn forge(out: &mut [u8; 32], sealed: &mut [u8]) {
    fold(out, sealed);
    if let Some(last) = sealed.last_mut() {
        *last ^= 1;
    }
}

/// Raw `ChaCha20` and `XChaCha20` over every SIMD group size with a partial
/// block, `HChaCha20`, `Salsa20`, `XSalsa20` and `HSalsa20`, and a Poly1305
/// tag compared in constant time.
#[inline(never)]
pub(super) fn op_chacha_poly1305(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
    // Every group size, then a single block, which the scalar code takes.
    let _ = salsa::xsalsa20(key, xnonce, 0, &mut data);
    let _ = salsa::xsalsa20(key, xnonce, 0, data.get_mut(..64).unwrap_or_default());
    let salsa_nonce = public.first_chunk().unwrap_or(&[0; 8]);
    let _ = salsa::salsa20(key, salsa_nonce, 3, &mut data[..200]);
    fold(&mut out, &data);
    let input = public.first_chunk().unwrap_or(&[0; 16]);
    fold(&mut out, &chacha::hchacha20(key, input));
    fold(&mut out, &salsa::hsalsa20(key, input));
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
pub(super) fn op_cipher(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
        &cipher::KUZNYECHIK,
        &cipher::CAMELLIA_128,
        &cipher::CAMELLIA_192,
        &cipher::CAMELLIA_256,
        &cipher::ARIA_128,
        &cipher::ARIA_192,
        &cipher::ARIA_256,
        &cipher::SEED,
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
        &cipher::MAGMA,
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
pub(super) fn op_cipher_streaming(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn op_threefish(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn op_cmac(secret: &[u8; 64]) -> [u8; 32] {
    let mut out = [0; 32];
    // Empty, whole-block (`K1`) and partial (`K2`) final blocks, with
    // each cipher.
    for algorithm in [
        cmac::AES_256,
        cmac::SM4,
        cmac::ARIA_192,
        cmac::SEED,
        cmac::CAMELLIA_128,
        cmac::TWOFISH_256,
        cmac::KUZNYECHIK,
        cmac::MAGMA,
    ] {
        for len in [0, 16, 17, 32] {
            let key_bytes = secret.get(..algorithm.key_len()).unwrap_or_default();
            if let Ok(key) = cmac::Key::new(algorithm, key_bytes)
                && let Ok(tag) = cmac::sign(&key, secret[32..].get(..len).unwrap_or_default())
            {
                let ok = crate::platform::ct::bytes_equal(
                    tag.as_ref(),
                    secret.get(..tag.as_ref().len()).unwrap_or_default(),
                );
                fold(&mut out, tag.as_ref());
                fold(&mut out, &[ok.bit()]);
            }
        }
    }
    out
}

#[inline(never)]
pub(super) fn op_key_wrap(secret: &[u8; 64]) -> [u8; 32] {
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
pub(super) fn op_kwp(secret: &[u8; 64]) -> [u8; 32] {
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
pub(super) fn op_gmac(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn op_umac(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn op_tls_cbc(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
pub(super) fn op_kmac_cshake(secret: &[u8; 64]) -> [u8; 32] {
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

/// Every hash family on a secret message of public length.
#[inline(never)]
pub(super) fn op_hashes(msg: &[u8; 64]) -> [u8; 32] {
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
        &digest::STREEBOG_512,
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

/// HMAC on a secret key and message, and HKDF from a secret.
#[inline(never)]
pub(super) fn op_mac_kdf(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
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
        hmac::HMAC_STREEBOG_256,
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
pub(super) fn op_argon2i(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut memory = [argon2::Block::ZERO; 16];
    if let Ok(params) = argon2::Params::new(16, 2, 2) {
        let _ = argon2::Argon2::new(&argon2::ARGON2I, params)
            .with_secret_key(&secret[32..])
            .derive(public, &secret[..32], &mut out, &mut memory);
    }
    out
}

/// The DRBG tree on secret seeds: the root's `HMAC_DRBG` and a leaf's
/// `CTR_DRBG` through instantiate, reseed and generate, and the jitter
/// source's health tests on secret samples.
#[inline(never)]
pub(super) fn op_drbg(secret: &[u8; 64]) -> [u8; 32] {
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
