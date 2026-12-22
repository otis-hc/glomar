//! Digests, MACs, KDFs, ciphers and key wrap.

use crate::{Buffer, debug, opaque_len, opaque_slice};
use core::hint::black_box;
use core::num::NonZeroU32;
use glomar::aead::{self, Nonce, UnboundKey, chacha20_poly1305_openssh as openssh, quic};
use glomar::argon2::{self, Argon2, Block, Params};
use glomar::cipher::{
    self, DecryptingKey, EncryptingKey, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, StreamingDecryptingKey, StreamingEncryptingKey, UnboundCipherKey,
};
use glomar::digest::{self, AsconXofContext, Context, ParallelXofContext, XofContext};
use glomar::error::Unspecified;
use glomar::hazmat::{siphash, threefish};
use glomar::key_wrap::{self, AesKek, KeyWrap, KeyWrapPadded};
use glomar::rand::SystemRandom;
use glomar::{blake2, cmac, constant_time, gmac, iv, kmac};
use glomar::{hkdf, hmac, pbkdf2};

pub(super) fn exercise_digest() {
    let data = [0x5au8; 300];
    let algorithms = [
        &digest::MD5_FOR_LEGACY_USE_ONLY,
        &digest::RIPEMD160,
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        &digest::SHA224,
        &digest::SHA256,
        &digest::SHA384,
        &digest::SHA512,
        &digest::SHA512_224,
        &digest::SHA512_256,
        &digest::SHA3_224,
        &digest::SHA3_256,
        &digest::SHA3_384,
        &digest::SHA3_512,
        &digest::KECCAK224,
        &digest::KECCAK256,
        &digest::KECCAK384,
        &digest::KECCAK512,
        &digest::BLAKE2B_256,
        &digest::BLAKE2B_512,
        &digest::BLAKE2S_256,
        &digest::ASCON_HASH256,
        &digest::SM3,
        &digest::STREEBOG_256,
        &digest::STREEBOG_512,
    ];
    for algorithm in algorithms {
        let algorithm = black_box(algorithm);
        let _ = black_box(digest::digest(algorithm, opaque_slice(&data)));
        let mut ctx = Context::new(algorithm);
        ctx.update(opaque_slice(&data));
        ctx.update(opaque_slice(&data));
        debug(&ctx);
        let _ = black_box(ctx.algorithm());
        let digest = ctx.finish();
        debug(&digest);
        let _ = black_box((digest.algorithm(), digest.as_ref().len()));
        let _ = black_box(algorithm.chaining_len());
        let _ =
            black_box(digest::Digest::import_less_safe(opaque_len(&data, 32), algorithm).is_ok());
    }
    for algorithm in [&digest::SHAKE128, &digest::SHAKE256] {
        let mut xof = XofContext::new(black_box(algorithm));
        xof.update(opaque_slice(&data));
        debug(&xof);
        let _ = black_box(xof.algorithm());
        let mut reader = xof.finish();
        debug(&reader);
        let _ = black_box(reader.algorithm());
        let mut out = [0u8; 300];
        reader.squeeze(
            black_box(&mut out)
                .get_mut(..black_box(211))
                .unwrap_or_default(),
        );
        black_box(out);

        let mut cshake =
            XofContext::new_cshake(algorithm, opaque_len(&data, 4), opaque_slice(&data));
        cshake.update(opaque_slice(&data));
        let mut out = [0u8; 300];
        cshake.finish().squeeze(black_box(&mut out[..]));
        black_box(out);

        if let Ok(mut turbo) = XofContext::new_turboshake(algorithm, black_box(0x1f)) {
            turbo.update(opaque_slice(&data));
            turbo.finish().squeeze(black_box(&mut out[..]));
            black_box(out);
        }
    }
    // Any customization length: past 256 bytes it must fail.
    let customization = opaque_len(&data, 257);
    for mut xof in core::iter::once(AsconXofContext::new_xof128())
        .chain(AsconXofContext::new_cxof128(customization))
    {
        xof.update(opaque_slice(&data));
        debug(&xof);
        let mut reader = xof.finish();
        debug(&reader);
        let mut out = [0u8; 300];
        reader.squeeze(
            black_box(&mut out)
                .get_mut(..black_box(211))
                .unwrap_or_default(),
        );
        black_box(out);
    }
}

/// BLAKE2 keyed and not, checked SHA-1, and Argon2 at any lengths.
pub(super) fn exercise_blake2_argon2_sha1_checked() {
    let data = [0x5au8; 300];
    for algorithm in [&blake2::BLAKE2B, &blake2::BLAKE2S] {
        let algorithm = black_box(algorithm);
        debug(algorithm);
        let _ = black_box(algorithm.max_len());
        if let Ok(mut ctx) = blake2::Context::new(algorithm, black_box(40)) {
            ctx.update(opaque_slice(&data));
            debug(&ctx);
            let _ = black_box(ctx.algorithm());
            let _ = black_box(ctx.clone().verify(opaque_len(&data, 40)));
            let output = ctx.finish();
            debug(&output);
            let _ = black_box(output.as_ref().len());
        }
        if let Ok(key) = blake2::Key::new(algorithm, opaque_len(&data, 20), black_box(24)) {
            debug(&key);
            let _ = black_box(key.algorithm() == algorithm);
            let mut ctx = blake2::Context::with_key(&key);
            ctx.update(opaque_slice(&data));
            let _ = black_box(ctx.finish());
            let _ = black_box(blake2::sign(&key, opaque_slice(&data)));
            let _ = black_box(blake2::verify(
                &key,
                opaque_slice(&data),
                opaque_len(&data, 24),
            ));
        }
    }

    let mut ctx = digest::Sha1CheckedContext::default();
    ctx.update(opaque_slice(&data));
    debug(&ctx);
    let _ = black_box(ctx.finish());
    let _ = black_box(digest::sha1_checked(opaque_slice(&data)));
    drop(black_box(digest::Sha1CheckedContext::new()));

    let mut memory = [Block::ZERO; 16];
    let _ = black_box(Block::default());
    debug(&memory[0]);
    for algorithm in [&argon2::ARGON2D, &argon2::ARGON2I, &argon2::ARGON2ID] {
        let algorithm = black_box(algorithm);
        debug(algorithm);
        let _ = black_box(algorithm == &argon2::ARGON2ID);
        let Ok(params) = Params::new(black_box(16), black_box(2), black_box(2)) else {
            continue;
        };
        let _ = black_box(params.block_count());
        let argon2 = Argon2::new(algorithm, params)
            .with_secret_key(opaque_len(&data, 8))
            .with_associated_data(opaque_len(&data, 12));
        debug(&argon2);
        let mut out = [0u8; 300];
        let out = black_box(&mut out)
            .get_mut(..black_box(100))
            .unwrap_or_default();
        let salt = opaque_len(&data, 16);
        let _ = black_box(argon2.derive(salt, opaque_slice(&data), out, black_box(&mut memory)));
        let _ = black_box(argon2.verify(salt, opaque_slice(&data), out, black_box(&mut memory)));
    }
    let _ = black_box(Params::FIRST_RECOMMENDED.block_count());
}

pub(super) fn exercise_hmac_hkdf() {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let rng = SystemRandom::new();
    let data = [0x5au8; 300];
    for (mac, kdf) in [
        (
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY,
        ),
        (hmac::HMAC_MD5_FOR_LEGACY_USE_ONLY, hkdf::HKDF_SHA256),
        (hmac::HMAC_RIPEMD160, hkdf::HKDF_SHA256),
        (hmac::HMAC_SHA224, hkdf::HKDF_SHA256),
        (hmac::HMAC_SHA256, hkdf::HKDF_SHA256),
        (hmac::HMAC_SHA384, hkdf::HKDF_SHA384),
        (hmac::HMAC_SHA512, hkdf::HKDF_SHA512),
        (hmac::HMAC_SHA3_224, hkdf::HKDF_SHA3_224),
        (hmac::HMAC_SHA3_256, hkdf::HKDF_SHA3_256),
        (hmac::HMAC_SHA3_384, hkdf::HKDF_SHA3_384),
        (hmac::HMAC_SHA3_512, hkdf::HKDF_SHA3_512),
        (hmac::HMAC_SM3, hkdf::HKDF_SM3),
        (hmac::HMAC_STREEBOG_256, hkdf::HKDF_STREEBOG_256),
        (hmac::HMAC_STREEBOG_512, hkdf::HKDF_STREEBOG_512),
    ] {
        let (mac, kdf) = (black_box(mac), black_box(kdf));
        // Keys longer than any block are hashed.
        let key = hmac::Key::new(mac, opaque_len(&data, 211));
        debug(&key);
        let tag = hmac::sign(&key, opaque_slice(&data));
        debug(&tag);
        let _ = black_box(hmac::verify(&key, opaque_slice(&data), opaque_slice(&data)));
        let _ = black_box(hmac::verify(&key, opaque_slice(&data), tag.as_ref()));
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(opaque_slice(&data));
        debug(&ctx);
        let _ = black_box(ctx.sign());
        let _ = black_box(hmac::Key::generate(mac, &rng).is_ok());
        let mut out = [0u8; 300];
        let out = black_box(&mut out)
            .get_mut(..black_box(40))
            .unwrap_or_default();
        let _ = black_box(hmac::sign_to_buffer(&key, opaque_slice(&data), out).is_ok());

        drop(black_box(
            hkdf::Salt::none(kdf).extract(opaque_slice(&data)),
        ));
        let salt = hkdf::Salt::new(kdf, opaque_slice(&data));
        let _ = black_box(salt.algorithm());
        let prk = salt.extract(opaque_slice(&data));
        let info = [opaque_slice(&data)];
        let mut out = [0u8; 300];
        // Any requested and output length: refused, not a panic.
        if let Ok(okm) = prk.expand(&info, Len(black_box(257))) {
            debug(&okm);
            let _ = black_box(okm.len().0);
            let _ = black_box(
                okm.fill(
                    black_box(&mut out)
                        .get_mut(..black_box(257))
                        .unwrap_or_default(),
                ),
            );
        }
        if let Ok(okm) = prk.expand(&info, Len(black_box(100_000))) {
            let _ = black_box(okm.fill(&mut out));
        }
        if let Ok(okm) = prk.expand(&info, kdf) {
            drop(black_box(hkdf::Prk::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, kdf) {
            drop(black_box(hkdf::Salt::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, mac) {
            drop(black_box(hmac::Key::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, black_box(&aead::AES_SIV_CMAC_512)) {
            drop(black_box(UnboundKey::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, black_box(&cipher::AES_256_XTS)) {
            drop(black_box(UnboundCipherKey::from(okm)));
        }
        drop(black_box(hkdf::Prk::new_less_safe(
            kdf,
            opaque_slice(&data),
        )));
    }
    let _ = black_box(constant_time::verify_slices_are_equal(
        opaque_slice(&data),
        opaque_len(&data, 299),
    ));
}

pub(super) fn exercise_pbkdf2_openssh_quic() {
    let data = [0x5au8; 300];
    let iterations = black_box(NonZeroU32::MIN);
    for algorithm in [
        pbkdf2::PBKDF2_HMAC_SHA1,
        pbkdf2::PBKDF2_HMAC_SHA256,
        pbkdf2::PBKDF2_HMAC_SHA384,
        pbkdf2::PBKDF2_HMAC_SHA512,
        pbkdf2::PBKDF2_HMAC_SHA3_224,
        pbkdf2::PBKDF2_HMAC_SHA3_256,
        pbkdf2::PBKDF2_HMAC_SHA3_384,
        pbkdf2::PBKDF2_HMAC_SHA3_512,
        pbkdf2::PBKDF2_HMAC_STREEBOG_512,
    ] {
        let algorithm = black_box(algorithm);
        let mut out = [0u8; 300];
        pbkdf2::derive(
            algorithm,
            iterations,
            opaque_slice(&data),
            opaque_slice(&data),
            black_box(&mut out)
                .get_mut(..black_box(200))
                .unwrap_or_default(),
        );
        let _ = black_box(pbkdf2::verify(
            algorithm,
            iterations,
            opaque_slice(&data),
            opaque_slice(&data),
            opaque_slice(&out),
        ));
    }
    let key = black_box([0x5au8; openssh::KEY_LEN]);
    let sequence_number = black_box(7);
    let mut packet = [0u8; 300];
    let packet = black_box(&mut packet)
        .get_mut(..black_box(3))
        .unwrap_or_default();
    let mut tag = black_box([0u8; openssh::TAG_LEN]);
    let sealing = openssh::SealingKey::new(&key);
    debug(&sealing);
    sealing.seal_in_place(sequence_number, packet, &mut tag);
    let opening = openssh::OpeningKey::new(&key);
    debug(&opening);
    let _ = black_box(opening.decrypt_packet_length(sequence_number, black_box([0; 4])));
    let _ = black_box(opening.open_in_place(sequence_number, packet, &tag).is_ok());

    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, opaque_slice(&data));
    for algorithm in [&quic::AES_128, &quic::AES_256, &quic::CHACHA20] {
        let algorithm = black_box(algorithm);
        let _ = black_box((algorithm.key_len(), algorithm.sample_len()));
        debug(algorithm);
        if let Ok(key) = quic::HeaderProtectionKey::new(algorithm, opaque_len(&data, 32)) {
            debug(&key);
            let _ = black_box(key.new_mask(opaque_slice(&data)));
            let _ = black_box(key.algorithm());
        }
        if let Ok(okm) = prk.expand(&[opaque_slice(&data)], algorithm) {
            let key = quic::HeaderProtectionKey::from(okm);
            let _ = black_box(key.new_mask(opaque_len(&data, 16)));
        }
    }
}

/// Matching encrypting and decrypting constructors for one mode.
type Pair = (
    fn(UnboundCipherKey) -> Result<EncryptingKey, Unspecified>,
    fn(UnboundCipherKey) -> Result<DecryptingKey, Unspecified>,
);

pub(super) fn exercise_cipher() {
    let data = [0x5au8; 300];
    let algorithms = [
        &cipher::AES_128,
        &cipher::AES_192,
        &cipher::AES_256,
        &cipher::AES_128_XTS,
        &cipher::AES_256_XTS,
        &cipher::SM4,
        &cipher::CAMELLIA_128,
        &cipher::CAMELLIA_192,
        &cipher::CAMELLIA_256,
        &cipher::ARIA_128,
        &cipher::ARIA_192,
        &cipher::ARIA_256,
        &cipher::SEED,
        &cipher::KUZNYECHIK,
        &cipher::MAGMA,
        &cipher::TWOFISH_128,
        &cipher::TWOFISH_192,
        &cipher::TWOFISH_256,
        &cipher::DES_FOR_LEGACY_USE_ONLY,
        &cipher::DES_EDE_FOR_LEGACY_USE_ONLY,
        &cipher::DES_EDE3_FOR_LEGACY_USE_ONLY,
        &cipher::CAST5_128_FOR_LEGACY_USE_ONLY,
        &cipher::IDEA_128_FOR_LEGACY_USE_ONLY,
        &cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY,
    ];
    for algorithm in algorithms {
        let key = || UnboundCipherKey::new(black_box(algorithm), opaque_len(&data, 32));
        // Either IV length, or none: each must fail where it doesn't fit.
        let context = || {
            let bytes = opaque_len(&data, 16);
            iv::FixedLength::try_from(bytes)
                .map(EncryptionContext::Iv128)
                .or_else(|_| iv::FixedLength::try_from(bytes).map(EncryptionContext::Iv64))
                .unwrap_or(EncryptionContext::None)
        };
        cipher_context(context());
        if let Ok(k) = key() {
            debug(&k);
            let _ = black_box(k.algorithm());
        }
        let modes: [Pair; 9] = [
            (EncryptingKey::ctr, DecryptingKey::ctr),
            (EncryptingKey::cfb128, DecryptingKey::cfb128),
            (EncryptingKey::cfb64, DecryptingKey::cfb64),
            (EncryptingKey::cfb8, DecryptingKey::cfb8),
            (EncryptingKey::cfb1, DecryptingKey::cfb1),
            (EncryptingKey::ofb, DecryptingKey::ofb),
            (EncryptingKey::cbc, DecryptingKey::cbc),
            (EncryptingKey::ecb, DecryptingKey::ecb),
            (EncryptingKey::xts, DecryptingKey::xts),
        ];
        for (encrypting, decrypting) in modes {
            let mut in_out = data;
            let buf = black_box(&mut in_out)
                .get_mut(..black_box(131))
                .unwrap_or_default();
            if let Ok(Ok(k)) = key().map(encrypting) {
                debug(&k);
                let _ = black_box((k.algorithm(), k.mode()));
                let _ = black_box(k.less_safe_encrypt(buf, context()));
                let _ = black_box(k.encrypt(buf));
            }
            if let Ok(Ok(k)) = key().map(decrypting) {
                debug(&k);
                let _ = black_box((k.algorithm(), k.mode()));
                let _ = black_box(k.decrypt(buf, context().into()));
            }
        }
        for padded in [
            PaddedBlockEncryptingKey::cbc_pkcs7,
            PaddedBlockEncryptingKey::ecb_pkcs7,
        ] {
            if let Ok(Ok(k)) = key().map(padded) {
                debug(&k);
                let _ = black_box((k.algorithm(), k.mode()));
                let mut buffer = Buffer {
                    bytes: [0x5a; 400],
                    len: black_box(137),
                };
                let _ = black_box(k.encrypt(&mut buffer));
            }
        }
        for padded in [
            PaddedBlockDecryptingKey::cbc_pkcs7,
            PaddedBlockDecryptingKey::ecb_pkcs7,
            PaddedBlockDecryptingKey::cbc_iso10126,
        ] {
            if let Ok(Ok(k)) = key().map(padded) {
                debug(&k);
                let _ = black_box((k.algorithm(), k.mode()));
                let mut in_out = data;
                let _ = black_box(k.decrypt(black_box(&mut in_out[..]), context().into()));
            }
        }
        streaming_cipher(&key, &context, &data);
    }
}

/// Both contexts through their conversions, and IVs through theirs.
fn cipher_context(context: EncryptionContext) {
    debug(&context);
    let _ = black_box(<&[u8]>::try_from(&context).map(<[u8]>::len));
    let decryption = cipher::DecryptionContext::from(context);
    debug(&decryption);
    let _ = black_box(<&[u8]>::try_from(&decryption).map(<[u8]>::len));
    black_box(EncryptionContext::from(decryption));
    if let Ok(iv) = iv::FixedLength::<16>::new() {
        debug(&iv);
        let _ = black_box((iv.size(), iv.as_ref().len()));
        let _ = black_box(<[u8; 16]>::try_from(iv));
    }
    black_box(iv::FixedLength::from(black_box([0u8; 16])));
    black_box(iv::FixedLength::from(black_box(&[0u8; 16])));
    black_box(iv::FixedLength::from(black_box([0u8; iv::IV_LEN_64_BIT])));
}

/// Every streaming mode, with pieces and output buffers of opaque lengths.
fn streaming_cipher(
    key: &dyn Fn() -> Result<UnboundCipherKey, Unspecified>,
    context: &dyn Fn() -> EncryptionContext,
    data: &[u8; 300],
) {
    type LessSafe =
        fn(UnboundCipherKey, EncryptionContext) -> Result<StreamingEncryptingKey, Unspecified>;
    type Decrypting = fn(
        UnboundCipherKey,
        cipher::DecryptionContext,
    ) -> Result<StreamingDecryptingKey, Unspecified>;
    let random = [
        StreamingEncryptingKey::ctr,
        StreamingEncryptingKey::cfb128,
        StreamingEncryptingKey::cfb8,
        StreamingEncryptingKey::cfb1,
        StreamingEncryptingKey::ofb,
        StreamingEncryptingKey::cbc_pkcs7,
        StreamingEncryptingKey::ecb_pkcs7,
    ];
    let less_safe: [LessSafe; 6] = [
        StreamingEncryptingKey::less_safe_ctr,
        StreamingEncryptingKey::less_safe_cfb128,
        StreamingEncryptingKey::less_safe_cfb8,
        StreamingEncryptingKey::less_safe_cfb1,
        StreamingEncryptingKey::less_safe_ofb,
        StreamingEncryptingKey::less_safe_cbc_pkcs7,
    ];
    let decrypting: [Decrypting; 7] = [
        StreamingDecryptingKey::ctr,
        StreamingDecryptingKey::cfb128,
        StreamingDecryptingKey::cfb8,
        StreamingDecryptingKey::cfb1,
        StreamingDecryptingKey::ofb,
        StreamingDecryptingKey::cbc_pkcs7,
        StreamingDecryptingKey::ecb_pkcs7,
    ];
    let piece = opaque_len(data, 37);
    let mut out = [0u8; 400];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(41))
        .unwrap_or_default();
    let encrypting = random
        .map(|new| key().and_then(new))
        .into_iter()
        .chain(less_safe.map(|new| key().and_then(|k| new(k, context()))));
    for k in encrypting {
        let Ok(mut k) = k else { continue };
        let _ = black_box((k.mode(), k.algorithm()));
        debug(&k);
        if let Ok(mut update) = k.update(piece, out) {
            debug(&update);
            let _ = black_box((update.written().len(), update.remainder().len()));
            let _ = black_box(update.remainder_mut().len());
        }
        let _ = black_box(k.less_safe_update(piece, out).is_ok());
        let _ = black_box(k.finish(out).map(|(_, u)| u.written().len()));
    }
    for new in decrypting {
        let Ok(mut k) = key().and_then(|k| new(k, context().into())) else {
            continue;
        };
        let _ = black_box((k.mode(), k.algorithm()));
        debug(&k);
        let _ = black_box(k.update(piece, out).map(|u| u.written().len()));
        let _ = black_box(k.less_safe_update(piece, out).map(|u| u.written().len()));
        let _ = black_box(k.finish(out).map(|u| u.written().len()));
    }
}

pub(super) fn exercise_threefish() {
    let data = [0x5au8; 300];
    macro_rules! exercise {
        ($t:ty) => {
            let (Ok(key), Ok(tweak), Ok(block)) = (
                <&[u8; <$t>::BLOCK_LEN]>::try_from(opaque_len(&data, <$t>::BLOCK_LEN)),
                <&[u8; threefish::TWEAK_LEN]>::try_from(opaque_len(&data, threefish::TWEAK_LEN)),
                <&[u8; <$t>::BLOCK_LEN]>::try_from(opaque_len(&data, <$t>::BLOCK_LEN)),
            ) else {
                return;
            };
            let key = <$t>::new(key);
            debug(&key);
            let mut block = *block;
            key.encrypt_block(tweak, &mut block);
            key.decrypt_block(tweak, &mut block);
            let _ = black_box(block);
        };
    }
    exercise!(threefish::Threefish256);
    exercise!(threefish::Threefish512);
    exercise!(threefish::Threefish1024);
}

pub(super) fn exercise_mac_and_wrap() {
    let data = [0x5au8; 300];
    if let Ok(key) = siphash::Key::new(opaque_len(&data, siphash::KEY_LEN)) {
        debug(&key);
        let tag = siphash::sign(&key, opaque_slice(&data));
        debug(&tag);
        let _ = black_box(siphash::verify(
            &key,
            opaque_slice(&data),
            opaque_len(&data, 8),
        ));
        let _ = black_box(tag.as_ref().len());
    }
    for algorithm in [
        cmac::AES_128,
        cmac::AES_192,
        cmac::AES_256,
        cmac::DES_EDE3_FOR_LEGACY_USE_ONLY,
        cmac::KUZNYECHIK,
        cmac::MAGMA,
    ] {
        if let Ok(key) = cmac::Key::new(black_box(algorithm), opaque_len(&data, 24)) {
            debug(&key);
            let _ = black_box(key.algorithm());
            let mut ctx = cmac::Context::with_key(&key);
            let _ = black_box(ctx.update(opaque_slice(&data)));
            debug(&ctx);
            let _ = black_box(ctx.clone().sign());
            if let Ok(tag) = cmac::sign(&key, opaque_slice(&data)) {
                debug(&tag);
                let _ = black_box(tag.as_ref().len());
            }
            let _ = black_box(ctx.verify(opaque_len(&data, 16)));
            let mut out = [0u8; 300];
            let out = black_box(&mut out)
                .get_mut(..black_box(15))
                .unwrap_or_default();
            let _ = black_box(cmac::sign_to_buffer(&key, opaque_slice(&data), out).is_ok());
            let _ = black_box(cmac::verify(
                &key,
                opaque_slice(&data),
                opaque_len(&data, 16),
            ));
        }
        let _ = black_box(cmac::Key::generate(algorithm).is_ok());
    }
    for algorithm in [gmac::AES_128, gmac::AES_192, gmac::AES_256] {
        let _ = black_box((algorithm.key_len(), algorithm.tag_len()));
        if let Ok(key) = gmac::Key::new(black_box(algorithm), opaque_len(&data, 24)) {
            let _ = black_box(key.algorithm());
            debug(&key);
            let nonce = || Nonce::try_assume_unique_for_key(opaque_len(&data, 12));
            if let Ok(Ok(tag)) = nonce().map(|n| gmac::sign(&key, n, opaque_slice(&data))) {
                debug(&tag);
                let _ = black_box(tag.as_ref().len());
            }
            if let Ok(n) = nonce() {
                let _ = black_box(gmac::verify(
                    &key,
                    n,
                    opaque_slice(&data),
                    opaque_len(&data, 16),
                ));
            }
        }
    }
    let rng = SystemRandom::new();
    for algorithm in [&kmac::KMAC128, &kmac::KMAC256] {
        let key = kmac::Key::new(
            black_box(algorithm),
            opaque_slice(&data),
            opaque_len(&data, 9),
        );
        let _ = black_box((key.algorithm(), algorithm.key_len()));
        debug(&key);
        let mut tag = [0u8; 300];
        let tag = black_box(&mut tag[..])
            .get_mut(..black_box(33))
            .unwrap_or_default();
        let _ = black_box(kmac::sign(&key, opaque_slice(&data), tag));
        let _ = black_box(kmac::verify(
            &key,
            opaque_slice(&data),
            opaque_len(&data, 3),
        ));
        let mut ctx = kmac::Context::with_key(&key);
        ctx.update(opaque_slice(&data));
        debug(&ctx);
        let _ = black_box(ctx.clone().verify(opaque_len(&data, 77)));
        let _ = black_box(ctx.clone().sign(tag));
        ctx.finish_xof().squeeze(tag);
        let _ = black_box(kmac::Key::generate(algorithm, b"", &rng).is_ok());
    }
}

pub(super) fn exercise_key_wrap() {
    let data = [0x5au8; 300];
    for cipher in [&key_wrap::AES_128, &key_wrap::AES_192, &key_wrap::AES_256] {
        debug(cipher);
        let mut out = [0u8; 300];
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            debug(&kek);
            let _ = black_box(
                kek.wrap(opaque_len(&data, 40), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.unwrap(opaque_len(&data, 48), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.wrap_with_padding(opaque_len(&data, 37), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.unwrap_with_padding(opaque_len(&data, 48), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
    }
}

/// Inputs and outputs of opaque, possibly unequal, lengths.
pub(super) fn exercise_parallel_xof() {
    let data = [0x5au8; 300];
    for algorithm in [&digest::SHAKE128, &digest::SHAKE256] {
        let mut four = ParallelXofContext::<4>::new(black_box(algorithm));
        let _ = black_box(four.update([
            opaque_len(&data, 137),
            opaque_len(&data, 137),
            opaque_len(&data, 211),
            opaque_len(&data, 137),
        ]));
        debug(&four);
        let _ = black_box(four.algorithm());
        let mut reader = four.finish();
        debug(&reader);
        let _ = black_box(reader.algorithm());
        let mut out = [[0u8; 300]; 4];
        let [a, b, c, d] = &mut out;
        let _ = black_box(
            reader.squeeze([
                black_box(&mut a[..])
                    .get_mut(..black_box(211))
                    .unwrap_or_default(),
                black_box(&mut b[..])
                    .get_mut(..black_box(211))
                    .unwrap_or_default(),
                black_box(&mut c[..])
                    .get_mut(..black_box(97))
                    .unwrap_or_default(),
                black_box(&mut d[..])
                    .get_mut(..black_box(211))
                    .unwrap_or_default(),
            ]),
        );
        black_box(out);

        let mut eight = ParallelXofContext::<8>::new(black_box(algorithm));
        let _ = black_box(eight.update([opaque_slice(&data); 8]));
        let mut out = [[0u8; 300]; 8];
        let _ = black_box(
            eight.finish().squeeze(
                out.each_mut()
                    .map(|o| o.get_mut(..black_box(173)).unwrap_or_default()),
            ),
        );
        black_box(out);
    }
}

pub(super) fn exercise_kdf() {
    use glomar::kdf::{
        self, KbkdfCtrHmacAlgorithmId as Kb, SskdfDigestAlgorithmId as Sd,
        SskdfHmacAlgorithmId as Sh,
    };
    use glomar::tls_prf;
    let data = [0x5au8; 300];
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(137))
        .unwrap_or_default();
    for (kb, sd, sh) in [
        (Kb::Sha224, Sd::Sha224, Sh::Sha224),
        (Kb::Sha256, Sd::Sha256, Sh::Sha256),
        (Kb::Sha384, Sd::Sha384, Sh::Sha384),
        (Kb::Sha512, Sd::Sha512, Sh::Sha512),
        (Kb::Sha512_224, Sd::Sha512_224, Sh::Sha512_224),
        (Kb::Sha512_256, Sd::Sha512_256, Sh::Sha512_256),
        (Kb::Sha3_224, Sd::Sha3_224, Sh::Sha3_224),
        (Kb::Sha3_256, Sd::Sha3_256, Sh::Sha3_256),
        (Kb::Sha3_384, Sd::Sha3_384, Sh::Sha3_384),
        (Kb::Sha3_512, Sd::Sha3_512, Sh::Sha3_512),
    ] {
        if let Some(alg) = kdf::get_kbkdf_ctr_hmac_algorithm(black_box(kb)) {
            let _ = black_box(alg.id());
            debug(alg);
            let _ = black_box(kdf::kbkdf_ctr_hmac(
                alg,
                opaque_slice(&data),
                opaque_slice(&data),
                out,
            ));
        }
        if let Some(alg) = kdf::get_sskdf_digest_algorithm(black_box(sd)) {
            let _ = black_box(alg.id());
            debug(alg);
            let _ = black_box(kdf::sskdf_digest(
                alg,
                opaque_slice(&data),
                opaque_slice(&data),
                out,
            ));
        }
        if let Some(alg) = kdf::get_sskdf_hmac_algorithm(black_box(sh)) {
            let _ = black_box(alg.id());
            debug(alg);
            let _ = black_box(kdf::sskdf_hmac(
                alg,
                opaque_slice(&data),
                opaque_slice(&data),
                opaque_slice(&data),
                out,
            ));
        }
    }
    for alg in [
        &tls_prf::P_SHA256,
        &tls_prf::P_SHA384,
        &tls_prf::P_SHA512,
        &tls_prf::P_STREEBOG_256,
    ] {
        let secret = || tls_prf::Secret::new(black_box(alg), opaque_slice(&data));
        if let Ok(s) = secret() {
            debug(&s);
            let derived = s.derive(opaque_len(&data, 13), opaque_slice(&data), black_box(48));
            let _ = black_box(derived.map(<[u8; 48]>::try_from));
        }
        if let Ok(s) = secret() {
            let _ = black_box(
                s.derive_with_seed_concatination(
                    opaque_len(&data, 13),
                    opaque_len(&data, 32),
                    opaque_len(&data, 32),
                    black_box(137),
                )
                .map(|d| d.as_ref().len()),
            );
        }
    }
}

pub(super) fn exercise_umac_tls_cbc() {
    use glomar::{tls_cbc, umac};
    let data = [0x5au8; 300];
    for algorithm in [
        &umac::UMAC_32,
        &umac::UMAC_64,
        &umac::UMAC_96,
        &umac::UMAC_128,
    ] {
        let _ = black_box((algorithm.tag_len(), algorithm.key_len()));
        let _ = black_box(algorithm == black_box(&umac::UMAC_64));
        debug(algorithm);
        if let Ok(key) = umac::Key::new(black_box(algorithm), opaque_len(&data, umac::KEY_LEN)) {
            let _ = black_box(key.algorithm());
            debug(&key);
            let nonce = opaque_len(&data, 8);
            if let Ok(tag) = umac::sign(&key, nonce, opaque_slice(&data)) {
                debug(&tag);
                let _ = black_box(tag.as_ref().len());
            }
            let _ = black_box(umac::verify(
                &key,
                nonce,
                opaque_slice(&data),
                opaque_len(&data, 8),
            ));
        }
    }

    let rng = SystemRandom::new();
    let header = tls_cbc::Header {
        seq: black_box(7),
        content_type: 23,
        version: 0x0303,
    };
    for algorithm in [
        &tls_cbc::AES_128_CBC_SHA,
        &tls_cbc::AES_256_CBC_SHA,
        &tls_cbc::AES_128_CBC_SHA256,
        &tls_cbc::AES_256_CBC_SHA256,
        &tls_cbc::CAMELLIA_128_CBC_SHA,
        &tls_cbc::CAMELLIA_256_CBC_SHA,
        &tls_cbc::CAMELLIA_128_CBC_SHA256,
        &tls_cbc::CAMELLIA_256_CBC_SHA256,
        &tls_cbc::AES_256_CBC_SHA384,
        &tls_cbc::CAMELLIA_256_CBC_SHA384,
        &tls_cbc::ARIA_128_CBC_SHA256,
        &tls_cbc::ARIA_256_CBC_SHA384,
        &tls_cbc::SEED_CBC_SHA,
        &tls_cbc::DES_EDE3_CBC_SHA,
    ] {
        let algorithm = black_box(algorithm);
        debug(algorithm);
        let (mac_len, enc_len) = (algorithm.mac_key_len(), algorithm.enc_key_len());
        let _ = black_box(algorithm.record_iv_len());
        let mut record = [0u8; 300];
        if let Ok(key) = tls_cbc::SealingKey::new(
            algorithm,
            opaque_len(&data, mac_len),
            opaque_len(&data, enc_len),
        ) {
            let _ = black_box(key.algorithm());
            debug(&key);
            let len = key.sealed_len(black_box(100));
            if let Some(out) = black_box(&mut record[..]).get_mut(..len) {
                let _ = black_box(key.seal(&rng, header, opaque_len(&data, 100), out));
            }
        }
        if let Ok(key) = tls_cbc::OpeningKey::new(
            algorithm,
            opaque_len(&data, mac_len),
            opaque_len(&data, enc_len),
        ) {
            let _ = black_box(key.algorithm());
            debug(&key);
            let record = black_box(&mut record[..])
                .get_mut(..black_box(160))
                .unwrap_or_default();
            if let Ok(fragment) = key.open_in_place(header, record) {
                let _ = black_box(fragment.len());
            }
        }
    }
}
