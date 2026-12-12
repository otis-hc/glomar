//! AEAD keys, nonce sequences and TLS records.

use crate::{Buffer, debug, opaque_len, opaque_slice};
use core::hint::black_box;
use glomar::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use glomar::hazmat::{chacha, poly1305, salsa};

pub(super) fn exercise_aead() {
    let data = [0x5au8; 300];
    // Every algorithm, so a new one can't be left out.
    let algorithms = aead::ALL_ALGORITHMS;
    for algorithm in algorithms {
        let algorithm = black_box(algorithm);
        // Any key, nonce, tag and buffer lengths: wrong ones must fail.
        let Ok(key) = UnboundKey::new(algorithm, opaque_len(&data, 32)) else {
            continue;
        };
        debug(&key);
        let _ = black_box(key.algorithm());
        let key = LessSafeKey::new(key);
        debug(&key);
        let _ = black_box(key.algorithm());
        let _ = black_box(Aad::from(opaque_slice(&data)).as_ref().len());
        let nonce = || Nonce::try_assume_unique_for_key(opaque_len(&data, 12));
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        if let Ok(n) = nonce() {
            let _ = black_box(key.seal_in_place_append_tag(
                n,
                Aad::from(opaque_slice(&data)),
                &mut buffer,
            ));
        }
        let mut in_out = data;
        if let Ok(n) = nonce() {
            let tag = key.seal_in_place_separate_tag(n, Aad::empty(), black_box(&mut in_out[..]));
            if let Ok(tag) = tag {
                debug(&tag);
                let _ = black_box(tag.as_ref().len());
            }
        }
        if let Ok(n) = nonce() {
            #[allow(deprecated, reason = "the deprecated alias is public API too")]
            let _ = black_box(key.seal_in_place(n, Aad::empty(), &mut buffer));
        }
        if let Ok(n) = nonce() {
            let _ = black_box(key.open_in_place(
                n,
                Aad::from(opaque_slice(&data)),
                black_box(&mut in_out[..]),
            ));
        }
        if let Ok(n) = nonce() {
            let range = black_box(19usize)..;
            let _ = black_box(key.open_within(n, Aad::empty(), black_box(&mut in_out[..]), range));
        }
        black_box(aead::Tag::from(black_box([0; aead::MAX_TAG_LEN])));
        if let (Ok(n), Ok(tag)) = (nonce(), aead::Tag::try_from(opaque_len(&data, 13))) {
            let _ = black_box(key.open_in_place_separate_tag(
                n,
                Aad::empty(),
                tag,
                black_box(&mut in_out[..]),
                black_box(7usize)..,
            ));
        }
        aead_scatter_gather(&key, &data);
    }
}

fn aead_scatter_gather(key: &LessSafeKey, data: &[u8; 300]) {
    let mut in_out = *data;
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..]);
    if let Ok(n) = Nonce::try_assume_unique_for_key(opaque_len(data, 12)) {
        let _ = black_box(key.open_separate_gather(
            n,
            Aad::empty(),
            opaque_slice(data),
            opaque_len(data, 16),
            out.get_mut(..black_box(137)).unwrap_or_default(),
        ));
    }
    let (mut extra_out, extra_in) = ([0u8; 32], opaque_len(data, 1));
    let extra_out = black_box(&mut extra_out[..])
        .get_mut(..black_box(17))
        .unwrap_or_default();
    if let Ok(n) = Nonce::try_assume_unique_for_key(opaque_len(data, 12)) {
        let _ = black_box(key.seal_in_place_scatter(
            n,
            Aad::empty(),
            black_box(&mut in_out[..]),
            extra_in,
            extra_out,
        ));
    }
    if let Ok(n) = Nonce::try_assume_unique_for_key(opaque_len(data, 12)) {
        let _ = black_box(key.seal_out_of_place_scatter(
            n,
            Aad::empty(),
            opaque_slice(data),
            out.get_mut(..black_box(137)).unwrap_or_default(),
            extra_in,
            extra_out,
        ));
    }
}

/// A key that draws its own nonces, sealing then opening.
pub(super) fn exercise_randomized_nonce_key() {
    let data = [0x5au8; 300];
    for algorithm in [&aead::AES_256_GCM, &aead::XCHACHA20_POLY1305] {
        let Ok(key) = aead::RandomizedNonceKey::new(black_box(algorithm), opaque_len(&data, 32))
        else {
            continue;
        };
        let _ = black_box(key.algorithm());
        debug(&key);
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        let sealed = key.seal_in_place_append_tag(Aad::from(opaque_slice(&data)), &mut buffer);
        if let Ok(nonce) = sealed {
            let _ =
                black_box(key.open_in_place(nonce, Aad::empty(), black_box(&mut buffer.bytes[..])));
        }
        let mut in_out = data;
        if let Ok((nonce, tag)) = key.seal_in_place_separate_tag(Aad::empty(), &mut in_out[..]) {
            black_box(tag);
            let range = black_box(19usize)..;
            let _ = black_box(key.open_within(nonce, Aad::empty(), &mut in_out[..], range));
        }
    }
}

/// AES-CBC-HMAC-SHA2, libsodium's secretstream and `NaCl` boxes.
pub(super) fn exercise_cbc_hmac_secretstream_crypto_box() {
    use glomar::aead::{cbc_hmac, secretstream};
    use glomar::agreement::{PrivateKey, X25519};
    use glomar::crypto_box;
    let data = [0x5au8; 300];
    for algorithm in [
        &cbc_hmac::AES_128_CBC_HMAC_SHA_256,
        &cbc_hmac::AES_192_CBC_HMAC_SHA_384,
        &cbc_hmac::AES_256_CBC_HMAC_SHA_512,
    ] {
        let Ok(key) = cbc_hmac::Key::new(black_box(algorithm), opaque_len(&data, 64)) else {
            continue;
        };
        debug(&key);
        debug(key.algorithm());
        let _ = black_box(*key.algorithm() == cbc_hmac::AES_256_CBC_HMAC_SHA_512);
        let _ = black_box(key.algorithm().tag_len());
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        let _ = black_box(key.algorithm().key_len());
        if let Ok(iv) = key.seal_in_place_append_tag(Aad::from(opaque_slice(&data)), &mut buffer) {
            black_box(iv);
        }
        let _ = black_box(key.open_in_place(opaque_len(&data, 16), Aad::empty(), buffer.as_mut()));
    }

    if let Ok((mut sealing, header)) = secretstream::SealingStream::new(opaque_len(&data, 32)) {
        debug(&sealing);
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        for tag in [
            secretstream::MessageTag::Rekey,
            secretstream::MessageTag::Final,
        ] {
            let _ = black_box(sealing.seal_in_place_append_tag(
                black_box(tag),
                Aad::from(opaque_slice(&data)),
                &mut buffer,
            ));
        }
        sealing.rekey();
        if let Ok(mut opening) = secretstream::OpeningStream::new(opaque_len(&data, 32), &header) {
            debug(&opening);
            opening.rekey();
            let _ = black_box(opening.open_in_place(Aad::empty(), buffer.as_mut()));
        }
    }

    if let Ok(recipient) = PrivateKey::generate(black_box(&X25519)) {
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        let _ = black_box(crypto_box::seal_in_place(
            opaque_len(&data, 32),
            &mut buffer,
        ));
        let _ = black_box(crypto_box::open_in_place(&recipient, buffer.as_mut()));
        if let Ok(key) = crypto_box::precompute(&recipient, opaque_len(&data, 32)) {
            debug(&key);
        }
    }
}

pub(super) fn exercise_chacha_poly1305() {
    let data = [0x5au8; 300];
    let key = black_box(&[0x5a; 32]);
    let mut buffer = [0x5au8; 1100];
    let in_out = black_box(&mut buffer[..]);
    let head = in_out.get_mut(..black_box(1037)).unwrap_or_default();
    let _ = black_box(chacha::chacha20(
        key,
        black_box(&[0; 12]),
        black_box(7),
        head,
    ));
    let _ = black_box(chacha::xchacha20(
        key,
        black_box(&[0; 24]),
        black_box(u32::MAX),
        in_out,
    ));
    let _ = black_box(salsa::salsa20(
        key,
        black_box(&[0; 8]),
        black_box(u64::MAX),
        in_out,
    ));
    let _ = black_box(salsa::xsalsa20(
        key,
        black_box(&[0; 24]),
        black_box(u64::MAX),
        in_out,
    ));
    let _ = black_box(chacha::hchacha20(key, black_box(&[0; 16])));
    let _ = black_box(salsa::hsalsa20(key, black_box(&[0; 16])));
    if let Ok(k) = poly1305::Key::new(opaque_len(&data, 32)) {
        debug(&k);
        let tag = poly1305::sign(k, opaque_slice(&data));
        debug(&tag);
        let _ = black_box(tag.as_ref().len());
    }
    if let Ok(k) = poly1305::Key::new(opaque_len(&data, 32)) {
        let _ = black_box(poly1305::verify(
            k,
            opaque_slice(&data),
            opaque_len(&data, 16),
        ));
    }
    drop(black_box(poly1305::Key::new(opaque_len(&data, 32))));
    for verify in [false, true] {
        let Ok(k) = poly1305::Key::new(opaque_len(&data, 32)) else {
            continue;
        };
        let mut context = poly1305::Context::with_key(k);
        context.update(opaque_len(&data, 13));
        context.update(opaque_slice(&data));
        debug(&context);
        if verify {
            let _ = black_box(context.verify(opaque_len(&data, 16)));
        } else {
            black_box(context.sign());
        }
    }
}

/// [`aead::SealingKey`] and [`aead::OpeningKey`] with a [`aead::NonceSequence`].
pub(super) fn exercise_bound_keys() {
    use aead::nonce_sequence::{Counter32Builder, Counter64Builder};
    use aead::{BoundKey, OpeningKey, SealingKey};
    let data = [0x5au8; 300];
    let algorithm = black_box(&aead::AES_256_GCM);
    let (Ok(sealing), Ok(opening)) = (
        UnboundKey::new(algorithm, opaque_len(&data, 32)),
        UnboundKey::new(algorithm, opaque_len(&data, 32)),
    ) else {
        return;
    };
    black_box(Counter32Builder::default().build());
    black_box(Counter64Builder::new().limit(black_box(3)).build());
    let counter32 = Counter32Builder::new()
        .identifier(black_box([7u8; 8]))
        .counter(black_box(u32::MAX))
        .limit(black_box(3))
        .build();
    let counter64 = Counter64Builder::default()
        .identifier(black_box([7u8; 4]))
        .counter(black_box(u64::MAX))
        .build();
    let _ = black_box((
        counter32.identifier(),
        counter32.counter(),
        counter32.generated(),
        counter32.limit(),
    ));
    let _ = black_box((
        counter64.identifier(),
        counter64.counter(),
        counter64.generated(),
        counter64.limit(),
    ));
    let mut sealing = SealingKey::new(sealing, counter32);
    let mut opening = OpeningKey::new(opening, counter64);
    let _ = black_box((sealing.algorithm(), opening.algorithm()));
    debug(&sealing);
    debug(&opening);
    let mut buffer = Buffer {
        bytes: [0x5a; 400],
        len: black_box(137),
    };
    let _ = black_box(sealing.seal_in_place_append_tag(Aad::empty(), &mut buffer));
    #[allow(deprecated, reason = "the deprecated alias is public API too")]
    let _ = black_box(sealing.seal_in_place(Aad::empty(), &mut buffer));
    let mut in_out = data;
    let _ = black_box(sealing.seal_in_place_separate_tag(Aad::empty(), &mut in_out[..]));
    let _ = black_box(
        opening
            .open_in_place(Aad::empty(), black_box(&mut in_out[..]))
            .is_ok(),
    );
    let range = black_box(19usize)..;
    let _ = black_box(
        opening
            .open_within(Aad::empty(), &mut in_out[..], range)
            .is_ok(),
    );
    if let Ok(seal) = sealing.prepare_nonce() {
        debug(&seal);
        let _ = black_box(seal.nonce().as_ref().len());
        let _ = black_box(seal.seal_in_place_separate_tag(Aad::empty(), &mut in_out[..]));
    }
    if let Ok(seal) = sealing.prepare_nonce() {
        let _ = black_box(seal.seal_in_place_append_tag(Aad::empty(), &mut buffer));
    }
    if let Ok(open) = opening.prepare_nonce() {
        debug(&open);
        let _ = black_box(open.nonce().as_ref().len());
        let _ = black_box(open.open_in_place(Aad::empty(), &mut in_out[..]).is_ok());
    }
    if let Ok(open) = opening.prepare_nonce() {
        let range = black_box(19usize)..;
        let _ = black_box(
            open.open_within(Aad::empty(), &mut in_out[..], range)
                .is_ok(),
        );
    }
}

pub(super) fn exercise_tls_records() {
    use aead::{TlsProtocolId, TlsRecordOpeningKey, TlsRecordSealingKey};
    let data = [0x5au8; 300];
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(137))
        .unwrap_or_default();
    for protocol in [TlsProtocolId::TLS12, TlsProtocolId::TLS13] {
        let algorithm = black_box(&aead::AES_256_GCM);
        let nonce = || Nonce::try_assume_unique_for_key(opaque_len(&data, 12));
        if let Ok(mut key) = TlsRecordSealingKey::new(algorithm, protocol, opaque_len(&data, 32)) {
            let _ = black_box((key.algorithm(), key.tls_protocol_id()));
            debug(&key);
            let mut buffer = Buffer {
                bytes: [0x5a; 400],
                len: black_box(137),
            };
            if let Ok(n) = nonce() {
                let _ = black_box(key.seal_in_place_append_tag(n, Aad::empty(), &mut buffer));
            }
            let mut in_out = data;
            if let Ok(n) = nonce() {
                let _ = black_box(key.seal_in_place_separate_tag(n, Aad::empty(), &mut in_out[..]));
            }
            let mut extra_out = [0u8; 32];
            if let Ok(n) = nonce() {
                let _ = black_box(
                    key.seal_out_of_place_scatter(
                        n,
                        Aad::empty(),
                        opaque_slice(&data),
                        out,
                        opaque_len(&data, 1),
                        black_box(&mut extra_out[..])
                            .get_mut(..black_box(17))
                            .unwrap_or_default(),
                    ),
                );
            }
        }
        if let Ok(key) = TlsRecordOpeningKey::new(algorithm, protocol, opaque_len(&data, 32)) {
            let _ = black_box((key.algorithm(), key.tls_protocol_id()));
            debug(&key);
            let mut in_out = data;
            if let Ok(n) = nonce() {
                let _ = black_box(key.open_in_place(n, Aad::empty(), &mut in_out[..]).is_ok());
            }
            if let Ok(n) = nonce() {
                let range = black_box(19usize)..;
                let _ = black_box(
                    key.open_within(n, Aad::empty(), &mut in_out[..], range)
                        .is_ok(),
                );
            }
        }
    }
}
