//! The calls `cases` leaves out, so that every `scrubbed` call site runs:
//! contexts, verification, generation, export and keys from HKDF output.

use super::{Scan, random_bytes};
use crate::aead::{self, BoundKey, NonceSequence};
use crate::cipher::{self, StreamingDecryptingKey, StreamingEncryptingKey, UnboundCipherKey};
use crate::encoding::{
    AsBigEndian, AsDer, AsRawBytes, Curve448SeedBin, Curve25519SeedBin, EcPrivateKeyBin,
    EcPrivateKeyRfc5915Der, Pkcs8V1Der, Pkcs8V2Der, PqdsaPrivateKeyRaw, PqdsaSeedRaw,
};
use crate::error::Unspecified;
use crate::hazmat::{chacha, elligator2, poly1305, salsa, siphash, threefish};
use crate::key_wrap::{KeyWrap, KeyWrapPadded};
use crate::rand::SystemRandom;
use crate::rsa::{
    KeySize, Pkcs1PrivateDecryptingKey, Pkcs1PublicEncryptingKey, PrivateDecryptingKey,
};
use crate::signature::{
    self, EcdsaKeyPair, Ed448KeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair, Red25519KeyPair,
};
use crate::{
    agreement, argon2, blake2, cmac, gmac, hkdf, hmac, hpke, kdf, key_wrap, kmac, pbkdf2, tls_prf,
    umac,
};
use core::num::NonZeroU32;
use std::boxed::Box;
use std::hint::black_box;
use std::{format, vec};

struct Once([u8; 12]);

impl NonceSequence for Once {
    fn advance(&mut self) -> Result<aead::Nonce, Unspecified> {
        Ok(aead::Nonce::assume_unique_for_key(self.0))
    }
}

/// An HKDF output of `len` bytes, for the `From<Okm>` conversions.
fn okm<L: hkdf::KeyType, T>(
    prk: &hkdf::Prk,
    len: L,
    into: impl FnOnce(hkdf::Okm<'_, L>) -> T,
) -> T {
    into(prk.expand(&[b"info"], len).unwrap())
}

pub(super) fn aead_doors(scan: &mut Scan) {
    let key = random_bytes(32);
    let secrets = [("key", &key[..])];
    let nonce: [u8; 12] = rand::random();
    // `BoundKey::new` takes the key by value, so the caller's copy is the
    // caller's to wipe, as SECURITY.md says: here `with_scrubbed_stack`.
    let unbound = || aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap();
    scan.check("BoundKey seal new", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&aead::SealingKey::new(unbound(), Once(nonce)));
        });
    });
    scan.check("BoundKey open new", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&aead::OpeningKey::new(unbound(), Once(nonce)));
        });
    });
    scan.check("TLS record opening key", &secrets, || {
        let protocol = aead::TlsProtocolId::TLS13;
        black_box(&aead::TlsRecordOpeningKey::new(
            &aead::AES_256_GCM,
            protocol,
            &key,
        ));
    });

    let prk = Box::new(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &key));
    let derived = [("key", &key[..])];
    scan.check("UnboundKey from Okm", &derived, || {
        black_box(&okm(&prk, &aead::AES_256_GCM, |okm| {
            aead::UnboundKey::from(okm)
        }));
    });
    scan.check("QUIC header protection from Okm", &derived, || {
        let alg = &aead::quic::AES_256;
        black_box(&okm(&prk, alg, |okm| {
            aead::quic::HeaderProtectionKey::from(okm)
        }));
    });
    scan.check("UnboundCipherKey from Okm", &derived, || {
        black_box(&okm(&prk, &cipher::AES_256, |okm| {
            UnboundCipherKey::from(okm)
        }));
    });
    scan.check("hmac::Key from Okm", &derived, || {
        black_box(&okm(&prk, hmac::HMAC_SHA256, |okm| hmac::Key::from(okm)));
    });
    scan.check("hkdf::Salt from Okm", &derived, || {
        black_box(&okm(&prk, hkdf::HKDF_SHA256, |okm| hkdf::Salt::from(okm)));
    });
    scan.check("hkdf::Prk from Okm", &derived, || {
        black_box(&okm(&prk, hkdf::HKDF_SHA256, |okm| hkdf::Prk::from(okm)));
    });

    let key = random_bytes(64);
    let secrets = [("key", &key[..])];
    let material: [u8; 64] = key[..].try_into().unwrap();
    scan.check("OpenSSH sealing key", &secrets, || {
        black_box(&aead::chacha20_poly1305_openssh::SealingKey::new(&material));
    });
    scan.check("OpenSSH opening key", &secrets, || {
        black_box(&aead::chacha20_poly1305_openssh::OpeningKey::new(&material));
    });
    let opening = Box::new(aead::chacha20_poly1305_openssh::OpeningKey::new(&material));
    scan.check("OpenSSH packet length", &secrets, || {
        black_box(&opening.decrypt_packet_length(7, [1, 2, 3, 4]));
    });

    let key: [u8; 32] = rand::random();
    let secrets = [("key", &key[..])];
    let mut data = random_bytes(1000);
    scan.check("ChaCha20", &secrets, || {
        black_box(&chacha::chacha20(&key, &[7; 12], 1, &mut data));
    });
    scan.check("XChaCha20", &secrets, || {
        black_box(&chacha::xchacha20(&key, &[7; 24], 1, &mut data));
    });
    scan.check("XSalsa20", &secrets, || {
        black_box(&salsa::xsalsa20(&key, &[7; 24], 1, &mut data));
    });
    scan.check("HSalsa20", &secrets, || {
        black_box(&salsa::hsalsa20(&key, &[7; 16]));
    });
    scan.check("HChaCha20", &secrets, || {
        black_box(&chacha::hchacha20(&key, &[7; 16]));
    });
}

pub(super) fn cipher_doors(scan: &mut Scan) {
    let key = random_bytes(32);
    let plaintext = random_bytes(1000);
    let secrets = [("key", &key[..]), ("plaintext", &plaintext[..])];
    let unbound = || UnboundCipherKey::new(&cipher::AES_256, &key).unwrap();
    let mut encrypting = Box::new(StreamingEncryptingKey::cbc_pkcs7(unbound()).unwrap());
    let mut out = vec![0; plaintext.len() + 32];
    scan.check("streaming encrypt update", &secrets, || {
        black_box(&encrypting.update(&plaintext, &mut out));
    });
    // CBC holds back the last partial block of the 1000 bytes.
    let mut ciphertext = out[..992].to_vec();
    let mut tail = vec![0; 32];
    let (context, update) = encrypting.finish(&mut tail).unwrap();
    ciphertext.extend_from_slice(update.written());
    let mut decrypting = Box::new(StreamingDecryptingKey::cbc_pkcs7(unbound(), context).unwrap());
    scan.check("streaming decrypt update", &secrets, || {
        black_box(&decrypting.update(&ciphertext, &mut out));
    });
    scan.check("streaming decrypt finish", &secrets, || {
        black_box(&decrypting.finish(&mut tail));
    });

    macro_rules! threefish {
        ($t:ty, $name:literal) => {
            let key: Box<[u8; <$t>::BLOCK_LEN]> = Box::new(rand::random());
            let plaintext: Box<[u8; <$t>::BLOCK_LEN]> = Box::new(rand::random());
            let tweak: [u8; threefish::TWEAK_LEN] = rand::random();
            let secrets = [("key", &key[..]), ("plaintext", &plaintext[..])];
            scan.check(concat!($name, " key"), &secrets, || {
                black_box(&<$t>::new(&key));
            });
            let cipher = Box::new(<$t>::new(&key));
            let mut block = Box::new(*plaintext);
            scan.check(concat!($name, " encrypt"), &secrets, || {
                cipher.encrypt_block(&tweak, &mut block);
            });
            scan.check(concat!($name, " decrypt"), &secrets, || {
                cipher.decrypt_block(&tweak, &mut block);
            });
            assert_eq!(block, plaintext);
        };
    }
    threefish!(threefish::Threefish256, "Threefish-256");
    threefish!(threefish::Threefish512, "Threefish-512");
    threefish!(threefish::Threefish1024, "Threefish-1024");
}

pub(super) fn mac_doors(scan: &mut Scan) {
    let rng = SystemRandom::new();
    let key = random_bytes(32);
    let data = random_bytes(1000);
    let secrets = [("key", &key[..])];

    let cmac_key = Box::new(cmac::Key::new(cmac::AES_256, &key).unwrap());
    let tag = cmac::sign(&cmac_key, &data).unwrap();
    scan.check("AES-CMAC generate", &[], || {
        black_box(&cmac::Key::generate(cmac::AES_256));
    });
    scan.check("AES-CMAC verify", &secrets, || {
        black_box(&cmac::verify(&cmac_key, &data, tag.as_ref()));
    });
    // A context moves by value, as does a Poly1305 key: the caller's copies
    // are the caller's to wipe.
    let mut context = Box::new(None);
    scan.check("AES-CMAC context", &secrets, || {
        crate::with_scrubbed_stack(|| {
            *context = Some(cmac::Context::with_key(&cmac_key));
        });
    });
    scan.check("AES-CMAC update", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&(*context).as_mut().unwrap().update(&data));
        });
    });
    let other = Box::new(context.clone());
    scan.check("AES-CMAC context sign", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&context.take().unwrap().sign());
        });
    });
    scan.check("AES-CMAC context verify", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&other.unwrap().verify(tag.as_ref()));
        });
    });

    let gmac_key = Box::new(gmac::Key::new(gmac::AES_256, &key).unwrap());
    let nonce = || aead::Nonce::assume_unique_for_key([3; 12]);
    let tag = gmac::sign(&gmac_key, nonce(), &data).unwrap();
    scan.check("AES-GMAC verify", &secrets, || {
        black_box(&gmac::verify(&gmac_key, nonce(), &data, tag.as_ref()));
    });

    let hmac_key = Box::new(hmac::Key::new(hmac::HMAC_SHA256, &key));
    let tag = hmac::sign(&hmac_key, &data);
    scan.check("HMAC generate", &[], || {
        black_box(&hmac::Key::generate(hmac::HMAC_SHA256, &rng));
    });
    scan.check("HMAC verify", &secrets, || {
        black_box(&hmac::verify(&hmac_key, &data, tag.as_ref()));
    });
    scan.check("HMAC sign_to_buffer", &secrets, || {
        black_box(&hmac::sign_to_buffer(&hmac_key, &data, &mut [0; 64]));
    });
    let mut context = Box::new(None);
    scan.check("HMAC context", &secrets, || {
        crate::with_scrubbed_stack(|| {
            *context = Some(hmac::Context::with_key(&hmac_key));
        });
    });
    scan.check("HMAC update", &secrets, || {
        crate::with_scrubbed_stack(|| {
            (*context).as_mut().unwrap().update(&data);
        });
    });
    scan.check("HMAC context sign", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&context.take().unwrap().sign());
        });
    });
}

pub(super) fn keyed_hash_doors(scan: &mut Scan) {
    let rng = SystemRandom::new();
    let key = random_bytes(32);
    let data = random_bytes(1000);
    let secrets = [("key", &key[..])];
    let kmac_key = Box::new(kmac::Key::new(&kmac::KMAC256, &key, b""));
    let mut tag = [0; 32];
    kmac::sign(&kmac_key, &data, &mut tag).unwrap();
    scan.check("KMAC generate", &[], || {
        black_box(&kmac::Key::generate(&kmac::KMAC256, b"", &rng));
    });
    scan.check("KMAC verify", &secrets, || {
        black_box(&kmac::verify(&kmac_key, &data, &tag));
    });
    let mut context = Box::new(None);
    scan.check("KMAC context", &secrets, || {
        crate::with_scrubbed_stack(|| {
            *context = Some(kmac::Context::with_key(&kmac_key));
        });
    });
    scan.check("KMAC update", &secrets, || {
        crate::with_scrubbed_stack(|| {
            (*context).as_mut().unwrap().update(&data);
        });
    });
    let (verifying, xof) = (Box::new(context.clone()), Box::new(context.clone()));
    scan.check("KMAC context sign", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&context.take().unwrap().sign(&mut [0; 32]));
        });
    });
    scan.check("KMAC context verify", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&verifying.unwrap().verify(&tag));
        });
    });
    let mut reader = Box::new(None);
    scan.check("KMACXOF finish", &secrets, || {
        crate::with_scrubbed_stack(|| {
            *reader = Some(xof.unwrap().finish_xof());
        });
    });
    scan.check("KMACXOF squeeze", &secrets, || {
        crate::with_scrubbed_stack(|| {
            (*reader).as_mut().unwrap().squeeze(&mut [0; 200]);
        });
    });

    let umac_secrets = [("key", &key[..umac::KEY_LEN])];
    let mut umac_key = Box::new(None);
    scan.check("UMAC key", &umac_secrets, || {
        crate::with_scrubbed_stack(|| {
            *umac_key = umac::Key::new(&umac::UMAC_128, &key[..umac::KEY_LEN]).ok();
        });
    });
    let umac_key = umac_key.unwrap();
    let nonce = random_bytes(8);
    let tag = umac::sign(&umac_key, &nonce, &data).unwrap();
    scan.check("UMAC sign", &umac_secrets, || {
        black_box(&umac::sign(&umac_key, &nonce, &data));
    });
    scan.check("UMAC verify", &umac_secrets, || {
        black_box(&umac::verify(&umac_key, &nonce, &data, tag.as_ref()));
    });

    let blake2_key = Box::new(blake2::Key::new(&blake2::BLAKE2B, &key, 32).unwrap());
    let tag = blake2::sign(&blake2_key, &data);
    scan.check("BLAKE2 verify", &secrets, || {
        black_box(&blake2::verify(&blake2_key, &data, tag.as_ref()));
    });
    let mut context = Box::new(None);
    scan.check("BLAKE2 context", &secrets, || {
        crate::with_scrubbed_stack(|| {
            *context = Some(blake2::Context::with_key(&blake2_key));
        });
    });
    scan.check("BLAKE2 update", &secrets, || {
        crate::with_scrubbed_stack(|| {
            (*context).as_mut().unwrap().update(&data);
        });
    });
    let verifying = Box::new(context.clone());
    scan.check("BLAKE2 context finish", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&context.take().unwrap().finish());
        });
    });
    scan.check("BLAKE2 context verify", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&verifying.unwrap().verify(tag.as_ref()));
        });
    });

    let key = random_bytes(32);
    // Past AVX-512's 2 KiB threshold, with blocks and bytes left over for
    // the narrower code after it.
    let data = random_bytes(2100);
    let poly = || poly1305::Key::new(&key).unwrap();
    let secrets = [("key", &key[..])];
    let tag = poly1305::sign(poly(), &data);
    scan.check("Poly1305 key", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&poly1305::Key::new(&key));
        });
    });
    scan.check("Poly1305 sign", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&poly1305::sign(poly(), &data));
        });
    });
    scan.check("Poly1305 verify", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&poly1305::verify(poly(), &data, tag.as_ref()));
        });
    });
    let mut context = Box::new(None);
    scan.check("Poly1305 context", &secrets, || {
        crate::with_scrubbed_stack(|| {
            *context = Some(poly1305::Context::with_key(poly()));
        });
    });
    scan.check("Poly1305 update", &secrets, || {
        crate::with_scrubbed_stack(|| {
            (*context).as_mut().unwrap().update(&data);
        });
    });
    let other = Box::new(poly1305::Context::with_key(poly()));
    scan.check("Poly1305 context sign", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&context.take().unwrap().sign());
        });
    });
    scan.check("Poly1305 context verify", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&other.verify(tag.as_ref()));
        });
    });
}

pub(super) fn kdf_doors(scan: &mut Scan) {
    let secret = random_bytes(32);
    let secrets = [("secret", &secret[..])];
    let mut out = [0; 48];
    scan.check("KBKDF", &secrets, || {
        let alg = kdf::get_kbkdf_ctr_hmac_algorithm(kdf::KbkdfCtrHmacAlgorithmId::Sha256).unwrap();
        black_box(&kdf::kbkdf_ctr_hmac(alg, &secret, b"info", &mut out));
    });
    scan.check("SSKDF digest", &secrets, || {
        let alg = kdf::get_sskdf_digest_algorithm(kdf::SskdfDigestAlgorithmId::Sha256).unwrap();
        black_box(&kdf::sskdf_digest(alg, &secret, b"info", &mut out));
    });
    scan.check("SSKDF HMAC", &secrets, || {
        let alg = kdf::get_sskdf_hmac_algorithm(kdf::SskdfHmacAlgorithmId::Sha256).unwrap();
        black_box(&kdf::sskdf_hmac(alg, &secret, b"info", b"salt", &mut out));
    });
    let iterations = NonZeroU32::new(2).unwrap();
    let alg = pbkdf2::PBKDF2_HMAC_SHA256;
    scan.check("PBKDF2 derive", &secrets, || {
        black_box(&pbkdf2::derive(alg, iterations, b"salt", &secret, &mut out));
    });
    scan.check("PBKDF2 verify", &secrets, || {
        black_box(&pbkdf2::verify(alg, iterations, b"salt", &secret, &out));
    });
    let params = argon2::Params::new(64, 1, 2).unwrap();
    let mut memory = vec![argon2::Block::ZERO; params.block_count()];
    for algorithm in [&argon2::ARGON2I, &argon2::ARGON2ID] {
        let argon2 = argon2::Argon2::new(algorithm, params);
        scan.check(&format!("{algorithm:?} derive"), &secrets, || {
            black_box(&argon2.derive(b"saltsalt", &secret, &mut out, &mut memory));
        });
        scan.check(&format!("{algorithm:?} verify"), &secrets, || {
            black_box(&argon2.verify(b"saltsalt", &secret, &out, &mut memory));
        });
    }
    let prf = || tls_prf::Secret::new(&tls_prf::P_SHA256, &secret).unwrap();
    scan.check("TLS PRF derive", &secrets, || {
        black_box(&prf().derive_with_seed_concatination(b"label", b"one", b"two", 48));
    });
}

pub(super) fn key_wrap_doors(scan: &mut Scan) {
    let key = random_bytes(32);
    let data = random_bytes(40);
    let secrets = [("key", &key[..]), ("wrapped", &data[..32])];
    let kek = || key_wrap::KeyEncryptionKey::new(&key_wrap::AES_256, &key).unwrap();
    let mut wrapped = [0; 48];
    let mut padded = [0; 56];
    let mut out = [0; 48];
    kek().wrap(&data[..32], &mut wrapped).unwrap();
    kek().wrap_with_padding(&data, &mut padded).unwrap();
    // `wrap` and friends take the key by value: see `mac_op_cases`.
    scan.check("AES key unwrap", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&kek().unwrap(&wrapped[..40], &mut out));
        });
    });
    scan.check("AES key wrap with padding", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&kek().wrap_with_padding(&data, &mut padded));
        });
    });
    scan.check("AES key unwrap with padding", &secrets, || {
        crate::with_scrubbed_stack(|| {
            black_box(&kek().unwrap_with_padding(&padded, &mut out));
        });
    });
}

pub(super) fn rand_doors(scan: &mut Scan) {
    scan.check("Drbg with_personalization", &[], || {
        black_box(&crate::rand::Drbg::with_personalization(b"stack residue"));
    });
}

pub(super) fn agreement_doors(scan: &mut Scan) {
    let rng = SystemRandom::new();
    for alg in [&agreement::X25519, &agreement::X448, &agreement::ECDH_P256] {
        scan.check("agreement generate", &[], || {
            black_box(&agreement::PrivateKey::generate(alg));
        });
        scan.check("agreement ephemeral generate", &[], || {
            black_box(&agreement::EphemeralPrivateKey::generate(alg, &rng));
        });
        let key = Box::new(agreement::PrivateKey::generate(alg).unwrap());
        scan.check("agreement export", &[], || {
            let v1: Result<Pkcs8V1Der<'_>, _> = key.as_der();
            let ec: Result<EcPrivateKeyRfc5915Der<'_>, _> = key.as_der();
            let bin: Result<EcPrivateKeyBin<'_>, _> = key.as_be_bytes();
            let x25519: Result<Curve25519SeedBin<'_>, _> = key.as_be_bytes();
            let x448: Result<Curve448SeedBin<'_>, _> = key.as_be_bytes();
            black_box((&v1, &ec, &bin, &x25519, &x448));
        });
    }
    let key = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    let der: EcPrivateKeyRfc5915Der<'_> = key.as_der().unwrap();
    let der = der.as_ref().to_vec();
    scan.check("agreement from_private_key_der", &[], || {
        black_box(&agreement::PrivateKey::from_private_key_der(
            &agreement::ECDH_P256,
            &der,
        ));
    });
}

pub(super) fn signature_doors(scan: &mut Scan) {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    scan.check("ECDSA generate_pkcs8", &[], || {
        black_box(&EcdsaKeyPair::generate_pkcs8(alg, &rng));
    });
    scan.check("ECDSA generate", &[], || {
        black_box(&EcdsaKeyPair::generate(alg));
    });
    let key = Box::new(EcdsaKeyPair::generate(alg).unwrap());
    scan.check("ECDSA export", &[], || {
        let der: Result<EcPrivateKeyRfc5915Der<'_>, _> = key.private_key().as_der();
        black_box(&der);
    });
    let der: EcPrivateKeyRfc5915Der<'_> = key.private_key().as_der().unwrap();
    let der = der.as_ref().to_vec();
    scan.check("ECDSA from_private_key_der", &[], || {
        black_box(&EcdsaKeyPair::from_private_key_der(alg, &der));
    });

    // Both key pairs come from one macro, so their call sites share a line.
    macro_rules! eddsa {
        ($pair:ty) => {
            scan.check("EdDSA generate", &[], || {
                black_box(&<$pair>::generate());
            });
            scan.check("EdDSA generate_pkcs8", &[], || {
                black_box(&<$pair>::generate_pkcs8(&rng));
                black_box(&<$pair>::generate_pkcs8v1(&rng));
            });
            let key = Box::new(<$pair>::generate().unwrap());
            let (v1, v2) = (key.to_pkcs8v1().unwrap(), key.to_pkcs8().unwrap());
            scan.check("EdDSA export", &[], || {
                black_box(&key.to_pkcs8());
                black_box(&key.to_pkcs8v1());
                let v1: Result<Pkcs8V1Der<'_>, _> = key.as_der();
                let v2: Result<Pkcs8V2Der<'_>, _> = key.as_der();
                black_box((&v1, &v2));
            });
            scan.check("EdDSA load", &[], || {
                black_box(&<$pair>::from_pkcs8(v2.as_ref()));
                black_box(&<$pair>::from_pkcs8_maybe_unchecked(v1.as_ref()));
            });
        };
    }
    eddsa!(Ed25519KeyPair);
    eddsa!(Ed448KeyPair);
    let key = Box::new(Ed25519KeyPair::generate().unwrap());
    scan.check("Ed25519 seed", &[], || {
        let seed = key.seed().unwrap();
        let bytes: Result<Curve25519SeedBin<'_>, _> = seed.as_be_bytes();
        black_box(&bytes);
    });
    let key = Box::new(Ed448KeyPair::generate().unwrap());
    scan.check("Ed448 seed", &[], || {
        black_box(&key.seed_bytes());
    });

    let alg = &signature::ML_DSA_44_SIGNING;
    scan.check("ML-DSA generate", &[], || {
        black_box(&PqdsaKeyPair::generate(alg));
    });
    let key = Box::new(PqdsaKeyPair::generate(alg).unwrap());
    let pkcs8 = key.to_pkcs8v1().unwrap();
    scan.check("ML-DSA export", &[], || {
        black_box(&key.to_pkcs8v1());
        let der: Result<Pkcs8V1Der<'_>, _> = key.private_key().as_der();
        let raw: Result<PqdsaPrivateKeyRaw<'_>, _> = key.private_key().as_raw_bytes();
        let seed: Result<PqdsaSeedRaw<'_>, _> = key.private_key().as_raw_bytes();
        black_box((&der, &raw, &seed));
    });
    scan.check("ML-DSA from_pkcs8", &[], || {
        black_box(&PqdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()));
    });
    let _ = key.public_key();
}

pub(super) fn rsa_doors(scan: &mut Scan) {
    scan.check("RSA generate", &[], || {
        black_box(&crate::rsa::KeyPair::generate(KeySize::Rsa2048));
    });
    scan.check("RSA decrypting generate", &[], || {
        black_box(&PrivateDecryptingKey::generate(KeySize::Rsa2048));
    });
    let key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
    let pkcs8: Pkcs8V1Der<'_> = key.as_der().unwrap();
    let pkcs8 = pkcs8.as_ref().to_vec();
    scan.check("RSA decrypting export and load", &[], || {
        let der: Result<Pkcs8V1Der<'_>, _> = key.as_der();
        black_box(&der);
        black_box(&PrivateDecryptingKey::from_pkcs8(&pkcs8));
    });
    let public = Pkcs1PublicEncryptingKey::new(key.public_key()).unwrap();
    let session = random_bytes(32);
    let mut ciphertext = vec![0; key.key_size_bytes()];
    let ciphertext = public.encrypt(&session, &mut ciphertext).unwrap().to_vec();
    let private = Box::new(Pkcs1PrivateDecryptingKey::new(key).unwrap());
    let secrets = [("session key", &session[..])];
    // The plaintext lands in `out`, on the heap.
    let mut out = vec![0; 512];
    scan.check("RSA PKCS#1 decrypt", &secrets, || {
        black_box(&private.decrypt(&ciphertext, &mut out));
    });
    scan.check("RSA PKCS#1 decrypt_session_key", &secrets, || {
        black_box(&private.decrypt_session_key(&ciphertext, &mut out[..32]));
    });
}

pub(super) fn hpke_doors(scan: &mut Scan) {
    let suite = hpke::Suite::new(
        hpke::Kem::DhKemX25519,
        hpke::Kdf::HkdfSha256,
        hpke::Aead::ChaCha20Poly1305,
    );
    scan.check("HPKE generate_key_pair", &[], || {
        black_box(&suite.generate_key_pair());
    });
    let (public, private) = suite.generate_key_pair().unwrap();
    let private = private.as_ref().to_vec();
    scan.check("HPKE setup_sender", &[("key", &private[..])], || {
        black_box(&suite.setup_sender(public.as_ref(), b"", None));
    });
    let (enc, mut sender) = suite.setup_sender(public.as_ref(), b"", None).unwrap();
    let plaintext = random_bytes(100);
    let mut data = plaintext.clone();
    let tag = sender.seal_in_place_separate_tag(b"", &mut data).unwrap();
    data.extend_from_slice(tag.as_ref());
    let recipient = Box::new(
        suite
            .setup_recipient(enc.as_ref(), &private, b"", None)
            .unwrap(),
    );
    let mut recipient = recipient;
    scan.check("HPKE open", &[("plaintext", &plaintext[..])], || {
        black_box(&recipient.open_in_place(b"", &mut data));
    });
    let mut exported = [0; 32];
    let memory = scan.left_behind(|| recipient.export(b"context", &mut exported).unwrap());
    scan.report(
        "HPKE recipient export",
        &memory,
        &[("output", &exported[..])],
    );
}

/// SipHash, Elligator 2 and Red25519, which I2P uses.
pub(super) fn i2p_doors(scan: &mut Scan) {
    let key = random_bytes(siphash::KEY_LEN);
    let data = random_bytes(1000);
    let secrets = [("key", &key[..])];
    scan.check("SipHash key", &secrets, || {
        black_box(&siphash::Key::new(&key));
    });
    let sip_key = Box::new(siphash::Key::new(&key).unwrap());
    let tag = siphash::sign(&sip_key, &data);
    scan.check("SipHash sign", &secrets, || {
        black_box(&siphash::sign(&sip_key, &data));
    });
    scan.check("SipHash verify", &secrets, || {
        black_box(&siphash::verify(&sip_key, &data, tag.as_ref()));
    });

    let representative: [u8; 32] = rand::random();
    scan.check(
        "Elligator 2 map",
        &[("representative", &representative[..])],
        || {
            black_box(&elligator2::map(&representative));
        },
    );
    scan.check("Elligator 2 key pair", &[], || {
        black_box(&elligator2::KeyPair::generate());
    });
    let public_key = elligator2::map(&representative);
    scan.check("Elligator 2 inverse", &[], || {
        black_box(&elligator2::inverse(&public_key));
    });

    let seed = random_bytes(32);
    let key = Box::new(Red25519KeyPair::from_ed25519_seed(&seed).unwrap());
    let scalar = key.private_key_bytes().unwrap().as_ref().to_vec();
    let alpha: [u8; 64] = core::array::from_fn(|_| rand::random());
    let secrets = [
        ("seed", &seed[..]),
        ("scalar", &scalar[..]),
        ("alpha", &alpha[..]),
    ];
    scan.check("Red25519 generate", &[], || {
        black_box(&Red25519KeyPair::generate());
    });
    scan.check("Red25519 from_ed25519_seed", &secrets, || {
        black_box(&Red25519KeyPair::from_ed25519_seed(&seed));
    });
    scan.check("Red25519 from_private_key", &secrets, || {
        black_box(&Red25519KeyPair::from_private_key(&scalar));
    });
    scan.check("Red25519 export", &secrets, || {
        black_box(&key.private_key_bytes());
    });
    scan.check("Red25519 sign", &secrets, || {
        black_box(&key.sign(&data));
    });
    scan.check("Red25519 blind", &secrets, || {
        black_box(&key.blind(&alpha));
    });
    let public_key = key.public_key().as_ref().to_vec();
    scan.check("Red25519 blind_public_key", &secrets, || {
        black_box(&Red25519KeyPair::blind_public_key(&public_key, &alpha));
    });
}
