//! SM3, SM4 (CTR, GCM, CCM) and SM2 (ECDH, signatures, encryption) against
//! `RustCrypto`'s `sm3`, `sm4` and `sm2`; ring and aws-lc-rs have none of
//! them. SM2 encrypts a 32-byte session key; its `RustCrypto` ECDH goes
//! through `elliptic-curve`'s generic `EphemeralSecret`.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/aead.rs"]
mod aead;
#[macro_use]
#[path = "common/agreement.rs"]
mod agreement;
#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

use common::{SIZES, bytes, group, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

fn sm3(c: &mut Criterion) {
    use sm3::Digest as _;
    let mut group = group(c, "SM3");
    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));
        if should_run("glomar") {
            group.bench_function(BenchmarkId::new("Glomar", size), |b| {
                b.iter(|| glomar::digest::digest(&glomar::digest::SM3, black_box(&msg)));
            });
        }
        if should_run("rustcrypto") {
            group.bench_function(BenchmarkId::new("RustCrypto", size), |b| {
                b.iter(|| sm3::Sm3::digest(black_box(&msg)));
            });
        }
    }
    group.finish();
}

fn sm4(c: &mut Criterion) {
    let mut group = group(c, "SM4");
    let key = random::<16>();
    let iv = random::<16>();
    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));
        if should_run("glomar") {
            use glomar::cipher::{EncryptingKey, EncryptionContext, SM4, UnboundCipherKey};
            let ctr = EncryptingKey::ctr(UnboundCipherKey::new(&SM4, &key).unwrap()).unwrap();
            group.bench_function(BenchmarkId::new("CTR/Glomar", size), |b| {
                b.iter(|| {
                    let context = EncryptionContext::Iv128(iv.into());
                    ctr.less_safe_encrypt(black_box(&mut buf), context)
                });
            });
            seal!(group, "GCM/Glomar", glomar::SM4_GCM, &key, buf);
            seal!(group, "CCM/Glomar", glomar::SM4_CCM, &key, buf);
        }
        if should_run("rustcrypto") {
            use aes_gcm::aead::consts::{U12, U16};
            use ctr::cipher::{KeyIvInit as _, StreamCipher as _};
            type Gcm = aes_gcm::AesGcm<sm4::Sm4, U12>;
            type Ccm = ccm::Ccm<sm4::Sm4, U16, U12>;
            group.bench_function(BenchmarkId::new("CTR/RustCrypto", size), |b| {
                b.iter(|| {
                    let mut ctr = ctr::Ctr128BE::<sm4::Sm4>::new(&key.into(), &iv.into());
                    ctr.apply_keystream(black_box(&mut buf));
                });
            });
            aead::rustcrypto::<Gcm>(&mut group, "GCM/RustCrypto", &key, &mut buf);
            aead::rustcrypto::<Ccm>(&mut group, "CCM/RustCrypto", &key, &mut buf);
        }
    }
    group.finish();
}

fn sm2(c: &mut Criterion) {
    let msg = random::<32>();
    let mut group = group(c, "SM2");
    if should_run("glomar") {
        use glomar::sm2::{PrivateDecryptingKey, ciphertext_len};
        agree!(group, "ECDH/Glomar", glomar::ECDH_SM2);
        ecdsa!(
            group,
            "Glomar",
            glomar,
            SM2_SM3_FIXED_SIGNING,
            SM2_SM3_FIXED,
            msg
        );
        let rng = glomar::rand::SystemRandom::new();
        let key = PrivateDecryptingKey::generate().unwrap();
        let mut ciphertext = [0; ciphertext_len(32)];
        let mut plaintext = [0; 32];
        key.public_key()
            .encrypt(&rng, &msg, &mut ciphertext)
            .unwrap();
        group.bench_function("Encrypt/Glomar", |b| {
            b.iter(|| {
                key.public_key()
                    .encrypt(&rng, black_box(&msg), &mut ciphertext)
                    .map(|c| c.len())
            });
        });
        key.public_key()
            .encrypt(&rng, &msg, &mut ciphertext)
            .unwrap();
        group.bench_function("Decrypt/Glomar", |b| {
            b.iter(|| {
                key.decrypt(black_box(&ciphertext), &mut plaintext)
                    .map(|p| p.len())
            });
        });
    }
    if should_run("rustcrypto") {
        use sm2::dsa::signature::{Signer as _, Verifier as _};
        use sm2::elliptic_curve::Generate as _;
        use sm2::elliptic_curve::ecdh::EphemeralSecret;

        let peer = sm2::SecretKey::generate().public_key();
        group.bench_function("ECDH/RustCrypto", |b| {
            b.iter(|| {
                let key = EphemeralSecret::<sm2::Sm2>::generate();
                let public = key.public_key();
                let shared = key.diffie_hellman(&peer);
                (public, shared.raw_secret_bytes().first().copied())
            });
        });

        let secret = sm2::SecretKey::generate();
        let key = sm2::dsa::SigningKey::new("1234567812345678", &secret).unwrap();
        let sig: sm2::dsa::Signature = key.sign(&msg);
        let public = key.verifying_key().clone();
        public.verify(&msg, &sig).unwrap();
        group.bench_function("ECDSA-Sign/RustCrypto", |b| {
            b.iter(|| -> sm2::dsa::Signature { key.sign(black_box(&msg)) });
        });
        group.bench_function("ECDSA-Verify/RustCrypto", |b| {
            b.iter(|| public.verify(black_box(&msg), &sig));
        });

        let key = sm2::pke::DecryptingKey::new(secret);
        let ciphertext = key
            .encrypting_key()
            .encrypt(&mut rand::rng(), &msg)
            .unwrap();
        group.bench_function("Encrypt/RustCrypto", |b| {
            b.iter(|| {
                key.encrypting_key()
                    .encrypt(&mut rand::rng(), black_box(&msg))
            });
        });
        group.bench_function("Decrypt/RustCrypto", |b| {
            b.iter(|| key.decrypt(black_box(&ciphertext)));
        });
    }
    group.finish();
}

criterion_group!(benches, sm3, sm4, sm2);
criterion_main!(benches);
