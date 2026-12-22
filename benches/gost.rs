//! Streebog, Kuznyechik and Magma (MGM, CTR), and GOST R 34.10-2012
//! signatures and ECDH. None of the other libraries here has them.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/agreement.rs"]
mod agreement;

use common::{SIZES, bytes, group, random, random_vec};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::aead::{Aad, KUZNYECHIK_MGM, LessSafeKey, MAGMA_MGM, Nonce, UnboundKey};
use glomar::gost::{BlockCipher, CtrAcpkm};
use glomar::signature::{self, GostKeyPair, KeyPair as _, UnparsedPublicKey};
use std::hint::black_box;

fn streebog(c: &mut Criterion) {
    use glomar::digest::{STREEBOG_256, STREEBOG_512, digest};
    let mut group = group(c, "Streebog");
    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));
        for (name, algorithm) in [("256/Glomar", &STREEBOG_256), ("512/Glomar", &STREEBOG_512)] {
            group.bench_function(BenchmarkId::new(name, size), |b| {
                b.iter(|| digest(algorithm, black_box(&msg)));
            });
        }
    }
    group.finish();
}

fn ciphers(c: &mut Criterion) {
    let mut group = group(c, "GOST R 34.12-2015");
    let key = random::<32>();
    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));
        for (name, algorithm) in [
            ("Kuznyechik-MGM/Glomar", &KUZNYECHIK_MGM),
            ("Magma-MGM/Glomar", &MAGMA_MGM),
        ] {
            let key = LessSafeKey::new(UnboundKey::new(algorithm, &key).unwrap());
            let nonce = [0; 16];
            let nonce = nonce.split_at(algorithm.nonce_len()).0;
            group.bench_function(BenchmarkId::new(name, size), |b| {
                b.iter(|| {
                    let nonce = Nonce::try_assume_unique_for_key(nonce).unwrap();
                    key.seal_in_place_separate_tag(nonce, Aad::empty(), black_box(&mut buf[..]))
                });
            });
        }
        for (name, cipher, section) in [
            ("Kuznyechik-CTR-ACPKM/Glomar", BlockCipher::Kuznyechik, 4096),
            ("Magma-CTR-ACPKM/Glomar", BlockCipher::Magma, 1024),
        ] {
            let iv = [0; 8];
            let iv = iv.split_at(cipher.block_len() >> 1).0;
            group.bench_function(BenchmarkId::new(name, size), |b| {
                b.iter(|| {
                    let mut stream = CtrAcpkm::new(cipher, &key, iv, section).unwrap();
                    stream.apply(black_box(&mut buf))
                });
            });
        }
    }
    group.finish();
}

fn curves(c: &mut Criterion) {
    let msg = random::<32>();
    let mut group = group(c, "GOST R 34.10-2012");
    for alg in [
        &signature::GOST_GC256A,
        &signature::GOST_GC256B,
        &signature::GOST_GC256C,
        &signature::GOST_GC256D,
        &signature::GOST_GC512A,
        &signature::GOST_GC512B,
        &signature::GOST_GC512C,
    ] {
        let pair = GostKeyPair::generate(alg).unwrap();
        group.bench_function(format!("{alg:?}/Sign/Glomar"), |b| {
            b.iter(|| pair.sign(black_box(&msg)));
        });
        let sig = pair.sign(&msg).unwrap();
        let key = UnparsedPublicKey::new(alg, pair.public_key().as_ref());
        key.verify(&msg, sig.as_ref()).unwrap();
        group.bench_function(format!("{alg:?}/Verify/Glomar"), |b| {
            b.iter(|| key.verify(black_box(&msg), sig.as_ref()));
        });
    }
    agree!(group, "GC256A/ECDH/Glomar", glomar::ECDH_GC256A);
    agree!(group, "GC256B/ECDH/Glomar", glomar::ECDH_GC256B);
    agree!(group, "GC512A/ECDH/Glomar", glomar::ECDH_GC512A);
    agree!(group, "GC512C/ECDH/Glomar", glomar::ECDH_GC512C);
    group.finish();
}

criterion_group!(benches, streebog, ciphers, curves);
criterion_main!(benches);
