//! Ascon-AEAD128 sealing and Ascon-Hash256 (SP 800-232), against
//! `RustCrypto`'s `ascon-aead` and `ascon-hash`.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use ascon_aead::aead::{AeadInOut, KeyInit};
use common::{SIZES, bytes, group, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::aead::{ASCON_AEAD128, Aad, LessSafeKey, Nonce, UnboundKey};
use glomar::digest::{ASCON_HASH256, digest};
use sha2::Digest as _;
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    let mut group = group(c, "Ascon");
    let raw_key = random::<16>();
    let key = LessSafeKey::new(UnboundKey::new(&ASCON_AEAD128, &raw_key).unwrap());

    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));

        if should_run("glomar") {
            group.bench_function(BenchmarkId::new("Ascon-AEAD128/Glomar", size), |b| {
                b.iter(|| {
                    key.seal_in_place_separate_tag(
                        Nonce::try_assume_unique_for_key(&[0; 16]).unwrap(),
                        Aad::empty(),
                        black_box(buf.as_mut_slice()),
                    )
                });
            });
            group.bench_function(BenchmarkId::new("Ascon-Hash256/Glomar", size), |b| {
                b.iter(|| digest(&ASCON_HASH256, black_box(&buf)));
            });
        }
        if should_run("rustcrypto") {
            let cipher = ascon_aead::AsconAead128::new_from_slice(&raw_key).unwrap();
            let nonce = ascon_aead::AsconAead128Nonce::default();
            group.bench_function(BenchmarkId::new("Ascon-AEAD128/RustCrypto", size), |b| {
                b.iter(|| cipher.encrypt_inout_detached(&nonce, &[], black_box(&mut *buf).into()));
            });
            group.bench_function(BenchmarkId::new("Ascon-Hash256/RustCrypto", size), |b| {
                b.iter(|| ascon_hash::AsconHash256::digest(black_box(&buf)));
            });
        }
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
