//! Threefish-256, -512 and -1024 against `RustCrypto`'s `threefish`; ring and
//! aws-lc-rs have none. 16 KiB, each block under its own tweak (its position,
//! as Skein's UBI does), so both sides set the tweak per block: glomar takes
//! it per call, `RustCrypto` precomputes subkeys per key and tweak.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{bytes, random, random_vec, should_run};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const LEN: usize = 16 * 1024;

fn tweak(i: usize) -> [u8; 16] {
    u128::try_from(i).unwrap().to_le_bytes()
}

macro_rules! width {
    ($group:expr, $name:ident, $bytes:literal, $words:literal) => {{
        let key = random::<$bytes>();
        let mut buf = random_vec(LEN);
        let name = stringify!($name);
        if should_run("glomar") {
            let cipher = glomar::hazmat::threefish::$name::new(&key);
            $group.bench_function(format!("{name}/Glomar"), |b| {
                b.iter(|| {
                    let blocks = black_box(&mut buf).as_chunks_mut::<$bytes>().0;
                    for (i, block) in blocks.iter_mut().enumerate() {
                        cipher.encrypt_block(&tweak(i), block);
                    }
                });
            });
        }
        if should_run("rustcrypto") {
            $group.bench_function(format!("{name}/RustCrypto"), |b| {
                b.iter(|| {
                    let blocks = black_box(&mut buf).as_chunks_mut::<$bytes>().0;
                    for (i, block) in blocks.iter_mut().enumerate() {
                        let cipher = threefish::$name::new_with_tweak(&key, &tweak(i));
                        let mut words = [0; $words];
                        for (word, chunk) in words.iter_mut().zip(block.as_chunks::<8>().0) {
                            *word = u64::from_le_bytes(*chunk);
                        }
                        cipher.encrypt_block_u64(&mut words);
                        for (chunk, word) in block.as_chunks_mut::<8>().0.iter_mut().zip(&words) {
                            *chunk = word.to_le_bytes();
                        }
                    }
                });
            });
        }
    }};
}

fn threefish(c: &mut Criterion) {
    let mut group = common::group(c, "Threefish");
    group.throughput(bytes(LEN));
    width!(group, Threefish256, 32, 4);
    width!(group, Threefish512, 64, 8);
    width!(group, Threefish1024, 128, 16);
    group.finish();
}

criterion_group!(benches, threefish);
criterion_main!(benches);
