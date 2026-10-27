//! ML-KEM-512, -768 and -1024 key generation, encapsulation and
//! decapsulation against aws-lc-rs; ring has no ML-KEM, and `RustCrypto`'s
//! `ml-kem` is unaudited.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};

/// Through `$krate`'s `aws-lc-rs`-shaped KEM API.
macro_rules! mlkem {
    ($group:ident, $label:literal, $krate:ident :: $alg:ident, $set:literal) => {{
        use $krate::kem::{DecapsulationKey, $alg};
        let dk = DecapsulationKey::generate(&$alg).unwrap();
        let ek = dk.encapsulation_key().unwrap();
        let (ct, _) = ek.encapsulate().unwrap();
        dk.decapsulate(ct.as_ref().into()).unwrap();
        $group.bench_function(BenchmarkId::new(concat!("KeyGen/", $label), $set), |b| {
            b.iter(|| DecapsulationKey::generate(&$alg));
        });
        $group.bench_function(BenchmarkId::new(concat!("Encaps/", $label), $set), |b| {
            b.iter(|| ek.encapsulate());
        });
        $group.bench_function(BenchmarkId::new(concat!("Decaps/", $label), $set), |b| {
            b.iter(|| dk.decapsulate(ct.as_ref().into()));
        });
    }};
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "ML-KEM");

    if should_run("tachyon") {
        mlkem!(group, "Tachyon", tachyon_crypto::ML_KEM_512, "512");
        mlkem!(group, "Tachyon", tachyon_crypto::ML_KEM_768, "768");
        mlkem!(group, "Tachyon", tachyon_crypto::ML_KEM_1024, "1024");
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        mlkem!(group, "AwsLc", aws_lc_rs::ML_KEM_512, "512");
        mlkem!(group, "AwsLc", aws_lc_rs::ML_KEM_768, "768");
        mlkem!(group, "AwsLc", aws_lc_rs::ML_KEM_1024, "1024");
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
