//! HQC key generation, encapsulation and decapsulation, every parameter set.
//! ring and aws-lc-rs have no HQC, and no audited Rust HQC exists to compare
//! against.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::kem::{self, DecapsulationKey};

fn bench(c: &mut Criterion) {
    let mut group = group(c, "HQC");
    if !should_run("glomar") {
        group.finish();
        return;
    }
    for (alg, set) in [
        (&kem::HQC_1, "hqc-1"),
        (&kem::HQC_3, "hqc-3"),
        (&kem::HQC_5, "hqc-5"),
    ] {
        let dk = DecapsulationKey::generate(alg).unwrap();
        let ek = dk.encapsulation_key().unwrap();
        let (ct, k) = ek.encapsulate().unwrap();
        assert_eq!(
            dk.decapsulate(ct.as_ref().into()).unwrap().as_ref(),
            k.as_ref()
        );
        group.bench_function(BenchmarkId::new("KeyGen/Glomar", set), |b| {
            b.iter(|| DecapsulationKey::generate(alg));
        });
        group.bench_function(BenchmarkId::new("Encaps/Glomar", set), |b| {
            b.iter(|| ek.encapsulate());
        });
        group.bench_function(BenchmarkId::new("Decaps/Glomar", set), |b| {
            b.iter(|| dk.decapsulate(ct.as_ref().into()));
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
