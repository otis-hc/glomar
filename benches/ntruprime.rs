//! Streamlined NTRU Prime and NTRU `LPRime` key generation, encapsulation
//! and decapsulation, every round-3 parameter set, against `RustCrypto`'s
//! (unaudited) `sntrup-kem` for Streamlined; ring and aws-lc-rs have no NTRU
//! Prime. `sntrup-kem` uses AVX2 only when the build enables it (`-C
//! target-cpu=native`), with no runtime detection.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::kem::{self, DecapsulationKey};

fn bench_set(group: &mut common::Group<'_>, alg: &'static kem::Algorithm, set: &str) {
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

fn bench_rustcrypto<P: sntrup_kem::SntrupParams>(group: &mut common::Group<'_>, set: &str) {
    use sntrup_kem::SntrupKem;
    let (ek, dk) = SntrupKem::<P>::generate_key(&mut rand::rng());
    let (ct, k) = ek.encapsulate(&mut rand::rng());
    assert_eq!(dk.decapsulate(&ct), k);
    group.bench_function(BenchmarkId::new("KeyGen/RustCrypto", set), |b| {
        b.iter(|| SntrupKem::<P>::generate_key(&mut rand::rng()));
    });
    group.bench_function(BenchmarkId::new("Encaps/RustCrypto", set), |b| {
        b.iter(|| ek.encapsulate(&mut rand::rng()));
    });
    group.bench_function(BenchmarkId::new("Decaps/RustCrypto", set), |b| {
        b.iter(|| dk.decapsulate(&ct));
    });
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "NTRU Prime");
    if should_run("rustcrypto") {
        bench_rustcrypto::<sntrup_kem::Sntrup653Params>(&mut group, "sntrup653");
        bench_rustcrypto::<sntrup_kem::Sntrup761Params>(&mut group, "sntrup761");
        bench_rustcrypto::<sntrup_kem::Sntrup857Params>(&mut group, "sntrup857");
        bench_rustcrypto::<sntrup_kem::Sntrup953Params>(&mut group, "sntrup953");
        bench_rustcrypto::<sntrup_kem::Sntrup1013Params>(&mut group, "sntrup1013");
        bench_rustcrypto::<sntrup_kem::Sntrup1277Params>(&mut group, "sntrup1277");
    }
    if !should_run("glomar") {
        group.finish();
        return;
    }
    for (alg, set) in [
        (&kem::SNTRUP_653, "sntrup653"),
        (&kem::SNTRUP_761, "sntrup761"),
        (&kem::SNTRUP_857, "sntrup857"),
        (&kem::SNTRUP_953, "sntrup953"),
        (&kem::SNTRUP_1013, "sntrup1013"),
        (&kem::SNTRUP_1277, "sntrup1277"),
        (&kem::NTRULPR_653, "ntrulpr653"),
        (&kem::NTRULPR_761, "ntrulpr761"),
        (&kem::NTRULPR_857, "ntrulpr857"),
        (&kem::NTRULPR_953, "ntrulpr953"),
        (&kem::NTRULPR_1013, "ntrulpr1013"),
        (&kem::NTRULPR_1277, "ntrulpr1277"),
    ] {
        bench_set(&mut group, alg, set);
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
