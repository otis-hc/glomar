//! UOV key generation, signing and verification, every parameter set. ring
//! and aws-lc-rs have no UOV, and no audited Rust UOV exists to compare
//! against.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::signature::{self, UnparsedPublicKey, UovKeyPair};

fn bench(c: &mut Criterion) {
    let mut group = group(c, "UOV");
    if !should_run("glomar") {
        group.finish();
        return;
    }
    let msg = [0x5a; 32];
    for (alg, verify, set) in [
        (&signature::UOV_IP_SIGNING, &signature::UOV_IP, "uov-Ip"),
        (&signature::UOV_IS_SIGNING, &signature::UOV_IS, "uov-Is"),
        (&signature::UOV_III_SIGNING, &signature::UOV_III, "uov-III"),
        (&signature::UOV_V_SIGNING, &signature::UOV_V, "uov-V"),
    ] {
        let mut public_key = vec![0; alg.public_key_len()];
        let key = UovKeyPair::generate(alg, &mut public_key).unwrap();
        let mut sig = vec![0; alg.signature_len()];
        key.sign(&msg, &mut sig).unwrap();
        let peer = UnparsedPublicKey::new(verify, &public_key);
        peer.verify(&msg, &sig).unwrap();
        let mut scratch = vec![0; alg.public_key_len()];
        group.bench_function(BenchmarkId::new("KeyGen/Glomar", set), |b| {
            b.iter(|| key.public_key(&mut scratch));
        });
        group.bench_function(BenchmarkId::new("Sign/Glomar", set), |b| {
            b.iter(|| key.sign(&msg, &mut sig));
        });
        group.bench_function(BenchmarkId::new("Verify/Glomar", set), |b| {
            b.iter(|| peer.verify(&msg, &sig));
        });
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
