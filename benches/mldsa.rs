//! ML-DSA-44, -65 and -87 key generation, hedged signing and verification
//! against aws-lc-rs; ring has no ML-DSA, and `RustCrypto`'s `ml-dsa` is
//! unaudited.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use common::{group, random, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Through `$krate`'s `aws-lc-rs`-shaped PQDSA API.
macro_rules! mldsa {
    ($group:ident, $label:literal, $krate:ident, $signing:ident, $verify:ident, $set:literal, $msg:ident) => {{
        use $krate::signature::{KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, $signing, $verify};
        let key = PqdsaKeyPair::generate(&$signing).unwrap();
        let mut sig = vec![0; $signing.signature_len()];
        key.sign(&$msg, &mut sig).unwrap();
        let peer = UnparsedPublicKey::new(&$verify, key.public_key().as_ref());
        peer.verify(&$msg, &sig).unwrap();
        let mut out = sig.clone();
        $group.bench_function(BenchmarkId::new(concat!("KeyGen/", $label), $set), |b| {
            b.iter(|| PqdsaKeyPair::generate(&$signing));
        });
        $group.bench_function(BenchmarkId::new(concat!("Sign/", $label), $set), |b| {
            b.iter(|| key.sign(black_box(&$msg), &mut out));
        });
        $group.bench_function(BenchmarkId::new(concat!("Verify/", $label), $set), |b| {
            b.iter(|| peer.verify(black_box(&$msg), &sig));
        });
    }};
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "ML-DSA");
    let msg = random::<32>();

    if should_run("tachyon") {
        mldsa!(
            group,
            "Tachyon",
            tachyon_crypto,
            ML_DSA_44_SIGNING,
            ML_DSA_44,
            "44",
            msg
        );
        mldsa!(
            group,
            "Tachyon",
            tachyon_crypto,
            ML_DSA_65_SIGNING,
            ML_DSA_65,
            "65",
            msg
        );
        mldsa!(
            group,
            "Tachyon",
            tachyon_crypto,
            ML_DSA_87_SIGNING,
            ML_DSA_87,
            "87",
            msg
        );
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        mldsa!(
            group,
            "AwsLc",
            aws_lc_rs,
            ML_DSA_44_SIGNING,
            ML_DSA_44,
            "44",
            msg
        );
        mldsa!(
            group,
            "AwsLc",
            aws_lc_rs,
            ML_DSA_65_SIGNING,
            ML_DSA_65,
            "65",
            msg
        );
        mldsa!(
            group,
            "AwsLc",
            aws_lc_rs,
            ML_DSA_87_SIGNING,
            ML_DSA_87,
            "87",
            msg
        );
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
