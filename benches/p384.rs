//! NIST P-384 ECDH and ECDSA against ring, aws-lc-rs and `RustCrypto`'s `p384`.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/agreement.rs"]
mod agreement;
#[macro_use]
#[path = "common/weierstrass.rs"]
mod weierstrass;

use common::{group, random, should_run};
use criterion::{Criterion, criterion_group, criterion_main};

fn bench(c: &mut Criterion) {
    let mut group = group(c, "P-384");
    let msg = random::<32>();

    if should_run("tachyon") {
        agree!(group, "ECDH/Tachyon", tachyon_crypto::ECDH_P384);
        ecdsa!(
            group,
            "Tachyon",
            tachyon_crypto,
            ECDSA_P384_SHA384_FIXED_SIGNING,
            ECDSA_P384_SHA384_FIXED,
            msg
        );
    }
    if should_run("ring") {
        agree!(group, "ECDH/Ring", ring::ECDH_P384);
        ecdsa!(
            group,
            "Ring",
            ring,
            ECDSA_P384_SHA384_FIXED_SIGNING,
            ECDSA_P384_SHA384_FIXED,
            msg
        );
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        agree_aws_lc!(group, "ECDH/AwsLc", ECDH_P384);
        ecdsa!(
            group,
            "AwsLc",
            aws_lc_rs,
            ECDSA_P384_SHA384_FIXED_SIGNING,
            ECDSA_P384_SHA384_FIXED,
            msg
        );
    }
    if should_run("rustcrypto") {
        rustcrypto!(group, p384, msg);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
