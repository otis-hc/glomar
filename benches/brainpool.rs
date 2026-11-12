//! brainpoolP256r1, P384r1 and P512r1 ECDH and ECDSA against `RustCrypto`'s
//! `bp256` and `bp384` (no `RustCrypto` crate has P512r1); neither ring nor
//! aws-lc-rs has Brainpool.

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

/// A `RustCrypto` Brainpool curve in the shape `rustcrypto!` expects.
macro_rules! shim {
    ($name:ident, $krate:ident :: $curve:ident) => {
        mod $name {
            pub(crate) use $krate::elliptic_curve;
            type C = $krate::$curve;
            pub(crate) type SecretKey = elliptic_curve::SecretKey<C>;
            pub(crate) mod ecdh {
                pub(crate) type EphemeralSecret =
                    super::elliptic_curve::ecdh::EphemeralSecret<super::C>;
            }
            pub(crate) mod ecdsa {
                pub(crate) use ::ecdsa::signature;
                pub(crate) type SigningKey = ::ecdsa::SigningKey<super::C>;
                pub(crate) type Signature = ::ecdsa::Signature<super::C>;
            }
        }
    };
}

shim!(bp256r1, bp256::BrainpoolP256r1);
shim!(bp384r1, bp384::BrainpoolP384r1);

/// One curve: glomar's ECDH and ECDSA, then `RustCrypto`'s if it has one.
macro_rules! curve {
    ($fn:ident, $name:literal, $ecdh:ident, $signing:ident, $verify:ident $(, $rustcrypto:ident)?) => {
        fn $fn(c: &mut Criterion) {
            let msg = random::<32>();
            let mut group = group(c, $name);
            if should_run("glomar") {
                agree!(group, "ECDH/Glomar", glomar::$ecdh);
                ecdsa!(group, "Glomar", glomar, $signing, $verify, msg);
            }
            $(if should_run("rustcrypto") {
                rustcrypto!(group, $rustcrypto, msg);
            })?
            group.finish();
        }
    };
}

curve!(
    p256r1,
    "brainpoolP256r1",
    ECDH_BRAINPOOLP256R1,
    ECDSA_BRAINPOOLP256R1_SHA256_FIXED_SIGNING,
    ECDSA_BRAINPOOLP256R1_SHA256_FIXED,
    bp256r1
);
curve!(
    p384r1,
    "brainpoolP384r1",
    ECDH_BRAINPOOLP384R1,
    ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
    ECDSA_BRAINPOOLP384R1_SHA384_FIXED,
    bp384r1
);
curve!(
    p512r1,
    "brainpoolP512r1",
    ECDH_BRAINPOOLP512R1,
    ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING,
    ECDSA_BRAINPOOLP512R1_SHA512_FIXED
);

criterion_group!(benches, p256r1, p384r1, p512r1);
criterion_main!(benches);
