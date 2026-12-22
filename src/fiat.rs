//! fiat-crypto's generated field and scalar arithmetic, machine-checked in
//! Coq for functional correctness. The files in `vendor/fiat-crypto/` are
//! kept as generated but for wrapping arithmetic (see `tools/vendor.sh`), so
//! rustfmt skips them and `scripts/check.sh` checks their hashes. fiat proves
//! no operation overflows, so overflow checks would only add dead branches on
//! secrets.

#![allow(
    unreachable_pub,
    non_camel_case_types,
    unused_parens,
    trivial_numeric_casts,
    dead_code,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::doc_markdown,
    clippy::identity_op,
    clippy::inline_always,
    clippy::mut_mut,
    clippy::needless_lifetimes,
    clippy::needless_type_cast,
    clippy::similar_names,
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::unnecessary_cast,
    clippy::unreadable_literal,
    reason = "generated, proven code; kept as generated"
)]

#[path = "../vendor/fiat-crypto/curve25519_64.rs"]
#[rustfmt::skip]
pub(crate) mod curve25519;

#[path = "../vendor/fiat-crypto/curve25519_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod curve25519_scalar;

#[path = "../vendor/fiat-crypto/p448_solinas_64.rs"]
#[rustfmt::skip]
pub(crate) mod p448;

#[path = "../vendor/fiat-crypto/curve448_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod curve448_scalar;

#[path = "../vendor/fiat-crypto/p256_64.rs"]
#[rustfmt::skip]
pub(crate) mod p256;

#[path = "../vendor/fiat-crypto/p256_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod p256_scalar;

#[path = "../vendor/fiat-crypto/p384_64.rs"]
#[rustfmt::skip]
pub(crate) mod p384;

#[path = "../vendor/fiat-crypto/p384_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod p384_scalar;

#[path = "../vendor/fiat-crypto/p521_64.rs"]
#[rustfmt::skip]
pub(crate) mod p521;

#[path = "../vendor/fiat-crypto/p521_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod p521_scalar;

#[path = "../vendor/fiat-crypto/secp256k1_montgomery_64.rs"]
#[rustfmt::skip]
pub(crate) mod secp256k1;

#[path = "../vendor/fiat-crypto/secp256k1_montgomery_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod secp256k1_scalar;

#[path = "../vendor/fiat-crypto/poly1305_64.rs"]
#[rustfmt::skip]
pub(crate) mod poly1305;

#[path = "../vendor/fiat-crypto/brainpool_p256r1_64.rs"]
#[rustfmt::skip]
pub(crate) mod brainpool_p256r1;

#[path = "../vendor/fiat-crypto/brainpool_p256r1_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod brainpool_p256r1_scalar;

#[path = "../vendor/fiat-crypto/brainpool_p384r1_64.rs"]
#[rustfmt::skip]
pub(crate) mod brainpool_p384r1;

#[path = "../vendor/fiat-crypto/brainpool_p384r1_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod brainpool_p384r1_scalar;

#[path = "../vendor/fiat-crypto/brainpool_p512r1_64.rs"]
#[rustfmt::skip]
pub(crate) mod brainpool_p512r1;

#[path = "../vendor/fiat-crypto/brainpool_p512r1_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod brainpool_p512r1_scalar;

#[path = "../vendor/fiat-crypto/sm2_64.rs"]
#[rustfmt::skip]
pub(crate) mod sm2;

#[path = "../vendor/fiat-crypto/sm2_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod sm2_scalar;

#[path = "../vendor/fiat-crypto/umac_p36_64.rs"]
#[rustfmt::skip]
// A `u64` is no wider than a reference on 32-bit targets, where clippy is quiet.
#[cfg_attr(target_pointer_width = "64", expect(clippy::trivially_copy_pass_by_ref, reason = "fiat's one-word fields"))]
pub(crate) mod umac_p36;

#[path = "../vendor/fiat-crypto/umac_p64_64.rs"]
#[rustfmt::skip]
// A `u64` is no wider than a reference on 32-bit targets, where clippy is quiet.
#[cfg_attr(target_pointer_width = "64", expect(clippy::trivially_copy_pass_by_ref, reason = "fiat's one-word fields"))]
pub(crate) mod umac_p64;

#[path = "../vendor/fiat-crypto/umac_p128_64.rs"]
#[rustfmt::skip]
pub(crate) mod umac_p128;

#[path = "../vendor/fiat-crypto/gost_p256_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost_p256;

#[path = "../vendor/fiat-crypto/gost_p512_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost_p512;

#[path = "../vendor/fiat-crypto/gost256c_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost256c;

#[path = "../vendor/fiat-crypto/gost256d_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost256d;

#[path = "../vendor/fiat-crypto/gost512b_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost512b;

#[path = "../vendor/fiat-crypto/gost256a_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost256a_scalar;

#[path = "../vendor/fiat-crypto/gost256b_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost256b_scalar;

#[path = "../vendor/fiat-crypto/gost256c_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost256c_scalar;

#[path = "../vendor/fiat-crypto/gost256d_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost256d_scalar;

#[path = "../vendor/fiat-crypto/gost512a_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost512a_scalar;

#[path = "../vendor/fiat-crypto/gost512b_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost512b_scalar;

#[path = "../vendor/fiat-crypto/gost512c_scalar_64.rs"]
#[rustfmt::skip]
pub(crate) mod gost512c_scalar;
