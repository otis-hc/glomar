//! fiat-crypto's generated arithmetic, machine-checked in Coq for functional
//! correctness. The files in `vendor/fiat-crypto/` are kept as generated (see
//! `tools/vendor.sh`), so rustfmt skips them and `scripts/check.sh` checks
//! their hashes.

#![allow(
    unreachable_pub,
    non_camel_case_types,
    unused_parens,
    trivial_numeric_casts,
    dead_code,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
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
    reason = "generated, proven code; kept byte-identical to upstream"
)]

#[path = "../../vendor/fiat-crypto/curve25519_64.rs"]
#[rustfmt::skip]
pub(super) mod field;

#[path = "../../vendor/fiat-crypto/curve25519_scalar_64.rs"]
#[rustfmt::skip]
pub(super) mod scalar;
