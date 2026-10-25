//! Internal entry points for `fuzz/`. Compiled only with `--cfg fuzzing`,
//! which `cargo fuzz` sets; never part of the public API.

use crate::curve25519;

/// Raw X25519, without the all-zero check.
#[must_use]
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    curve25519::x25519(scalar, u)
}

/// Fixed-base X25519.
#[must_use]
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    curve25519::x25519_base(scalar)
}

/// Whether `public_key` decodes to a point (RFC 8032 §5.1.3).
#[must_use]
pub fn ed25519_decodes(public_key: &[u8; 32]) -> bool {
    curve25519::edwards::decode_affine(public_key).is_some()
}

/// Deterministic RFC 8032 signing, which the public API hedges.
#[must_use]
pub fn ed25519_sign_deterministic(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let secret = curve25519::ed25519::ExpandedSecret::from_seed(seed);
    secret.sign(&secret.public_key(), msg)
}
