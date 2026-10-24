//! NIST P-256 (SP 800-186 §3.2.1.3) scalar multiplication.

use super::{Affine, link_asm};

link_asm! {
    alt fn p256_scalarmul(scalar: &[u64; 4], point: &Affine<4>) -> Affine<4>;
}

/// `[n]P` for `P` on the curve, with coordinates below p; `(0, 0)` for the
/// identity. Constant time.
pub(crate) fn mul(n: &[u64; 4], p: &Affine<4>) -> Affine<4> {
    p256_scalarmul(n, p)
}
