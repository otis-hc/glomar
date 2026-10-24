//! NIST P-521 (SP 800-186 §3.2.1.5) scalar multiplication.

use super::{Affine, link_asm};

link_asm! {
    alt fn p521_jscalarmul(scalar: &[u64; 9], point: &[[u64; 9]; 3]) -> [[u64; 9]; 3];
    alt fn bignum_mul_p521(x: &[u64; 9], y: &[u64; 9]) -> [u64; 9];
    fn bignum_inv_p521(x: &[u64; 9]) -> [u64; 9];
}

/// `[n]P` for `P` on the curve, with coordinates below p. Unspecified when
/// `[n]P` is the identity. Constant time.
pub(crate) fn mul(n: &[u64; 9], [x, y]: &Affine<9>) -> Affine<9> {
    // Jacobian coordinates.
    let one = [1, 0, 0, 0, 0, 0, 0, 0, 0];
    let [nx, ny, nz] = p521_jscalarmul(n, &[*x, *y, one]);
    let z1 = bignum_inv_p521(&nz);
    let z2 = bignum_mul_p521(&z1, &z1);
    let z3 = bignum_mul_p521(&z2, &z1);
    [bignum_mul_p521(&nx, &z2), bignum_mul_p521(&ny, &z3)]
}
