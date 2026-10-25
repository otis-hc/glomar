//! NIST P-384 (SP 800-186 §3.2.1.4) scalar multiplication.

use super::{Affine, link_asm};

link_asm! {
    alt fn p384_montjscalarmul(scalar: &[u64; 6], point: &[[u64; 6]; 3]) -> [[u64; 6]; 3];
    alt fn bignum_tomont_p384(x: &[u64; 6]) -> [u64; 6];
    alt fn bignum_deamont_p384(x: &[u64; 6]) -> [u64; 6];
    alt fn bignum_montmul_p384(x: &[u64; 6], y: &[u64; 6]) -> [u64; 6];
    fn bignum_montinv_p384(x: &[u64; 6]) -> [u64; 6];
}

/// `[n]P` for `P` on the curve, with coordinates below p; `(0, 0)` for the
/// identity. Constant time.
pub(crate) fn mul(n: &[u64; 6], [x, y]: &Affine<6>) -> Affine<6> {
    // Jacobian coordinates in the Montgomery domain.
    let one = [1, 0, 0, 0, 0, 0];
    let jacobian = [x, y, &one].map(bignum_tomont_p384);
    let [nx, ny, nz] = p384_montjscalarmul(n, &jacobian);
    // 0 for the identity, which zeroes both coordinates.
    let z1 = bignum_montinv_p384(&nz);
    let z2 = bignum_montmul_p384(&z1, &z1);
    let z3 = bignum_montmul_p384(&z2, &z1);
    [
        bignum_deamont_p384(&bignum_montmul_p384(&nx, &z2)),
        bignum_deamont_p384(&bignum_montmul_p384(&ny, &z3)),
    ]
}
