//! The Montgomery ladder of RFC 7748 §5, for X25519 and X448.

use crate::platform::ct::{Choice, Select};

/// The field arithmetic the ladder needs.
pub(crate) trait LadderField: Copy + Select {
    const ZERO: Self;
    const ONE: Self;

    fn add(self, rhs: Self) -> Self;
    fn sub(self, rhs: Self) -> Self;
    fn mul(self, rhs: Self) -> Self;
    fn square(self) -> Self;
    fn invert(self) -> Self;

    /// `AA + a24 E`, given `E = AA - BB`: the curve's own form of it.
    fn aa_plus_a24_e(aa: Self, bb: Self, e: Self) -> Self;
}

/// A projective x-coordinate `X : Z`.
pub(crate) type Projective<F> = (F, F);

/// `x2 / z2` after the ladder over the low `bits` bits of the little-endian
/// `scalar`, from the top one down, starting at `u = x1`.
pub(crate) fn ladder<F: LadderField>(x1: F, scalar: &[u8], bits: usize) -> F {
    let (mut p2, mut p3) = ((F::ONE, F::ZERO), (x1, F::ONE));
    let mut swap = 0u8;
    for i in (0..bits).rev() {
        let bit = scalar.get(i >> 3).map_or(0, |byte| (byte >> (i & 7)) & 1);
        cswap(&mut p2, &mut p3, Choice::from_bit(swap ^ bit));
        swap = bit;
        (p2, p3) = ladder_step(x1, p2, p3);
    }
    cswap(&mut p2, &mut p3, Choice::from_bit(swap));
    p2.0.mul(p2.1.invert())
}

fn cswap<F: LadderField>(a: &mut Projective<F>, b: &mut Projective<F>, choice: Choice) {
    F::swap(&mut a.0, &mut b.0, choice);
    F::swap(&mut a.1, &mut b.1, choice);
}

/// One ladder step: doubles `(x2, z2)` and adds it to `(x3, z3)`, whose
/// difference is `x1`. Names as in the RFC.
#[allow(clippy::many_single_char_names, reason = "RFC 7748's names")]
pub(crate) fn ladder_step<F: LadderField>(
    x1: F,
    (x2, z2): Projective<F>,
    (x3, z3): Projective<F>,
) -> (Projective<F>, Projective<F>) {
    let a = x2.add(z2);
    let aa = a.square();
    let b = x2.sub(z2);
    let bb = b.square();
    let e = aa.sub(bb);
    let c = x3.add(z3);
    let d = x3.sub(z3);
    let da = d.mul(a);
    let cb = c.mul(b);
    let doubled = (aa.mul(bb), e.mul(F::aa_plus_a24_e(aa, bb, e)));
    let added = (da.add(cb).square(), x1.mul(da.sub(cb).square()));
    (doubled, added)
}
