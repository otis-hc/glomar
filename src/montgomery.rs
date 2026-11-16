//! The Montgomery ladder of RFC 7748 §5, for X25519 and X448.

//!
//! Under deterministic memory encryption (SEV-SNP, TDX), a bus observer
//! sees whether each store repeats its block's earlier contents (TEE.fail).
//! So no secret bit is kept across a call, where it would be spilled, and
//! the swap leaves no value that repeats for one choice only.

use crate::platform::ct::Blinded;
use crate::platform::zeroize::Zeroize;

/// The field arithmetic the ladder needs. Sums and differences stay
/// [`Self::Loose`] (uncarried) when they only feed a product.
pub(crate) trait LadderField: Copy {
    type Loose: Copy;
    const ZERO: Self;

    fn add(self, rhs: Self) -> Self::Loose;
    fn sub(self, rhs: Self) -> Self::Loose;
    fn relax(self) -> Self::Loose;
    fn mul(a: Self::Loose, b: Self::Loose) -> Self;
    fn square(a: Self::Loose) -> Self;
    fn negate(self) -> Self;
    fn invert(self) -> Self;
    /// `(a, b)`, swapped if `c` is 1, with no intermediate that is zero, or
    /// equal to an input, for one `c` only.
    fn swap(a: &Self, b: &Self, c: Blinded) -> (Self, Self);

    /// `AA + a24 E`, given `E = AA - BB`: the curve's own form of it.
    fn aa_plus_a24_e(aa: Self, bb: Self, e: Self::Loose) -> Self::Loose;
}

/// A projective x-coordinate `X : Z`.
pub(crate) type Projective<F> = (F, F);

/// `x2 / z2` after the ladder over the low `bits` bits of the little-endian
/// `scalar`, from the top one down, starting at `u = x1`.
///
/// The state starts scaled by a secret nonzero `blind` (Coron's randomized
/// projective coordinates): otherwise every intermediate is a function of
/// public `x1` and a prefix of the scalar, so an observer who sees which
/// low-entropy values repeat (carries, products by small constants) could
/// test guesses for the scalar bit by bit.
pub(crate) fn ladder<F: LadderField>(x1: F, scalar: &[u8], bits: usize, blind: F) -> F {
    let bit = |i: usize| {
        let byte = scalar.get(i >> 3).filter(|_| i < bits);
        byte.map_or(0, |byte| (byte >> (i & 7)) & 1)
    };
    // Rounds start at a secret offset, so blinded bits of different keys
    // do not coincide either.
    let mut offset = [0; 8];
    for (o, &s) in offset.iter_mut().zip(scalar) {
        *o = s;
    }
    let first = u64::from_le_bytes(offset);
    offset.zeroize();
    let (mut p2, mut p3) = ((blind, F::ZERO), (F::mul(x1.relax(), blind.relax()), blind));
    for (i, round) in (0..bits).rev().zip(1..=u64::MAX) {
        let c = Blinded::new(bit(i) ^ bit(i.wrapping_add(1)), first.wrapping_add(round));
        cswap(&mut p2, &mut p3, c);
        (p2, p3) = ladder_step(x1, p2, p3);
    }
    cswap(&mut p2, &mut p3, Blinded::new(bit(0), first));
    F::mul(p2.0.relax(), p2.1.invert().relax())
}

/// Swaps `a` and `b` if `c` is 1, both negated: `-X : -Z` is the same point
/// and [`ladder_step`] is even in each input, but no slot is rewritten with
/// its old value, as a plain swap does for `c = 0`.
pub(crate) fn cswap<F: LadderField>(a: &mut Projective<F>, b: &mut Projective<F>, c: Blinded) {
    let ((x2, x3), (z2, z3)) = (F::swap(&a.0, &b.0, c), F::swap(&a.1, &b.1, c));
    (*a, *b) = ((x2.negate(), z2.negate()), (x3.negate(), z3.negate()));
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
    let aa = F::square(a);
    let b = x2.sub(z2);
    let bb = F::square(b);
    let e = aa.sub(bb);
    let c = x3.add(z3);
    let d = x3.sub(z3);
    let da = F::mul(d, a);
    let cb = F::mul(c, b);
    let doubled = (
        F::mul(aa.relax(), bb.relax()),
        F::mul(e, F::aa_plus_a24_e(aa, bb, e)),
    );
    let added = (
        F::square(da.add(cb)),
        F::mul(x1.relax(), F::square(da.sub(cb)).relax()),
    );
    (doubled, added)
}
