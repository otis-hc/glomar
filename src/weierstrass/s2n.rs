//! [`Curve`]'s field elements and scalars as s2n-bignum's proven scalar
//! multiplications ([`crate::platform::asm::s2n`]) take them, for
//! [`Curve::asm_mul`].

use super::{Curve, JacobianMul, p256, p384, p521};
use crate::field::{Field, words_from_be, words_to_be};
use crate::platform::zeroize::Zeroize;

/// A field element as s2n-bignum's little-endian words: Montgomery form
/// for P-256 and P-384, as fiat's, and plain for P-521.
pub(super) trait Words<const N: usize> {
    fn to_words(&self) -> [u64; N];
    /// `words` must be below `p`, as s2n-bignum's results are.
    fn from_words(words: &[u64; N]) -> Self;
}

impl Words<4> for p256::Fe {
    fn to_words(&self) -> [u64; 4] {
        self.to_montgomery_words()
    }
    fn from_words(words: &[u64; 4]) -> Self {
        Self::from_montgomery_words(*words)
    }
}

impl Words<6> for p384::Fe {
    fn to_words(&self) -> [u64; 6] {
        self.to_montgomery_words()
    }
    fn from_words(words: &[u64; 6]) -> Self {
        Self::from_montgomery_words(*words)
    }
}

impl Words<9> for p521::Fe {
    fn to_words(&self) -> [u64; 9] {
        let mut be = self.to_be();
        let words = words_from_be(&be[..66]);
        be.zeroize();
        words
    }
    fn from_words(words: &[u64; 9]) -> Self {
        let mut be = [0; 66];
        words_to_be(words, &mut be);
        let fe = Self::from_be_unchecked(&be);
        be.zeroize();
        fe
    }
}

/// `asm` on `C`'s scalar and field elements.
pub(super) fn on_words<C: Curve, const N: usize>(
    asm: impl FnOnce(&[u64; N], &[[u64; N]; 3]) -> [[u64; N]; 3],
) -> impl JacobianMul<C>
where
    C::Fe: Words<N>,
{
    |k, point| {
        let mut be = k.to_be();
        let (k_be, _) = be.split_at(C::Scalar::LEN);
        let mut scalar = words_from_be::<N>(k_be);
        be.zeroize();
        let mut point = point.each_ref().map(Words::to_words);
        let mut out = asm(&scalar, &point);
        let result = out.each_ref().map(C::Fe::from_words);
        scalar.zeroize();
        for words in point.iter_mut().chain(&mut out) {
            words.zeroize();
        }
        result
    }
}
