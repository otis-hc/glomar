//! `[k]P` on P-256, P-384 and P-521 by s2n-bignum's proven scalar
//! multiplications ([`crate::platform::asm::s2n`]), where [`CurveTier`] has
//! them, and by fiat-crypto's arithmetic elsewhere.
//!
//! [`CurveTier`]: crate::platform::cpu::CurveTier

/// [`Curve::mul`](super::Curve::mul) and `mul_base` through [`CurveTier`]:
/// `$asm` takes the blinded point. The base point goes through it too, as
/// the comb is fiat's.
///
/// [`CurveTier`]: crate::platform::cpu::CurveTier
macro_rules! nist_mul {
    ($words:literal, $asm:ident) => {
        fn mul(
            k: &Self::Scalar,
            p: &super::Affine<Self>,
        ) -> (super::Affine<Self>, crate::platform::ct::Choice) {
            use crate::platform::cpu::CurveTier;
            match CurveTier::get() {
                #[cfg(all(
                    target_arch = "x86_64",
                    unix,
                    not(target_vendor = "apple"),
                    target_pointer_width = "64",
                    not(kani)
                ))]
                CurveTier::S2nAdx(t) => super::s2n::mul::<Self, $words>(k, p, |k, p| {
                    crate::platform::asm::s2n::$asm(t, k, p)
                }),
                #[cfg(all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_pointer_width = "64",
                    unix,
                    not(target_vendor = "apple"),
                    not(kani)
                ))]
                CurveTier::S2nArm(t) => super::s2n::mul::<Self, $words>(k, p, |k, p| {
                    crate::platform::asm::s2n::$asm(t, k, p)
                }),
                CurveTier::FiatCurve(_) => super::point::Point::from_affine(p).mul(k).to_affine(),
            }
        }

        fn mul_base(k: &Self::Scalar) -> (super::Affine<Self>, crate::platform::ct::Choice) {
            use crate::platform::cpu::CurveTier;
            if matches!(CurveTier::get(), CurveTier::FiatCurve(_)) {
                super::point::Point::mul_base(k).to_affine()
            } else {
                <Self as super::Curve>::mul(k, &Self::G)
            }
        }
    };
}
pub(super) use nist_mul;

#[cfg(any(
    all(
        target_arch = "x86_64",
        unix,
        not(target_vendor = "apple"),
        target_pointer_width = "64",
        not(kani)
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        unix,
        not(target_vendor = "apple"),
        not(kani)
    )
))]
pub(super) use linked::mul;

#[cfg(any(
    all(
        target_arch = "x86_64",
        unix,
        not(target_vendor = "apple"),
        target_pointer_width = "64",
        not(kani)
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_pointer_width = "64",
        unix,
        not(target_vendor = "apple"),
        not(kani)
    )
))]
mod linked {
    use super::super::point::mul_jacobian;
    use super::super::{Affine, Curve, p256, p384, p521};
    use crate::field::{Field, words_from_be, words_to_be};
    use crate::platform::ct::Choice;
    use crate::platform::zeroize::Zeroize;

    /// A field element as s2n-bignum's little-endian words: Montgomery form
    /// for P-256 and P-384, as fiat's, and plain for P-521.
    pub(crate) trait Words<const N: usize> {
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

    pub(crate) fn mul<C: Curve, const N: usize>(
        k: &C::Scalar,
        p: &Affine<C>,
        asm: impl FnOnce(&[u64; N], &[[u64; N]; 3]) -> [[u64; N]; 3],
    ) -> (Affine<C>, Choice)
    where
        C::Fe: Words<N>,
    {
        mul_jacobian::<C>(k, p, |k, point| {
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
        })
    }
}
