//! NIST P-521 (SP 800-186 §3.2.1.5), also SEC 2's secp521r1.

use super::{Affine, CoefficientA, Comb, Curve, JacobianMul, JacobianOps, s2n};
use crate::field::{hex, montgomery};
use crate::platform::asm::s2n::S2n;
use crate::platform::cpu::CurveTier;

mod fe {
    use crate::fiat::p521::{
        fiat_p521_add, fiat_p521_carry, fiat_p521_carry_mul, fiat_p521_carry_square,
        fiat_p521_from_bytes, fiat_p521_loose_field_element as Loose, fiat_p521_opp,
        fiat_p521_relax, fiat_p521_selectznz, fiat_p521_sub,
        fiat_p521_tight_field_element as Tight, fiat_p521_to_bytes,
    };
    use crate::field::{Field, reversed};
    use crate::platform::cpu::CurveTier;
    use crate::platform::ct::{Choice, Lookup, Select, bytes_equal, lookup_words};
    use crate::platform::zeroize::{Zeroize, overwrite};

    /// GF(2^521 - 1) on fiat's unsaturated arithmetic. Every `Fe` is
    /// tight-bounded, which fiat requires of each input and guarantees of
    /// each output used here.
    #[derive(Clone, Copy)]
    pub(crate) struct Fe(Tight);

    impl Fe {
        /// `be` must encode a value below `p`.
        pub(crate) const fn from_be_unchecked(be: &[u8; 66]) -> Self {
            let mut out = Tight([0; 9]);
            fiat_p521_from_bytes(&mut out, &reversed(be));
            Self(out)
        }

        fn pow2k(&self, k: u32) -> Self {
            (0..k).fold(*self, |x, _| x.square())
        }

        /// `p - 2 = 4 (2^519 - 1) + 1`; `xN` is `self^(2^N - 1)`.
        fn fiat_invert(&self) -> Self {
            let ones = |run: &Self, k: u32, low: &Self| run.pow2k(k).mul(low);
            let x2 = ones(self, 1, self);
            let x3 = ones(&x2, 1, self);
            let x4 = ones(&x2, 2, &x2);
            let x7 = ones(&x4, 3, &x3);
            let x8 = ones(&x4, 4, &x4);
            let x16 = ones(&x8, 8, &x8);
            let x32 = ones(&x16, 16, &x16);
            let x64 = ones(&x32, 32, &x32);
            let x128 = ones(&x64, 64, &x64);
            let x256 = ones(&x128, 128, &x128);
            let x512 = ones(&x256, 256, &x256);
            let x519 = ones(&x512, 7, &x7);
            ones(&x519, 2, self)
        }

        /// The canonical little-endian encoding.
        const fn to_le(self) -> [u8; 66] {
            let mut out = [0; 66];
            fiat_p521_to_bytes(&mut out, &self.0);
            out
        }
    }

    const fn relax(tight: &Tight) -> Loose {
        let mut out = Loose([0; 9]);
        fiat_p521_relax(&mut out, tight);
        out
    }

    const fn carry(loose: &Loose) -> Fe {
        let mut out = Tight([0; 9]);
        fiat_p521_carry(&mut out, loose);
        Fe(out)
    }

    impl Field for Fe {
        const ZERO: Self = Self(Tight([0; 9]));
        const ONE: Self = Self(Tight([1, 0, 0, 0, 0, 0, 0, 0, 0]));
        const LEN: usize = 66;

        fn add(&self, rhs: &Self) -> Self {
            let mut out = Loose([0; 9]);
            fiat_p521_add(&mut out, &self.0, &rhs.0);
            carry(&out)
        }

        fn sub(&self, rhs: &Self) -> Self {
            let mut out = Loose([0; 9]);
            fiat_p521_sub(&mut out, &self.0, &rhs.0);
            carry(&out)
        }

        fn mul(&self, rhs: &Self) -> Self {
            let mut out = Tight([0; 9]);
            fiat_p521_carry_mul(&mut out, &relax(&self.0), &relax(&rhs.0));
            Self(out)
        }

        fn square(&self) -> Self {
            let mut out = Tight([0; 9]);
            fiat_p521_carry_square(&mut out, &relax(&self.0));
            Self(out)
        }

        fn negate(&self) -> Self {
            let mut out = Loose([0; 9]);
            fiat_p521_opp(&mut out, &self.0);
            carry(&out)
        }

        fn is_zero(&self) -> Choice {
            let mut le = self.to_le();
            let any = le.iter().fold(0, |acc, &b| acc | u64::from(b));
            le.zeroize();
            Choice::is_zero(any)
        }

        fn from_be_ct(be: &[u8]) -> (Self, Choice) {
            let Ok(be) = <&[u8; 66]>::try_from(be) else {
                return (Self::ZERO, Choice::from_bit(0));
            };
            let mut le = reversed(be);
            // fiat's precondition is a value below 2^521; anything above it,
            // and p itself, then fails to round-trip.
            let mut bounded = le;
            if let Some(top) = bounded.last_mut() {
                *top &= 1;
            }
            let mut fe = Self::ZERO;
            fiat_p521_from_bytes(&mut fe.0, &bounded);
            let canonical = bytes_equal(&fe.to_le(), &le);
            le.zeroize();
            bounded.zeroize();
            (Self::select(&Self::ZERO, &fe, canonical), canonical)
        }

        fn write_be(&self, out: &mut [u8]) -> Option<()> {
            let out = out.get_mut(..Self::LEN)?;
            let mut le = self.to_le();
            for (o, &b) in out.iter_mut().zip(le.iter().rev()) {
                *o = b;
            }
            le.zeroize();
            Some(())
        }

        fn invert(&self) -> Self {
            CurveTier::get().s2n().map_or_else(
                || self.fiat_invert(),
                |tier| super::super::s2n::invert(self, |words| tier.p521_inv(words)),
            )
        }
    }

    impl Select for Fe {
        fn select(a: &Self, b: &Self, choice: Choice) -> Self {
            let mut out = [0; 9];
            fiat_p521_selectznz(&mut out, choice.bit(), &a.0.0, &b.0.0);
            Self(Tight(out))
        }
    }

    impl Lookup for Fe {
        fn lookup<T, const N: usize>(table: &[T; N], index: u8, get: impl Fn(&T) -> &Self) -> Self {
            Self(Tight(lookup_words(table, index, |entry| &get(entry).0.0)))
        }
    }

    impl Zeroize for Fe {
        fn zeroize(&mut self) {
            overwrite(&mut self.0.0, [0; 9]);
        }
    }
}

mod scalar {
    use super::montgomery;
    use crate::fiat::p521_scalar::{
        fiat_p521_scalar_add as add, fiat_p521_scalar_from_bytes as from_bytes,
        fiat_p521_scalar_from_montgomery as from_montgomery,
        fiat_p521_scalar_montgomery_domain_field_element as Montgomery,
        fiat_p521_scalar_msat as msat, fiat_p521_scalar_mul as mul,
        fiat_p521_scalar_non_montgomery_domain_field_element as Plain,
        fiat_p521_scalar_nonzero as nonzero, fiat_p521_scalar_opp as opp,
        fiat_p521_scalar_selectznz as selectznz, fiat_p521_scalar_set_one as set_one,
        fiat_p521_scalar_square as square, fiat_p521_scalar_sub as sub,
        fiat_p521_scalar_to_montgomery as to_montgomery,
    };
    montgomery!(Scalar, 9, 66, scalar);
}

pub(crate) use fe::Fe;
pub(crate) use scalar::Scalar;

pub(crate) struct P521;

impl Curve for P521 {
    type Fe = Fe;
    type Scalar = Scalar;
    const A: CoefficientA<Fe> = CoefficientA::MinusThree;
    const B: Fe = Fe::from_be_unchecked(&hex(
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
    ));
    const G: Affine<Self> = Affine {
        x: Fe::from_be_unchecked(&hex(
            "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        )),
        y: Fe::from_be_unchecked(&hex(
            "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        )),
    };
    const COMB: &'static Comb<Self> = &include!("comb/p521.rs");
    const N_BITS: u32 = 521;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    /// `(p + 1) / 4 = 2^519`.
    const SQRT_EXP: &'static [u64] = &[0, 0, 0, 0, 0, 0, 0, 0, 0x80];

    fn asm_ops() -> Option<impl JacobianOps<Self>> {
        CurveTier::get().s2n().and_then(S2n::x64_only).map(|tier| {
            s2n::Ops::<9, _, _>(
                move |p: &[[u64; 9]; 3], q: &_| tier.p521_jadd(p, q),
                move |p: &[[u64; 9]; 3]| tier.p521_jdouble(p),
            )
        })
    }

    fn asm_mul() -> Option<impl JacobianMul<Self>> {
        CurveTier::get()
            .s2n()
            .map(|tier| s2n::on_words::<Self, 9>(move |k, p| tier.p521_jscalarmul(k, p)))
    }
}
