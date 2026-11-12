//! NIST P-521 (SP 800-186 §3.2.1.5), also SEC 2's secp521r1.

use super::{Affine, CoefficientA, Curve};
use crate::field::{hex, montgomery};

mod fe {
    use crate::fiat::p521::{
        fiat_p521_add, fiat_p521_carry, fiat_p521_carry_mul, fiat_p521_carry_square,
        fiat_p521_from_bytes, fiat_p521_loose_field_element as Loose, fiat_p521_opp,
        fiat_p521_relax, fiat_p521_selectznz, fiat_p521_sub,
        fiat_p521_tight_field_element as Tight, fiat_p521_to_bytes,
    };
    use crate::field::{Field, pow, reversed};
    use crate::platform::ct::{Choice, Select, bytes_equal};
    use crate::platform::zeroize::{Zeroize, overwrite};

    /// GF(2^521 - 1) on fiat's unsaturated arithmetic. Every `Fe` is
    /// tight-bounded, which fiat requires of each input and guarantees of
    /// each output used here.
    #[derive(Clone, Copy)]
    pub(crate) struct Fe(Tight);

    /// `p - 2 = 2^521 - 3`, little-endian.
    const P_MINUS_2: [u64; 9] = [
        0xffff_ffff_ffff_fffd,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        0x1ff,
    ];

    impl Fe {
        /// `be` must encode a value below `p`.
        pub(crate) const fn from_be_unchecked(be: &[u8; 66]) -> Self {
            let mut out = Tight([0; 9]);
            fiat_p521_from_bytes(&mut out, &reversed(be));
            Self(out)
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
            pow(self, &P_MINUS_2)
        }
    }

    impl Select for Fe {
        fn select(a: &Self, b: &Self, choice: Choice) -> Self {
            let mut out = [0; 9];
            fiat_p521_selectznz(&mut out, choice.bit(), &a.0.0, &b.0.0);
            Self(Tight(out))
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
    const COMB: [Affine<Self>; 3] = [
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "00c21ccfbf17e32a93cbd0ac2f8d6daf7c23b6f992cc8ceb431338b4cfe4a4005eea889980bf73d92d11512e973ed3e0c2706ca52cc16b7fb4901036eb9b66fd07ca",
            )),
            y: Fe::from_be_unchecked(&hex(
                "0014db813b03625350cfe1fda62beccb07fe9f3b73e7d4d98b5d25e6b77f9a1237f4efc1de8b8cf39fbc25d0297697512873e82d7171595a72af7bd9d6f12f508cca",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "003999c13124479115ce7fde007761f54643554a9d1cdb699aeec305e12b71c3c5204a92d9bf09919ef9d0ac68b58a5b7c7f6cdd6bb564fd36f55f56b5a41bc0fa77",
            )),
            y: Fe::from_be_unchecked(&hex(
                "01590ff53eb11534ea4d07190a204ab3b12b1945580a305505f9a8489b5c06c4e3cd9ccd7687be378127c7b5adf6744d40111353ccd394b370ac25f890e1c271ac2d",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "008850730ca1ff01f6a9882e9886e70ce5c4806c7003509ed794a519395fd5ed6b044c892ea6105a5effe0b239d40ce7c62d647089fb989edd8c05a704cc2934ed82",
            )),
            y: Fe::from_be_unchecked(&hex(
                "0017cd02ae3d561553f86bdc8428777b2bceb47f6b9536bb770a16b10da1a67bf59cdd663f53e19b2ed76f488252cb09e525c1ab078cfd454b5090a78a16dbcc5484",
            )),
        },
    ];
    const N_BITS: u32 = 521;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    /// `(p + 1) / 4 = 2^519`.
    const SQRT_EXP: &'static [u64] = &[0, 0, 0, 0, 0, 0, 0, 0, 0x80];
}
