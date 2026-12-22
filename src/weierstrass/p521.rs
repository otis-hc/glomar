//! NIST P-521 (SP 800-186 §3.2.1.5), also SEC 2's secp521r1.

use super::{Affine, CoefficientA, Comb, Curve, JacobianMul, JacobianOps, s2n};
use crate::field::{hex, montgomery};
use crate::platform::asm::s2n::S2n;
use crate::platform::cpu::CurveTier;

mod fe {
    use crate::fiat::p521::{
        fiat_p521_add as add, fiat_p521_carry as carry, fiat_p521_carry_mul as carry_mul,
        fiat_p521_carry_square as carry_square, fiat_p521_from_bytes as from_bytes,
        fiat_p521_loose_field_element as Loose, fiat_p521_opp as opp, fiat_p521_relax as relax,
        fiat_p521_selectznz as selectznz, fiat_p521_sub as sub,
        fiat_p521_tight_field_element as Tight, fiat_p521_to_bytes as to_bytes,
    };
    use crate::field::{Field, solinas};
    use crate::platform::cpu::CurveTier;

    // GF(2^521 - 1).
    solinas!(Fe, 9, 66, 1, invert = invert);

    fn invert(x: &Fe) -> Fe {
        CurveTier::get().s2n().map_or_else(
            || fiat_invert(x),
            |tier| super::super::s2n::invert(x, |words| tier.p521_inv(words)),
        )
    }

    /// `x^(p - 2)`, `p - 2 = 4 (2^519 - 1) + 1`; `xN` is `x^(2^N - 1)`.
    fn fiat_invert(x: &Fe) -> Fe {
        let ones = |run: &Fe, k: u32, low: &Fe| (0..k).fold(*run, |x, _| x.square()).mul(low);
        let x2 = ones(x, 1, x);
        let x3 = ones(&x2, 1, x);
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
        ones(&x519, 2, x)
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
