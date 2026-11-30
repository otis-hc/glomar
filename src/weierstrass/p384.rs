//! NIST P-384 (SP 800-186 §3.2.1.4), also SEC 2's secp384r1.

use super::{Affine, CoefficientA, Comb, Curve, JacobianMul, JacobianOps, s2n};
use crate::field::{hex, montgomery, sqrt_exponent, square_mul};
use crate::platform::cpu::CurveTier;

fn invert(x: &Fe) -> Fe {
    CurveTier::get().s2n().map_or_else(
        || fiat_invert(x),
        |tier| s2n::invert(x, |words| tier.p384_montinv(words)),
    )
}

/// `x^(p - 2)`, `p - 2 = 2^384 - 2^128 - 2^96 + 2^32 - 3`; `xN` is
/// `x^(2^N - 1)`.
fn fiat_invert(x: &Fe) -> Fe {
    let x2 = square_mul(x, 1, x);
    let x3 = square_mul(&x2, 1, x);
    let x6 = square_mul(&x3, 3, &x3);
    let x12 = square_mul(&x6, 6, &x6);
    let x15 = square_mul(&x12, 3, &x3);
    let x30 = square_mul(&x15, 15, &x15);
    let x32 = square_mul(&x30, 2, &x2);
    let x60 = square_mul(&x30, 30, &x30);
    let x120 = square_mul(&x60, 60, &x60);
    let x240 = square_mul(&x120, 120, &x120);
    let x255 = square_mul(&x240, 15, &x15);
    let t = square_mul(&x255, 33, &x32);
    let t = square_mul(&t, 94, &x30);
    square_mul(&t, 2, x)
}

mod fe {
    use super::montgomery;
    use crate::fiat::p384::{
        fiat_p384_add as add, fiat_p384_from_bytes as from_bytes,
        fiat_p384_from_montgomery as from_montgomery,
        fiat_p384_montgomery_domain_field_element as Montgomery, fiat_p384_msat as msat,
        fiat_p384_mul as mul, fiat_p384_non_montgomery_domain_field_element as Plain,
        fiat_p384_nonzero as nonzero, fiat_p384_opp as opp, fiat_p384_selectznz as selectznz,
        fiat_p384_set_one as set_one, fiat_p384_square as square, fiat_p384_sub as sub,
        fiat_p384_to_montgomery as to_montgomery,
    };
    montgomery!(Fe, 6, 48, invert = super::invert);
}

mod scalar {
    use super::montgomery;
    use crate::fiat::p384_scalar::{
        fiat_p384_scalar_add as add, fiat_p384_scalar_from_bytes as from_bytes,
        fiat_p384_scalar_from_montgomery as from_montgomery,
        fiat_p384_scalar_montgomery_domain_field_element as Montgomery,
        fiat_p384_scalar_msat as msat, fiat_p384_scalar_mul as mul,
        fiat_p384_scalar_non_montgomery_domain_field_element as Plain,
        fiat_p384_scalar_nonzero as nonzero, fiat_p384_scalar_opp as opp,
        fiat_p384_scalar_selectznz as selectznz, fiat_p384_scalar_set_one as set_one,
        fiat_p384_scalar_square as square, fiat_p384_scalar_sub as sub,
        fiat_p384_scalar_to_montgomery as to_montgomery,
    };
    montgomery!(Scalar, 6, 48, scalar);
}

pub(crate) use fe::Fe;
pub(crate) use scalar::Scalar;

pub(crate) struct P384;

impl Curve for P384 {
    type Fe = Fe;
    type Scalar = Scalar;
    const A: CoefficientA<Fe> = CoefficientA::MinusThree;
    const B: Fe = Fe::from_be_unchecked(&hex(
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    ));
    const G: Affine<Self> = Affine {
        x: Fe::from_be_unchecked(&hex(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        )),
        y: Fe::from_be_unchecked(&hex(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        )),
    };
    const COMB: &'static Comb<Self> = &include!("comb/p384.rs");
    const N_BITS: u32 = 384;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);

    fn asm_ops() -> Option<impl JacobianOps<Self>> {
        CurveTier::get().s2n().map(|tier| {
            s2n::Ops::<6, _, _>(
                move |p: &[[u64; 6]; 3], q: &_| tier.p384_montjadd(p, q),
                move |p: &[[u64; 6]; 3]| tier.p384_montjdouble(p),
            )
        })
    }

    fn asm_mul() -> Option<impl JacobianMul<Self>> {
        CurveTier::get()
            .s2n()
            .map(|tier| s2n::on_words::<Self, 6>(move |k, p| tier.p384_montjscalarmul(k, p)))
    }
}
