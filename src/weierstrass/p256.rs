//! NIST P-256 (SP 800-186 §3.2.1.3), also SEC 2's secp256r1.

use super::{Affine, CoefficientA, Comb, Curve, JacobianMul, JacobianOps, s2n};
use crate::field::{hex, montgomery, sqrt_exponent, square_mul};
use crate::platform::cpu::CurveTier;

fn invert(x: &Fe) -> Fe {
    CurveTier::get().s2n().map_or_else(
        || fiat_invert(x),
        |tier| s2n::invert(x, |words| tier.p256_montinv(words)),
    )
}

/// `x^(p - 2)`, `p - 2 = 2^256 - 2^224 + 2^192 + 2^96 - 3`; `xN` is
/// `x^(2^N - 1)`.
fn fiat_invert(x: &Fe) -> Fe {
    let x2 = square_mul(x, 1, x);
    let x3 = square_mul(&x2, 1, x);
    let x6 = square_mul(&x3, 3, &x3);
    let x12 = square_mul(&x6, 6, &x6);
    let x15 = square_mul(&x12, 3, &x3);
    let x30 = square_mul(&x15, 15, &x15);
    let x32 = square_mul(&x30, 2, &x2);
    let t = square_mul(&x32, 32, x);
    let t = square_mul(&t, 128, &x32);
    let t = square_mul(&t, 32, &x32);
    let t = square_mul(&t, 30, &x30);
    square_mul(&t, 2, x)
}

mod fe {
    use super::montgomery;
    use crate::fiat::p256::{
        fiat_p256_add as add, fiat_p256_from_bytes as from_bytes,
        fiat_p256_from_montgomery as from_montgomery,
        fiat_p256_montgomery_domain_field_element as Montgomery, fiat_p256_msat as msat,
        fiat_p256_mul as mul, fiat_p256_non_montgomery_domain_field_element as Plain,
        fiat_p256_nonzero as nonzero, fiat_p256_opp as opp, fiat_p256_selectznz as selectznz,
        fiat_p256_set_one as set_one, fiat_p256_square as square, fiat_p256_sub as sub,
        fiat_p256_to_montgomery as to_montgomery,
    };
    montgomery!(Fe, 4, 32, invert = super::invert);
}

mod scalar {
    use super::montgomery;
    use crate::fiat::p256_scalar::{
        fiat_p256_scalar_add as add, fiat_p256_scalar_from_bytes as from_bytes,
        fiat_p256_scalar_from_montgomery as from_montgomery,
        fiat_p256_scalar_montgomery_domain_field_element as Montgomery,
        fiat_p256_scalar_msat as msat, fiat_p256_scalar_mul as mul,
        fiat_p256_scalar_non_montgomery_domain_field_element as Plain,
        fiat_p256_scalar_nonzero as nonzero, fiat_p256_scalar_opp as opp,
        fiat_p256_scalar_selectznz as selectznz, fiat_p256_scalar_set_one as set_one,
        fiat_p256_scalar_square as square, fiat_p256_scalar_sub as sub,
        fiat_p256_scalar_to_montgomery as to_montgomery,
    };
    montgomery!(Scalar, 4, 32, scalar);
}

pub(crate) use fe::Fe;
pub(crate) use scalar::Scalar;

pub(crate) struct P256;

impl Curve for P256 {
    type Fe = Fe;
    type Scalar = Scalar;
    const A: CoefficientA<Fe> = CoefficientA::MinusThree;
    const B: Fe = Fe::from_be_unchecked(&hex(
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    ));
    const G: Affine<Self> = Affine {
        x: Fe::from_be_unchecked(&hex(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        )),
        y: Fe::from_be_unchecked(&hex(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        )),
    };
    const COMB: &'static Comb<Self> = &include!("comb/p256.rs");
    const N_BITS: u32 = 256;
    const OID: &'static [u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);

    fn asm_ops() -> Option<impl JacobianOps<Self>> {
        CurveTier::get().s2n().map(|tier| {
            s2n::Ops::<4, _, _>(
                move |p: &[[u64; 4]; 3], q: &_| tier.p256_montjadd(p, q),
                move |p: &[[u64; 4]; 3]| tier.p256_montjdouble(p),
            )
        })
    }

    fn asm_mul() -> Option<impl JacobianMul<Self>> {
        CurveTier::get()
            .s2n()
            .map(|tier| s2n::on_words::<Self, 4>(move |k, p| tier.p256_montjscalarmul(k, p)))
    }
}
