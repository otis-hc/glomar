//! NIST P-384 (SP 800-186 §3.2.1.4), also SEC 2's secp384r1.

use super::point::Point;
use super::{Affine, Curve};
use crate::field::{hex, montgomery, sqrt_exponent};
use crate::platform::ct::Choice;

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
    montgomery!(Fe, 6, 48);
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
    const A_IS_ZERO: bool = false;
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
    const N_BITS: u32 = 384;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);

    fn mul(k: &Scalar, p: &Affine<Self>) -> (Affine<Self>, Choice) {
        s2n_bignum_or!(
            super::s2n_mul(k, p, crate::s2n_bignum::p384::mul),
            Point::from_affine(p).mul(k).to_affine(),
        )
    }
}
