//! SM2's recommended curve (GB/T 32918.5-2017 §2, GM/T 0003.5-2012), also
//! RFC 8998's `curveSM2`: `a = -3` over a generalised-Mersenne prime.

pub(crate) mod dsa;
pub(crate) mod pke;

use super::{Affine, CoefficientA, Comb, Curve};
use crate::field::{hex, montgomery, sqrt_exponent};

mod fe {
    use super::montgomery;
    use crate::fiat::sm2::{
        fiat_sm2_add as add, fiat_sm2_from_bytes as from_bytes,
        fiat_sm2_from_montgomery as from_montgomery,
        fiat_sm2_montgomery_domain_field_element as Montgomery, fiat_sm2_msat as msat,
        fiat_sm2_mul as mul, fiat_sm2_non_montgomery_domain_field_element as Plain,
        fiat_sm2_nonzero as nonzero, fiat_sm2_opp as opp, fiat_sm2_selectznz as selectznz,
        fiat_sm2_set_one as set_one, fiat_sm2_square as square, fiat_sm2_sub as sub,
        fiat_sm2_to_montgomery as to_montgomery,
    };
    montgomery!(Fe, 4, 32);
}

mod scalar {
    use super::montgomery;
    use crate::fiat::sm2_scalar::{
        fiat_sm2_scalar_add as add, fiat_sm2_scalar_from_bytes as from_bytes,
        fiat_sm2_scalar_from_montgomery as from_montgomery,
        fiat_sm2_scalar_montgomery_domain_field_element as Montgomery,
        fiat_sm2_scalar_msat as msat, fiat_sm2_scalar_mul as mul,
        fiat_sm2_scalar_non_montgomery_domain_field_element as Plain,
        fiat_sm2_scalar_nonzero as nonzero, fiat_sm2_scalar_opp as opp,
        fiat_sm2_scalar_selectznz as selectznz, fiat_sm2_scalar_set_one as set_one,
        fiat_sm2_scalar_square as square, fiat_sm2_scalar_sub as sub,
        fiat_sm2_scalar_to_montgomery as to_montgomery,
    };
    montgomery!(Scalar, 4, 32, scalar);
}

pub(crate) use fe::Fe;
pub(crate) use scalar::Scalar;

pub(crate) struct Sm2;

impl Sm2 {
    /// `a` and `b` as ZA hashes them (GB/T 32918.2-2016 §5.5).
    pub(crate) const A_BYTES: [u8; 32] =
        hex("fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc");
    pub(crate) const B_BYTES: [u8; 32] =
        hex("28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93");
    /// `G`, uncompressed without the tag, as ZA hashes it.
    pub(crate) const G_BYTES: [u8; 64] = hex(concat!(
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
        "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
    ));
}

impl Curve for Sm2 {
    type Fe = Fe;
    type Scalar = Scalar;
    const A: CoefficientA<Fe> = CoefficientA::MinusThree;
    const B: Fe = Fe::from_be_unchecked(&Self::B_BYTES);
    const G: Affine<Self> = Affine {
        x: Fe::from_be_unchecked(&hex(
            "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
        )),
        y: Fe::from_be_unchecked(&hex(
            "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
        )),
    };
    const COMB: &'static Comb<Self> = &include!("comb/sm2.rs");
    const N_BITS: u32 = 256;
    /// `1.2.156.10197.1.301` (GM/T 0006-2012).
    const OID: &'static [u8] = &[0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x82, 0x2d];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
}
