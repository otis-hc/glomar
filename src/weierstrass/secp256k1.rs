//! secp256k1 (SEC 2 §2.4.1): `y^2 = x^3 + 7`.

use super::{Affine, CoefficientA, Comb, Curve};
use crate::field::{hex, montgomery, sqrt_exponent};

mod fe {
    use super::montgomery;
    use crate::fiat::secp256k1::{
        fiat_secp256k1_montgomery_add as add, fiat_secp256k1_montgomery_from_bytes as from_bytes,
        fiat_secp256k1_montgomery_from_montgomery as from_montgomery,
        fiat_secp256k1_montgomery_montgomery_domain_field_element as Montgomery,
        fiat_secp256k1_montgomery_msat as msat, fiat_secp256k1_montgomery_mul as mul,
        fiat_secp256k1_montgomery_non_montgomery_domain_field_element as Plain,
        fiat_secp256k1_montgomery_nonzero as nonzero, fiat_secp256k1_montgomery_opp as opp,
        fiat_secp256k1_montgomery_selectznz as selectznz,
        fiat_secp256k1_montgomery_set_one as set_one, fiat_secp256k1_montgomery_square as square,
        fiat_secp256k1_montgomery_sub as sub,
        fiat_secp256k1_montgomery_to_montgomery as to_montgomery,
    };
    montgomery!(Fe, 4, 32);
}

mod scalar {
    use super::montgomery;
    use crate::fiat::secp256k1_scalar::{
        fiat_secp256k1_montgomery_scalar_add as add,
        fiat_secp256k1_montgomery_scalar_from_bytes as from_bytes,
        fiat_secp256k1_montgomery_scalar_from_montgomery as from_montgomery,
        fiat_secp256k1_montgomery_scalar_montgomery_domain_field_element as Montgomery,
        fiat_secp256k1_montgomery_scalar_msat as msat, fiat_secp256k1_montgomery_scalar_mul as mul,
        fiat_secp256k1_montgomery_scalar_non_montgomery_domain_field_element as Plain,
        fiat_secp256k1_montgomery_scalar_nonzero as nonzero,
        fiat_secp256k1_montgomery_scalar_opp as opp,
        fiat_secp256k1_montgomery_scalar_selectznz as selectznz,
        fiat_secp256k1_montgomery_scalar_set_one as set_one,
        fiat_secp256k1_montgomery_scalar_square as square,
        fiat_secp256k1_montgomery_scalar_sub as sub,
        fiat_secp256k1_montgomery_scalar_to_montgomery as to_montgomery,
    };
    montgomery!(Scalar, 4, 32, scalar);
}

pub(crate) use fe::Fe;
pub(crate) use scalar::Scalar;

pub(crate) struct Secp256k1;

impl Curve for Secp256k1 {
    type Fe = Fe;
    type Scalar = Scalar;
    const A: CoefficientA<Fe> = CoefficientA::Zero;
    const B: Fe = Fe::from_be_unchecked(&hex(
        "0000000000000000000000000000000000000000000000000000000000000007",
    ));
    const G: Affine<Self> = Affine {
        x: Fe::from_be_unchecked(&hex(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )),
        y: Fe::from_be_unchecked(&hex(
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )),
    };
    const COMB: &'static Comb<Self> = &include!("comb/secp256k1.rs");
    const N_BITS: u32 = 256;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
}
