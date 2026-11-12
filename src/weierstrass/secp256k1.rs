//! secp256k1 (SEC 2 §2.4.1): `y^2 = x^3 + 7`.

use super::{Affine, CoefficientA, Curve};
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
    const COMB: [Affine<Self>; 3] = [
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "3322d401243c4e2582a2147c104d6ecbf774d163db0f5e5313b7e0e742d0e6bd",
            )),
            y: Fe::from_be_unchecked(&hex(
                "56e70797e9664ef5bfb019bc4ddaf9b72805f63ea2873af624f3a2e96c28b2a0",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "8f68b9d2f63b5f339239c1ad981f162ee88c5678723ea3351b7b444c9ec4c0da",
            )),
            y: Fe::from_be_unchecked(&hex(
                "662a9f2dba063986de1d90c2b6be215dbbea2cfe95510bfdf23cbf79501fff82",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "eaa649f21f51bdbae7be4ae34ce6e5217a58fdce7f47f9aa7f3b58fa2120e2b3",
            )),
            y: Fe::from_be_unchecked(&hex(
                "be3279ed5bbbb03ac69a80f89879aa5a01a6b965f13f7e59d47a5305ba5ad93d",
            )),
        },
    ];
    const N_BITS: u32 = 256;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
}
