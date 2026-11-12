//! NIST P-384 (SP 800-186 §3.2.1.4), also SEC 2's secp384r1.

use super::{Affine, CoefficientA, Curve};
use crate::field::{hex, montgomery, sqrt_exponent};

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
    const COMB: [Affine<Self>; 3] = [
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "f532389a060cbd1bd6e98b0d37ca7abc4360390918141b1a4b58808b3f8686a92c3e0c91558717db39c1b328d8ee21c9",
            )),
            y: Fe::from_be_unchecked(&hex(
                "b9d2852cc3b38e696f04caa2de3a82babd22cfb2a2124163bc40ce5abe64360331ea31b1085a4e9a7a7e183923d86ecd",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "c19e0b4c800119c440f7f9e706421279b42a31af8a3e297ddb2987894d10ddeaba065458a4f52d78a628b09aaa03bd53",
            )),
            y: Fe::from_be_unchecked(&hex(
                "16f3fdbf0356b301e5a0191d1f5b77f6577a30eae3567af9c1c7cad135f6ebf2af68aa6de639d858822d0fc5e6c88c41",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "b2d1055817cbaa12211905035f4972d7097da395a23096863d8b29dbd08848c2f33a450ad156f761e4bfc2c04905ca71",
            )),
            y: Fe::from_be_unchecked(&hex(
                "354cd872c3c6cbd2237c0dba3cfd056bf82be8f52e6236c09b475d744ecf1a68e87ab07c6924666fddcebb55753ee324",
            )),
        },
    ];
    const N_BITS: u32 = 384;
    const OID: &'static [u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
}
