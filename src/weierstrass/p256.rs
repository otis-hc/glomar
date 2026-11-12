//! NIST P-256 (SP 800-186 §3.2.1.3), also SEC 2's secp256r1.

use super::{Affine, CoefficientA, Curve};
use crate::field::{hex, montgomery, sqrt_exponent};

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
    montgomery!(Fe, 4, 32);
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
    const COMB: [Affine<Self>; 3] = [
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "0fa822bc2811aaa58492592e326e25de29493baaad651f7e90e75cb48e14db63",
            )),
            y: Fe::from_be_unchecked(&hex(
                "bff44ae8f5dba80d6f4ad4bcb3df188b34b1a65050fe82f5e41124545f462ee7",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "447d739beedb5e67fb982fd588c6766efc35ff7dc297eac357c84fc9d789bd85",
            )),
            y: Fe::from_be_unchecked(&hex(
                "2d4825ab834131eee12e9d953a4aaff73d349b95a7fae5000c7e33c972e25b32",
            )),
        },
        Affine {
            x: Fe::from_be_unchecked(&hex(
                "a6d39677a78492762736ff8344315fc596439591a3c6b94a6cf20ffb313728be",
            )),
            y: Fe::from_be_unchecked(&hex(
                "674f84749b0b881666b8babd2d27ecdf824a920c2284059bf2bab833c357f5f4",
            )),
        },
    ];
    const N_BITS: u32 = 256;
    const OID: &'static [u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
}
