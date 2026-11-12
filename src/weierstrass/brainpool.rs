//! brainpoolP256r1, brainpoolP384r1 and brainpoolP512r1 (RFC 5639 §3),
//! with their `a` and `b` as given: no `-3` twist.
//!
//! Not NIST curves: their primes are pseudo-random, so fiat's generic
//! Montgomery arithmetic runs for both fields and scalars.

use super::{Affine, CoefficientA, Curve};
use crate::field::{hex, montgomery, sqrt_exponent};

/// brainpoolP256r1 (RFC 5639 §3.4).
mod p256r1 {
    use super::{Affine, CoefficientA, Curve, hex, montgomery, sqrt_exponent};

    mod fe {
        use super::montgomery;
        use crate::fiat::brainpool_p256r1::{
            fiat_brainpool_p256r1_add as add, fiat_brainpool_p256r1_from_bytes as from_bytes,
            fiat_brainpool_p256r1_from_montgomery as from_montgomery,
            fiat_brainpool_p256r1_montgomery_domain_field_element as Montgomery,
            fiat_brainpool_p256r1_msat as msat, fiat_brainpool_p256r1_mul as mul,
            fiat_brainpool_p256r1_non_montgomery_domain_field_element as Plain,
            fiat_brainpool_p256r1_nonzero as nonzero, fiat_brainpool_p256r1_opp as opp,
            fiat_brainpool_p256r1_selectznz as selectznz, fiat_brainpool_p256r1_set_one as set_one,
            fiat_brainpool_p256r1_square as square, fiat_brainpool_p256r1_sub as sub,
            fiat_brainpool_p256r1_to_montgomery as to_montgomery,
        };
        montgomery!(Fe, 4, 32);
    }

    mod scalar {
        use super::montgomery;
        use crate::fiat::brainpool_p256r1_scalar::{
            fiat_brainpool_p256r1_scalar_add as add,
            fiat_brainpool_p256r1_scalar_from_bytes as from_bytes,
            fiat_brainpool_p256r1_scalar_from_montgomery as from_montgomery,
            fiat_brainpool_p256r1_scalar_montgomery_domain_field_element as Montgomery,
            fiat_brainpool_p256r1_scalar_msat as msat, fiat_brainpool_p256r1_scalar_mul as mul,
            fiat_brainpool_p256r1_scalar_non_montgomery_domain_field_element as Plain,
            fiat_brainpool_p256r1_scalar_nonzero as nonzero,
            fiat_brainpool_p256r1_scalar_opp as opp,
            fiat_brainpool_p256r1_scalar_selectznz as selectznz,
            fiat_brainpool_p256r1_scalar_set_one as set_one,
            fiat_brainpool_p256r1_scalar_square as square, fiat_brainpool_p256r1_scalar_sub as sub,
            fiat_brainpool_p256r1_scalar_to_montgomery as to_montgomery,
        };
        montgomery!(Scalar, 4, 32, scalar);
    }

    pub(crate) use fe::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct BrainpoolP256R1;

    impl Curve for BrainpoolP256R1 {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::Other(Fe::from_be_unchecked(&hex(
            "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
        )));
        const B: Fe = Fe::from_be_unchecked(&hex(
            "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
            )),
            y: Fe::from_be_unchecked(&hex(
                "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
            )),
        };
        const COMB: [Affine<Self>; 3] = [
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "136419e3a67d29685a7673434aaa1cc83b32e8ea3b8350668855184204631f60",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "07d0dc361277c83d3d9066c0bb112d72c6372b306ca5e1b7d70e5c8586314d01",
                )),
            },
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "4a14c0303b856c94b44385117f87ed9d1200ca9b11006590eb6b651cf58472c9",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "7b81e470dae2d5efe63873498b47cc5ed544a068cd732117529c5cd628f852d1",
                )),
            },
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "635872217af20aaa27c02a8ad97c626dbdf752198773980cbeff68802cf3238c",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "4304ea6f1a626ca6b9143f09a975138a6750f15ed5ffa7fcb9f40d86d059f9f6",
                )),
            },
        ];
        const N_BITS: u32 = 256;
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07,
        ];
        const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
    }
}

/// brainpoolP384r1 (RFC 5639 §3.6).
mod p384r1 {
    use super::{Affine, CoefficientA, Curve, hex, montgomery, sqrt_exponent};

    mod fe {
        use super::montgomery;
        use crate::fiat::brainpool_p384r1::{
            fiat_brainpool_p384r1_add as add, fiat_brainpool_p384r1_from_bytes as from_bytes,
            fiat_brainpool_p384r1_from_montgomery as from_montgomery,
            fiat_brainpool_p384r1_montgomery_domain_field_element as Montgomery,
            fiat_brainpool_p384r1_msat as msat, fiat_brainpool_p384r1_mul as mul,
            fiat_brainpool_p384r1_non_montgomery_domain_field_element as Plain,
            fiat_brainpool_p384r1_nonzero as nonzero, fiat_brainpool_p384r1_opp as opp,
            fiat_brainpool_p384r1_selectznz as selectznz, fiat_brainpool_p384r1_set_one as set_one,
            fiat_brainpool_p384r1_square as square, fiat_brainpool_p384r1_sub as sub,
            fiat_brainpool_p384r1_to_montgomery as to_montgomery,
        };
        montgomery!(Fe, 6, 48);
    }

    mod scalar {
        use super::montgomery;
        use crate::fiat::brainpool_p384r1_scalar::{
            fiat_brainpool_p384r1_scalar_add as add,
            fiat_brainpool_p384r1_scalar_from_bytes as from_bytes,
            fiat_brainpool_p384r1_scalar_from_montgomery as from_montgomery,
            fiat_brainpool_p384r1_scalar_montgomery_domain_field_element as Montgomery,
            fiat_brainpool_p384r1_scalar_msat as msat, fiat_brainpool_p384r1_scalar_mul as mul,
            fiat_brainpool_p384r1_scalar_non_montgomery_domain_field_element as Plain,
            fiat_brainpool_p384r1_scalar_nonzero as nonzero,
            fiat_brainpool_p384r1_scalar_opp as opp,
            fiat_brainpool_p384r1_scalar_selectznz as selectznz,
            fiat_brainpool_p384r1_scalar_set_one as set_one,
            fiat_brainpool_p384r1_scalar_square as square, fiat_brainpool_p384r1_scalar_sub as sub,
            fiat_brainpool_p384r1_scalar_to_montgomery as to_montgomery,
        };
        montgomery!(Scalar, 6, 48, scalar);
    }

    pub(crate) use fe::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct BrainpoolP384R1;

    impl Curve for BrainpoolP384R1 {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::Other(Fe::from_be_unchecked(&hex(
            "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
        )));
        const B: Fe = Fe::from_be_unchecked(&hex(
            "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
            )),
            y: Fe::from_be_unchecked(&hex(
                "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
            )),
        };
        const COMB: [Affine<Self>; 3] = [
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "6805a4e591bc5e5d736464f23410302ecb949f8557176d8bea59b702b3968c2fe49b964240963b623eabb6097b13de62",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "683ada314da2f247d58e253a999e3daf3dcfa9129df187b983f6b281ad438f1feb1a73ba6ee3308e74b19767a3f51e56",
                )),
            },
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "2369dbb6397c99f18974b5688e81af98df4ddaccbb1fdc04e18a5d2d02c7f72702a353bc5345a9466bf550b04d994b04",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "6f47b11daa3b124f93b08775925ff0a8127368f10742fa8fcd41cae93334ce6643f143e6500cb2c10ee188bb14504c85",
                )),
            },
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "58207c45666a81e537359504199c8fb691d3a45300d2a7454f9411ba82df2bcc4f8fe27277fa6410372031b7c12fe5e5",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "64024c6dd08b6e18ec88c58885d84dd3e2652a05dbe0778c2cc1a19feff89e71da97004db76d268ec6c911e27fbec12a",
                )),
            },
        ];
        const N_BITS: u32 = 384;
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b,
        ];
        const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
    }
}

/// brainpoolP512r1 (RFC 5639 §3.7).
mod p512r1 {
    use super::{Affine, CoefficientA, Curve, hex, montgomery, sqrt_exponent};

    mod fe {
        use super::montgomery;
        use crate::fiat::brainpool_p512r1::{
            fiat_brainpool_p512r1_add as add, fiat_brainpool_p512r1_from_bytes as from_bytes,
            fiat_brainpool_p512r1_from_montgomery as from_montgomery,
            fiat_brainpool_p512r1_montgomery_domain_field_element as Montgomery,
            fiat_brainpool_p512r1_msat as msat, fiat_brainpool_p512r1_mul as mul,
            fiat_brainpool_p512r1_non_montgomery_domain_field_element as Plain,
            fiat_brainpool_p512r1_nonzero as nonzero, fiat_brainpool_p512r1_opp as opp,
            fiat_brainpool_p512r1_selectznz as selectznz, fiat_brainpool_p512r1_set_one as set_one,
            fiat_brainpool_p512r1_square as square, fiat_brainpool_p512r1_sub as sub,
            fiat_brainpool_p512r1_to_montgomery as to_montgomery,
        };
        montgomery!(Fe, 8, 64);
    }

    mod scalar {
        use super::montgomery;
        use crate::fiat::brainpool_p512r1_scalar::{
            fiat_brainpool_p512r1_scalar_add as add,
            fiat_brainpool_p512r1_scalar_from_bytes as from_bytes,
            fiat_brainpool_p512r1_scalar_from_montgomery as from_montgomery,
            fiat_brainpool_p512r1_scalar_montgomery_domain_field_element as Montgomery,
            fiat_brainpool_p512r1_scalar_msat as msat, fiat_brainpool_p512r1_scalar_mul as mul,
            fiat_brainpool_p512r1_scalar_non_montgomery_domain_field_element as Plain,
            fiat_brainpool_p512r1_scalar_nonzero as nonzero,
            fiat_brainpool_p512r1_scalar_opp as opp,
            fiat_brainpool_p512r1_scalar_selectznz as selectznz,
            fiat_brainpool_p512r1_scalar_set_one as set_one,
            fiat_brainpool_p512r1_scalar_square as square, fiat_brainpool_p512r1_scalar_sub as sub,
            fiat_brainpool_p512r1_scalar_to_montgomery as to_montgomery,
        };
        montgomery!(Scalar, 8, 64, scalar);
    }

    pub(crate) use fe::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct BrainpoolP512R1;

    impl Curve for BrainpoolP512R1 {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::Other(Fe::from_be_unchecked(&hex(
            "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
        )));
        const B: Fe = Fe::from_be_unchecked(&hex(
            "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
            )),
            y: Fe::from_be_unchecked(&hex(
                "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
            )),
        };
        const COMB: [Affine<Self>; 3] = [
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "99b80a160886133e049b0021cd2446e988484192d78485c8bc50f8cf0c138df7319107d81f7d7a952def679aa37398dc62264dbf8e7bf823192425b7041a9902",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "0c1352ca170be87ad8c4839810c352b116973bf46106fca30b7e6b2be4d95cbe28f1e29f557c9caab59c828a0ba1306eadcef528380e5a0a749205aa3bcb8774",
                )),
            },
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "7b5913f766c4ed95d5262ce1b8f1b2afc056fd658f28487079a83d9b945e84601bae0f47aca3b94e97502f33730a37219d189c5408ac7da5ca448127ef66efb5",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "3b4d8e454ffc593a3727ea1eea20b708c21fca9161306af0e46656a75fc450a8fb4edb0dbc57887724ec6f844eb496c33e9470f8da0092c9d610453cc2f45872",
                )),
            },
            Affine {
                x: Fe::from_be_unchecked(&hex(
                    "07255cb8fb217ef74383ba6d19590b9018414a7367b30b8676d099de289796d80d921d79066727550930e38a30cb402ec62dba3f159b5d6e521ec9f72596ba28",
                )),
                y: Fe::from_be_unchecked(&hex(
                    "91693249bf545d573db18d862421a166abeeafd6d288df0217b1d801a1a4b506a80649d64372e6ac0147c01a39a5a40728b976e45dff80a6303785b7fec235e6",
                )),
            },
        ];
        const N_BITS: u32 = 512;
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d,
        ];
        const SQRT_EXP: &'static [u64] = &sqrt_exponent(&Fe::MODULUS);
    }
}

pub(crate) use p256r1::BrainpoolP256R1;
pub(crate) use p384r1::BrainpoolP384R1;
pub(crate) use p512r1::BrainpoolP512R1;
