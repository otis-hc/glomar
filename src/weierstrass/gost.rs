//! The curves of GOST R 34.10-2012 (GOST 34.10-2018): the seven parameter
//! sets TC 26 assigned (RFC 7836 §5, RFC 9215 Appendix C).
//!
//! `p = 2^256 - 617` has an unsaturated fiat field; the other primes and
//! every group order run on its Montgomery arithmetic.
//! 256-A and 512-C are twisted Edwards curves in Weierstrass form, with
//! cofactor 4.

pub(crate) mod dsa;
mod named;
pub(crate) mod vko;

use super::{Affine, CoefficientA, Comb, Curve};
use crate::field::hex;

/// GF(2^256 - 617), on fiat's unsaturated arithmetic.
mod p256 {
    use crate::fiat::gost_p256::{
        fiat_gost_p256_add as add, fiat_gost_p256_carry as carry,
        fiat_gost_p256_carry_mul as carry_mul, fiat_gost_p256_carry_square as carry_square,
        fiat_gost_p256_from_bytes as from_bytes, fiat_gost_p256_loose_field_element as Loose,
        fiat_gost_p256_opp as opp, fiat_gost_p256_relax as relax,
        fiat_gost_p256_selectznz as selectznz, fiat_gost_p256_sub as sub,
        fiat_gost_p256_tight_field_element as Tight, fiat_gost_p256_to_bytes as to_bytes,
    };
    crate::field::solinas!(Fe, 5, 32, 0xff);
}

/// GF(2^512 - 569): nine or ten unsaturated limbs overflow fiat's bounds.
mod p512 {
    use crate::fiat::gost_p512::{
        fiat_gost_p512_add as add, fiat_gost_p512_from_bytes as from_bytes,
        fiat_gost_p512_from_montgomery as from_montgomery,
        fiat_gost_p512_montgomery_domain_field_element as Montgomery, fiat_gost_p512_msat as msat,
        fiat_gost_p512_mul as mul, fiat_gost_p512_non_montgomery_domain_field_element as Plain,
        fiat_gost_p512_nonzero as nonzero, fiat_gost_p512_opp as opp,
        fiat_gost_p512_selectznz as selectznz, fiat_gost_p512_set_one as set_one,
        fiat_gost_p512_square as square, fiat_gost_p512_sub as sub,
        fiat_gost_p512_to_montgomery as to_montgomery,
    };
    crate::field::montgomery!(Fe, 8, 64);
}

/// `id-tc26-gost-3410-2012-256-paramSetA` (RFC 7836 §A.2), cofactor 4.
mod gost256a {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost256a_scalar::{
            fiat_gost256a_scalar_add as add, fiat_gost256a_scalar_from_bytes as from_bytes,
            fiat_gost256a_scalar_from_montgomery as from_montgomery,
            fiat_gost256a_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost256a_scalar_msat as msat, fiat_gost256a_scalar_mul as mul,
            fiat_gost256a_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost256a_scalar_nonzero as nonzero, fiat_gost256a_scalar_opp as opp,
            fiat_gost256a_scalar_selectznz as selectznz, fiat_gost256a_scalar_set_one as set_one,
            fiat_gost256a_scalar_square as square, fiat_gost256a_scalar_sub as sub,
            fiat_gost256a_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 4, 32, scalar);
    }

    pub(crate) use super::p256::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost256A;

    impl Curve for Gost256A {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::Other(Fe::from_be_unchecked(&hex(
            "c2173f1513981673af4892c23035a27ce25e2013bf95aa33b22c656f277e7335",
        )));
        const B: Fe = Fe::from_be_unchecked(&hex(
            "295f9bae7428ed9ccc20e7c359a9d41a22fccd9108e17bf7ba9337a6f8ae9513",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "91e38443a5e82c0d880923425712b2bb658b9196932e02c78b2582fe742daa28",
            )),
            y: Fe::from_be_unchecked(&hex(
                "32879423ab1a0375895786c4bb46e9565fde0b5344766740af268adb32322e5c",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost256a.rs");
        const N_BITS: u32 = 255;
        const COFACTOR_LOG2: u32 = 2;
        /// `1.2.643.7.1.2.1.1.1`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x01, 0x01,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

/// `id-tc26-gost-3410-2012-256-paramSetB`, `CryptoPro-A` (RFC 4357 §11.4).
mod gost256b {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost256b_scalar::{
            fiat_gost256b_scalar_add as add, fiat_gost256b_scalar_from_bytes as from_bytes,
            fiat_gost256b_scalar_from_montgomery as from_montgomery,
            fiat_gost256b_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost256b_scalar_msat as msat, fiat_gost256b_scalar_mul as mul,
            fiat_gost256b_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost256b_scalar_nonzero as nonzero, fiat_gost256b_scalar_opp as opp,
            fiat_gost256b_scalar_selectznz as selectznz, fiat_gost256b_scalar_set_one as set_one,
            fiat_gost256b_scalar_square as square, fiat_gost256b_scalar_sub as sub,
            fiat_gost256b_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 4, 32, scalar);
    }

    pub(crate) use super::p256::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost256B;

    impl Curve for Gost256B {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::MinusThree;
        const B: Fe = Fe::from_be_unchecked(&hex(
            "00000000000000000000000000000000000000000000000000000000000000a6",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )),
            y: Fe::from_be_unchecked(&hex(
                "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost256b.rs");
        const N_BITS: u32 = 256;
        /// `1.2.643.7.1.2.1.1.2`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x01, 0x02,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

/// `id-tc26-gost-3410-2012-256-paramSetC`, `CryptoPro-B` (RFC 4357 §11.4).
mod gost256c {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost256c_scalar::{
            fiat_gost256c_scalar_add as add, fiat_gost256c_scalar_from_bytes as from_bytes,
            fiat_gost256c_scalar_from_montgomery as from_montgomery,
            fiat_gost256c_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost256c_scalar_msat as msat, fiat_gost256c_scalar_mul as mul,
            fiat_gost256c_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost256c_scalar_nonzero as nonzero, fiat_gost256c_scalar_opp as opp,
            fiat_gost256c_scalar_selectznz as selectznz, fiat_gost256c_scalar_set_one as set_one,
            fiat_gost256c_scalar_square as square, fiat_gost256c_scalar_sub as sub,
            fiat_gost256c_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 4, 32, scalar);
    }

    mod fe {
        use crate::fiat::gost256c::{
            fiat_gost256c_add as add, fiat_gost256c_from_bytes as from_bytes,
            fiat_gost256c_from_montgomery as from_montgomery,
            fiat_gost256c_montgomery_domain_field_element as Montgomery,
            fiat_gost256c_msat as msat, fiat_gost256c_mul as mul,
            fiat_gost256c_non_montgomery_domain_field_element as Plain,
            fiat_gost256c_nonzero as nonzero, fiat_gost256c_opp as opp,
            fiat_gost256c_selectznz as selectznz, fiat_gost256c_set_one as set_one,
            fiat_gost256c_square as square, fiat_gost256c_sub as sub,
            fiat_gost256c_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Fe, 4, 32);
    }
    pub(crate) use fe::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost256C;

    impl Curve for Gost256C {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::MinusThree;
        const B: Fe = Fe::from_be_unchecked(&hex(
            "3e1af419a269a5f866a7d3c25c3df80ae979259373ff2b182f49d4ce7e1bbc8b",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "0000000000000000000000000000000000000000000000000000000000000001",
            )),
            y: Fe::from_be_unchecked(&hex(
                "3fa8124359f96680b83d1c3eb2c070e5c545c9858d03ecfb744bf8d717717efc",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost256c.rs");
        const N_BITS: u32 = 256;
        /// `1.2.643.7.1.2.1.1.3`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x01, 0x03,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

/// `id-tc26-gost-3410-2012-256-paramSetD`, `CryptoPro-C` (RFC 4357 §11.4).
mod gost256d {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost256d_scalar::{
            fiat_gost256d_scalar_add as add, fiat_gost256d_scalar_from_bytes as from_bytes,
            fiat_gost256d_scalar_from_montgomery as from_montgomery,
            fiat_gost256d_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost256d_scalar_msat as msat, fiat_gost256d_scalar_mul as mul,
            fiat_gost256d_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost256d_scalar_nonzero as nonzero, fiat_gost256d_scalar_opp as opp,
            fiat_gost256d_scalar_selectznz as selectznz, fiat_gost256d_scalar_set_one as set_one,
            fiat_gost256d_scalar_square as square, fiat_gost256d_scalar_sub as sub,
            fiat_gost256d_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 4, 32, scalar);
    }

    mod fe {
        use crate::fiat::gost256d::{
            fiat_gost256d_add as add, fiat_gost256d_from_bytes as from_bytes,
            fiat_gost256d_from_montgomery as from_montgomery,
            fiat_gost256d_montgomery_domain_field_element as Montgomery,
            fiat_gost256d_msat as msat, fiat_gost256d_mul as mul,
            fiat_gost256d_non_montgomery_domain_field_element as Plain,
            fiat_gost256d_nonzero as nonzero, fiat_gost256d_opp as opp,
            fiat_gost256d_selectznz as selectznz, fiat_gost256d_set_one as set_one,
            fiat_gost256d_square as square, fiat_gost256d_sub as sub,
            fiat_gost256d_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Fe, 4, 32);
    }
    pub(crate) use fe::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost256D;

    impl Curve for Gost256D {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::MinusThree;
        const B: Fe = Fe::from_be_unchecked(&hex(
            "000000000000000000000000000000000000000000000000000000000000805a",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "0000000000000000000000000000000000000000000000000000000000000000",
            )),
            y: Fe::from_be_unchecked(&hex(
                "41ece55743711a8c3cbf3783cd08c0ee4d4dc440d4641a8f366e550dfdb3bb67",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost256d.rs");
        const N_BITS: u32 = 256;
        /// `1.2.643.7.1.2.1.1.4`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x01, 0x04,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

/// `id-tc26-gost-3410-12-512-paramSetA` (RFC 7836 §A.1).
mod gost512a {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost512a_scalar::{
            fiat_gost512a_scalar_add as add, fiat_gost512a_scalar_from_bytes as from_bytes,
            fiat_gost512a_scalar_from_montgomery as from_montgomery,
            fiat_gost512a_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost512a_scalar_msat as msat, fiat_gost512a_scalar_mul as mul,
            fiat_gost512a_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost512a_scalar_nonzero as nonzero, fiat_gost512a_scalar_opp as opp,
            fiat_gost512a_scalar_selectznz as selectznz, fiat_gost512a_scalar_set_one as set_one,
            fiat_gost512a_scalar_square as square, fiat_gost512a_scalar_sub as sub,
            fiat_gost512a_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 8, 64, scalar);
    }

    pub(crate) use super::p512::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost512A;

    impl Curve for Gost512A {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::MinusThree;
        const B: Fe = Fe::from_be_unchecked(&hex(
            "e8c2505dedfc86ddc1bd0b2b6667f1da34b82574761cb0e879bd081cfd0b6265ee3cb090f30d27614cb4574010da90dd862ef9d4ebee4761503190785a71c760",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
            )),
            y: Fe::from_be_unchecked(&hex(
                "7503cfe87a836ae3a61b8816e25450e6ce5e1c93acf1abc1778064fdcbefa921df1626be4fd036e93d75e6a50e3a41e98028fe5fc235f5b889a589cb5215f2a4",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost512a.rs");
        const N_BITS: u32 = 512;
        /// `1.2.643.7.1.2.1.2.1`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x02, 0x01,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

/// `id-tc26-gost-3410-12-512-paramSetB` (RFC 7836 §A.1).
mod gost512b {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost512b_scalar::{
            fiat_gost512b_scalar_add as add, fiat_gost512b_scalar_from_bytes as from_bytes,
            fiat_gost512b_scalar_from_montgomery as from_montgomery,
            fiat_gost512b_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost512b_scalar_msat as msat, fiat_gost512b_scalar_mul as mul,
            fiat_gost512b_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost512b_scalar_nonzero as nonzero, fiat_gost512b_scalar_opp as opp,
            fiat_gost512b_scalar_selectznz as selectznz, fiat_gost512b_scalar_set_one as set_one,
            fiat_gost512b_scalar_square as square, fiat_gost512b_scalar_sub as sub,
            fiat_gost512b_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 8, 64, scalar);
    }

    mod fe {
        use crate::fiat::gost512b::{
            fiat_gost512b_add as add, fiat_gost512b_from_bytes as from_bytes,
            fiat_gost512b_from_montgomery as from_montgomery,
            fiat_gost512b_montgomery_domain_field_element as Montgomery,
            fiat_gost512b_msat as msat, fiat_gost512b_mul as mul,
            fiat_gost512b_non_montgomery_domain_field_element as Plain,
            fiat_gost512b_nonzero as nonzero, fiat_gost512b_opp as opp,
            fiat_gost512b_selectznz as selectznz, fiat_gost512b_set_one as set_one,
            fiat_gost512b_square as square, fiat_gost512b_sub as sub,
            fiat_gost512b_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Fe, 8, 64);
    }
    pub(crate) use fe::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost512B;

    impl Curve for Gost512B {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::MinusThree;
        const B: Fe = Fe::from_be_unchecked(&hex(
            "687d1b459dc841457e3e06cf6f5e2517b97c7d614af138bcbf85dc806c4b289f3e965d2db1416d217f8b276fad1ab69c50f78bee1fa3106efb8ccbc7c5140116",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
            )),
            y: Fe::from_be_unchecked(&hex(
                "1a8f7eda389b094c2c071e3647a8940f3c123b697578c213be6dd9e6c8ec7335dcb228fd1edf4a39152cbcaaf8c0398828041055f94ceeec7e21340780fe41bd",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost512b.rs");
        const N_BITS: u32 = 512;
        /// `1.2.643.7.1.2.1.2.2`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x02, 0x02,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

/// `id-tc26-gost-3410-2012-512-paramSetC` (RFC 7836 §A.2), cofactor 4.
mod gost512c {
    use super::{Affine, CoefficientA, Comb, Curve, hex};

    mod scalar {
        use crate::fiat::gost512c_scalar::{
            fiat_gost512c_scalar_add as add, fiat_gost512c_scalar_from_bytes as from_bytes,
            fiat_gost512c_scalar_from_montgomery as from_montgomery,
            fiat_gost512c_scalar_montgomery_domain_field_element as Montgomery,
            fiat_gost512c_scalar_msat as msat, fiat_gost512c_scalar_mul as mul,
            fiat_gost512c_scalar_non_montgomery_domain_field_element as Plain,
            fiat_gost512c_scalar_nonzero as nonzero, fiat_gost512c_scalar_opp as opp,
            fiat_gost512c_scalar_selectznz as selectznz, fiat_gost512c_scalar_set_one as set_one,
            fiat_gost512c_scalar_square as square, fiat_gost512c_scalar_sub as sub,
            fiat_gost512c_scalar_to_montgomery as to_montgomery,
        };
        crate::field::montgomery!(Scalar, 8, 64, scalar);
    }

    pub(crate) use super::p512::Fe;
    pub(crate) use scalar::Scalar;

    pub(crate) struct Gost512C;

    impl Curve for Gost512C {
        type Fe = Fe;
        type Scalar = Scalar;
        const A: CoefficientA<Fe> = CoefficientA::Other(Fe::from_be_unchecked(&hex(
            "dc9203e514a721875485a529d2c722fb187bc8980eb866644de41c68e143064546e861c0e2c9edd92ade71f46fcf50ff2ad97f951fda9f2a2eb6546f39689bd3",
        )));
        const B: Fe = Fe::from_be_unchecked(&hex(
            "b4c4ee28cebc6c2c8ac12952cf37f16ac7efb6a9f69f4b57ffda2e4f0de5ade038cbc2fff719d2c18de0284b8bfef3b52b8cc7a5f5bf0a3c8d2319a5312557e1",
        ));
        const G: Affine<Self> = Affine {
            x: Fe::from_be_unchecked(&hex(
                "e2e31edfc23de7bdebe241ce593ef5de2295b7a9cbaef021d385f7074cea043aa27272a7ae602bf2a7b9033db9ed3610c6fb85487eae97aac5bc7928c1950148",
            )),
            y: Fe::from_be_unchecked(&hex(
                "f5ce40d95b5eb899abbccff5911cb8577939804d6527378b8c108c3d2090ff9be18e2d33e3021ed2ef32d85822423b6304f726aa854bae07d0396e9a9addc40f",
            )),
        };
        const COMB: &'static Comb<Self> = &include!("comb/gost512c.rs");
        const N_BITS: u32 = 510;
        const COFACTOR_LOG2: u32 = 2;
        /// `1.2.643.7.1.2.1.2.3`.
        const OID: &'static [u8] = &[
            0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x02, 0x03,
        ];
        /// Unused: GOST points are always uncompressed.
        const SQRT_EXP: &'static [u64] = &[];
    }
}

pub(crate) use named::CurveId;

pub(crate) use gost256a::Gost256A;
pub(crate) use gost256b::Gost256B;
pub(crate) use gost256c::Gost256C;
pub(crate) use gost256d::Gost256D;
pub(crate) use gost512a::Gost512A;
pub(crate) use gost512b::Gost512B;
pub(crate) use gost512c::Gost512C;

#[cfg(test)]
mod tests;
