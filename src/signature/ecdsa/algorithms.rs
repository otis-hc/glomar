//! The ECDSA algorithm statics, one row per curve, digest and format.
//!
//! A row's docs are generated, and its names are checked against its
//! fields by `names_match_rows`.

use super::{CurveId, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, Format};
use crate::digest;

macro_rules! curve_name {
    (P256) => {
        "P-256"
    };
    (P384) => {
        "P-384"
    };
    (P521) => {
        "P-521"
    };
    (P256K1) => {
        "secp256k1"
    };
    (BrainpoolP256R1) => {
        "brainpoolP256r1"
    };
    (BrainpoolP384R1) => {
        "brainpoolP384r1"
    };
    (BrainpoolP512R1) => {
        "brainpoolP512r1"
    };
}

macro_rules! digest_name {
    (SHA1_FOR_LEGACY_USE_ONLY) => {
        "SHA-1"
    };
    (SHA224) => {
        "SHA-224"
    };
    (SHA256) => {
        "SHA-256"
    };
    (SHA384) => {
        "SHA-384"
    };
    (SHA512) => {
        "SHA-512"
    };
    (SHA3_256) => {
        "SHA3-256"
    };
    (SHA3_384) => {
        "SHA3-384"
    };
    (SHA3_512) => {
        "SHA3-512"
    };
}

macro_rules! format_name {
    (Fixed) => {
        "fixed-length (`r || s`)"
    };
    (Asn1) => {
        "ASN.1 DER"
    };
}

macro_rules! origin {
    (ring) => {
        "As in `ring` and `aws-lc-rs`."
    };
    (aws_lc_rs) => {
        "As in `aws-lc-rs`; not in `ring`."
    };
    (glomar) => {
        "In neither `ring` nor `aws-lc-rs`."
    };
}

macro_rules! verification_only {
    () => {
        "Verification only."
    };
    ($signing:ident) => {
        ""
    };
}

macro_rules! algorithms {
    ($($origin:ident {$(
        $(#[$note:meta])*
        $name:ident $(/ $signing:ident)?: $curve:ident, $digest:ident, $format:ident;
    )+})+) => {
        $($(
            #[doc = concat!(
                "ECDSA on ", curve_name!($curve), " with [", digest_name!($digest),
                "](crate::digest::", stringify!($digest), "), ", format_name!($format),
                " signatures."
            )]
            ///
            $(#[$note])*
            #[doc = concat!(origin!($origin), " ", verification_only!($($signing)?))]
            pub static $name: EcdsaVerificationAlgorithm = EcdsaVerificationAlgorithm {
                curve: CurveId::$curve,
                digest: &digest::$digest,
                format: Format::$format,
                name: stringify!($name),
            };
            $(
                #[doc = concat!("Signing with [`", stringify!($name), "`].")]
                pub static $signing: EcdsaSigningAlgorithm = EcdsaSigningAlgorithm(&$name);
            )?
        )+)+

        /// Every row, with its signing static's name if it has one.
        #[cfg(test)]
        static ALL: &[(&EcdsaVerificationAlgorithm, &[&str])] = &[
            $($((&$name, &[$(stringify!($signing))?]),)+)+
        ];
    };
}

algorithms! {
    ring {
        ECDSA_P256_SHA256_FIXED / ECDSA_P256_SHA256_FIXED_SIGNING: P256, SHA256, Fixed;
        ECDSA_P256_SHA256_ASN1 / ECDSA_P256_SHA256_ASN1_SIGNING: P256, SHA256, Asn1;
        ECDSA_P256_SHA384_ASN1: P256, SHA384, Asn1;
        ECDSA_P384_SHA256_ASN1: P384, SHA256, Asn1;
        ECDSA_P384_SHA384_FIXED / ECDSA_P384_SHA384_FIXED_SIGNING: P384, SHA384, Fixed;
        ECDSA_P384_SHA384_ASN1 / ECDSA_P384_SHA384_ASN1_SIGNING: P384, SHA384, Asn1;
    }
    aws_lc_rs {
        ECDSA_P521_SHA512_FIXED / ECDSA_P521_SHA512_FIXED_SIGNING: P521, SHA512, Fixed;
        ECDSA_P521_SHA512_ASN1 / ECDSA_P521_SHA512_ASN1_SIGNING: P521, SHA512, Asn1;
        /// High and low `s` are both accepted, as FIPS 186-5 and SEC 1 define
        /// ECDSA (Bitcoin's low-`s` rule is a protocol's, not ECDSA's).
        ECDSA_P256K1_SHA256_FIXED / ECDSA_P256K1_SHA256_FIXED_SIGNING: P256K1, SHA256, Fixed;
        ECDSA_P256K1_SHA256_ASN1 / ECDSA_P256K1_SHA256_ASN1_SIGNING: P256K1, SHA256, Asn1;
        ECDSA_P256_SHA1_ASN1: P256, SHA1_FOR_LEGACY_USE_ONLY, Asn1;
        ECDSA_P256_SHA512_ASN1: P256, SHA512, Asn1;
        ECDSA_P384_SHA512_ASN1: P384, SHA512, Asn1;
        ECDSA_P521_SHA1_ASN1: P521, SHA1_FOR_LEGACY_USE_ONLY, Asn1;
        ECDSA_P521_SHA1_FIXED: P521, SHA1_FOR_LEGACY_USE_ONLY, Fixed;
        ECDSA_P521_SHA224_FIXED / ECDSA_P521_SHA224_FIXED_SIGNING: P521, SHA224, Fixed;
        ECDSA_P521_SHA224_ASN1 / ECDSA_P521_SHA224_ASN1_SIGNING: P521, SHA224, Asn1;
        ECDSA_P521_SHA256_FIXED / ECDSA_P521_SHA256_FIXED_SIGNING: P521, SHA256, Fixed;
        ECDSA_P521_SHA256_ASN1 / ECDSA_P521_SHA256_ASN1_SIGNING: P521, SHA256, Asn1;
        ECDSA_P521_SHA384_FIXED / ECDSA_P521_SHA384_FIXED_SIGNING: P521, SHA384, Fixed;
        ECDSA_P521_SHA384_ASN1 / ECDSA_P521_SHA384_ASN1_SIGNING: P521, SHA384, Asn1;
        ECDSA_P384_SHA3_384_FIXED / ECDSA_P384_SHA3_384_FIXED_SIGNING: P384, SHA3_384, Fixed;
        ECDSA_P384_SHA3_384_ASN1 / ECDSA_P384_SHA3_384_ASN1_SIGNING: P384, SHA3_384, Asn1;
        ECDSA_P521_SHA3_512_FIXED / ECDSA_P521_SHA3_512_FIXED_SIGNING: P521, SHA3_512, Fixed;
        ECDSA_P521_SHA3_512_ASN1 / ECDSA_P521_SHA3_512_ASN1_SIGNING: P521, SHA3_512, Asn1;
        ECDSA_P256K1_SHA3_256_FIXED / ECDSA_P256K1_SHA3_256_FIXED_SIGNING: P256K1, SHA3_256, Fixed;
        ECDSA_P256K1_SHA3_256_ASN1 / ECDSA_P256K1_SHA3_256_ASN1_SIGNING: P256K1, SHA3_256, Asn1;
    }
    // The rest of the pairings OpenPGP allows: a digest at least the curve's
    // field size (RFC 9580 §5.2.3.2).
    glomar {
        ECDSA_P256_SHA384_FIXED / ECDSA_P256_SHA384_FIXED_SIGNING: P256, SHA384, Fixed;
        ECDSA_P256_SHA512_FIXED / ECDSA_P256_SHA512_FIXED_SIGNING: P256, SHA512, Fixed;
        ECDSA_P256_SHA3_256_FIXED / ECDSA_P256_SHA3_256_FIXED_SIGNING: P256, SHA3_256, Fixed;
        ECDSA_P256_SHA3_512_FIXED / ECDSA_P256_SHA3_512_FIXED_SIGNING: P256, SHA3_512, Fixed;
        ECDSA_P384_SHA512_FIXED / ECDSA_P384_SHA512_FIXED_SIGNING: P384, SHA512, Fixed;
        ECDSA_P384_SHA3_512_FIXED / ECDSA_P384_SHA3_512_FIXED_SIGNING: P384, SHA3_512, Fixed;
        ECDSA_P256K1_SHA384_FIXED / ECDSA_P256K1_SHA384_FIXED_SIGNING: P256K1, SHA384, Fixed;
        ECDSA_P256K1_SHA512_FIXED / ECDSA_P256K1_SHA512_FIXED_SIGNING: P256K1, SHA512, Fixed;
        ECDSA_P256K1_SHA3_512_FIXED / ECDSA_P256K1_SHA3_512_FIXED_SIGNING: P256K1, SHA3_512, Fixed;
        // OpenPGP's ML-DSA + ECDSA composites take any digest of 256 bits
        // or more (draft-ietf-openpgp-nist-bp-comp-05 §6.3.1).
        ECDSA_P384_SHA256_FIXED: P384, SHA256, Fixed;
        ECDSA_P384_SHA3_256_FIXED: P384, SHA3_256, Fixed;
        ECDSA_P521_SHA3_256_FIXED: P521, SHA3_256, Fixed;
        // TLS 1.2's `ecdsa_sha1` (RFC 9155), to verify legacy peers only.
        ECDSA_P384_SHA1_ASN1: P384, SHA1_FOR_LEGACY_USE_ONLY, Asn1;
        // Brainpool (RFC 5639): each curve with its SHA-2 (§3), then the
        // rest of the pairings OpenPGP allows, then the composites' ones.
        ECDSA_BRAINPOOLP256R1_SHA256_FIXED / ECDSA_BRAINPOOLP256R1_SHA256_FIXED_SIGNING:
            BrainpoolP256R1, SHA256, Fixed;
        ECDSA_BRAINPOOLP256R1_SHA256_ASN1 / ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING:
            BrainpoolP256R1, SHA256, Asn1;
        ECDSA_BRAINPOOLP384R1_SHA384_FIXED / ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING:
            BrainpoolP384R1, SHA384, Fixed;
        ECDSA_BRAINPOOLP384R1_SHA384_ASN1 / ECDSA_BRAINPOOLP384R1_SHA384_ASN1_SIGNING:
            BrainpoolP384R1, SHA384, Asn1;
        ECDSA_BRAINPOOLP512R1_SHA512_FIXED / ECDSA_BRAINPOOLP512R1_SHA512_FIXED_SIGNING:
            BrainpoolP512R1, SHA512, Fixed;
        ECDSA_BRAINPOOLP512R1_SHA512_ASN1 / ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING:
            BrainpoolP512R1, SHA512, Asn1;
        ECDSA_BRAINPOOLP256R1_SHA384_FIXED / ECDSA_BRAINPOOLP256R1_SHA384_FIXED_SIGNING:
            BrainpoolP256R1, SHA384, Fixed;
        ECDSA_BRAINPOOLP256R1_SHA512_FIXED / ECDSA_BRAINPOOLP256R1_SHA512_FIXED_SIGNING:
            BrainpoolP256R1, SHA512, Fixed;
        ECDSA_BRAINPOOLP256R1_SHA3_256_FIXED / ECDSA_BRAINPOOLP256R1_SHA3_256_FIXED_SIGNING:
            BrainpoolP256R1, SHA3_256, Fixed;
        ECDSA_BRAINPOOLP256R1_SHA3_512_FIXED / ECDSA_BRAINPOOLP256R1_SHA3_512_FIXED_SIGNING:
            BrainpoolP256R1, SHA3_512, Fixed;
        ECDSA_BRAINPOOLP384R1_SHA512_FIXED / ECDSA_BRAINPOOLP384R1_SHA512_FIXED_SIGNING:
            BrainpoolP384R1, SHA512, Fixed;
        ECDSA_BRAINPOOLP384R1_SHA3_512_FIXED / ECDSA_BRAINPOOLP384R1_SHA3_512_FIXED_SIGNING:
            BrainpoolP384R1, SHA3_512, Fixed;
        ECDSA_BRAINPOOLP512R1_SHA3_512_FIXED / ECDSA_BRAINPOOLP512R1_SHA3_512_FIXED_SIGNING:
            BrainpoolP512R1, SHA3_512, Fixed;
        ECDSA_BRAINPOOLP384R1_SHA256_FIXED: BrainpoolP384R1, SHA256, Fixed;
        ECDSA_BRAINPOOLP384R1_SHA3_256_FIXED: BrainpoolP384R1, SHA3_256, Fixed;
        ECDSA_BRAINPOOLP512R1_SHA256_FIXED: BrainpoolP512R1, SHA256, Fixed;
        ECDSA_BRAINPOOLP512R1_SHA384_FIXED: BrainpoolP512R1, SHA384, Fixed;
        ECDSA_BRAINPOOLP512R1_SHA3_256_FIXED: BrainpoolP512R1, SHA3_256, Fixed;
    }
}

#[cfg(test)]
mod tests {
    use super::ALL;
    use std::format;

    /// Each name spells out its row, so a copy-pasted row with one field
    /// left unchanged fails here.
    #[test]
    fn names_match_rows() {
        for (alg, signing) in ALL {
            let curve = format!("{:?}", alg.curve).to_uppercase();
            let digest = format!("{:?}", alg.digest);
            let digest = digest.trim_end_matches("_FOR_LEGACY_USE_ONLY");
            let format = format!("{:?}", alg.format).to_uppercase();
            let name = format!("ECDSA_{curve}_{digest}_{format}");
            assert_eq!(alg.name, name);
            for signing in *signing {
                assert_eq!(*signing, name.clone() + "_SIGNING");
            }
        }
    }
}
