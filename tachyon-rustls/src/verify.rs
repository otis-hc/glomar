use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use tachyon_crypto::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

/// Both sets list the same algorithms, then `$extra`, each verifying its
/// own scheme.
macro_rules! sig_algs {
    ($($extra:ident),*) => {
        WebPkiSupportedAlgorithms {
            all: &[
                ECDSA_P256_SHA256,
                ECDSA_P256_SHA384,
                ECDSA_P256_SHA512,
                ECDSA_P384_SHA256,
                ECDSA_P384_SHA384,
                ECDSA_P384_SHA512,
                ECDSA_P521_SHA256,
                ECDSA_P521_SHA384,
                ECDSA_P521_SHA512,
                ED25519,
                ED448,
                RSA_PSS_SHA256,
                RSA_PSS_SHA384,
                RSA_PSS_SHA512,
                RSA_PSS_PSS_SHA256,
                RSA_PSS_PSS_SHA384,
                RSA_PSS_PSS_SHA512,
                RSA_PKCS1_SHA256,
                RSA_PKCS1_SHA384,
                RSA_PKCS1_SHA512,
                RSA_PKCS1_SHA256_ABSENT_PARAMS,
                RSA_PKCS1_SHA384_ABSENT_PARAMS,
                RSA_PKCS1_SHA512_ABSENT_PARAMS,
                ML_DSA_44,
                ML_DSA_65,
                ML_DSA_87,
                $($extra,)*
            ],
            // TLS 1.3 binds the curve to the scheme and rustls then takes only the
            // first entry; the rest serve TLS 1.2, where the curve is free.
            mapping: &[
                (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
                (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
                (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
                (
                    SignatureScheme::ECDSA_NISTP521_SHA512,
                    &[ECDSA_P521_SHA512, ECDSA_P384_SHA512, ECDSA_P256_SHA512],
                ),
                (
                    SignatureScheme::ECDSA_NISTP384_SHA384,
                    &[ECDSA_P384_SHA384, ECDSA_P256_SHA384, ECDSA_P521_SHA384],
                ),
                (
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    &[ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256],
                ),
                (SignatureScheme::ED448, &[ED448]),
                (SignatureScheme::ED25519, &[ED25519]),
                (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_SHA512]),
                (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_SHA384]),
                (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_SHA256]),
                (scheme::RSA_PSS_PSS_SHA512, &[RSA_PSS_PSS_SHA512]),
                (scheme::RSA_PSS_PSS_SHA384, &[RSA_PSS_PSS_SHA384]),
                (scheme::RSA_PSS_PSS_SHA256, &[RSA_PSS_PSS_SHA256]),
                (SignatureScheme::RSA_PKCS1_SHA512, &[RSA_PKCS1_SHA512]),
                (SignatureScheme::RSA_PKCS1_SHA384, &[RSA_PKCS1_SHA384]),
                (SignatureScheme::RSA_PKCS1_SHA256, &[RSA_PKCS1_SHA256]),
                $((scheme::$extra, &[$extra]),)*
            ],
        }
    };
}

/// The signature algorithms of [`crate::default_provider`].
///
/// ring's webpki set, plus Ed448, P-521, RSASSA-PSS keys and ML-DSA
/// (draft-ietf-tls-mldsa). Leaves out SLH-DSA, which only an individual
/// draft defines.
pub static DEFAULT_SIG_ALGS: WebPkiSupportedAlgorithms = sig_algs!();

/// All signature algorithms: [`DEFAULT_SIG_ALGS`], then SLH-DSA
/// (draft-reddy-tls-slhdsa), most preferred first.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = sig_algs!(
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_256F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHAKE_128S
);

/// IANA's TLS `SignatureScheme` codepoints that rustls has no name for.
pub(crate) mod scheme {
    use rustls::SignatureScheme;

    pub(crate) const RSA_PSS_PSS_SHA256: SignatureScheme = SignatureScheme::Unknown(0x0809);
    pub(crate) const RSA_PSS_PSS_SHA384: SignatureScheme = SignatureScheme::Unknown(0x080a);
    pub(crate) const RSA_PSS_PSS_SHA512: SignatureScheme = SignatureScheme::Unknown(0x080b);
    pub(crate) const SLH_DSA_SHA2_128S: SignatureScheme = SignatureScheme::Unknown(0x0911);
    pub(crate) const SLH_DSA_SHA2_128F: SignatureScheme = SignatureScheme::Unknown(0x0912);
    pub(crate) const SLH_DSA_SHA2_192S: SignatureScheme = SignatureScheme::Unknown(0x0913);
    pub(crate) const SLH_DSA_SHA2_192F: SignatureScheme = SignatureScheme::Unknown(0x0914);
    pub(crate) const SLH_DSA_SHA2_256S: SignatureScheme = SignatureScheme::Unknown(0x0915);
    pub(crate) const SLH_DSA_SHA2_256F: SignatureScheme = SignatureScheme::Unknown(0x0916);
    pub(crate) const SLH_DSA_SHAKE_128S: SignatureScheme = SignatureScheme::Unknown(0x0917);
    pub(crate) const SLH_DSA_SHAKE_128F: SignatureScheme = SignatureScheme::Unknown(0x0918);
    pub(crate) const SLH_DSA_SHAKE_192S: SignatureScheme = SignatureScheme::Unknown(0x0919);
    pub(crate) const SLH_DSA_SHAKE_192F: SignatureScheme = SignatureScheme::Unknown(0x091a);
    pub(crate) const SLH_DSA_SHAKE_256S: SignatureScheme = SignatureScheme::Unknown(0x091b);
    pub(crate) const SLH_DSA_SHAKE_256F: SignatureScheme = SignatureScheme::Unknown(0x091c);
}

#[derive(Debug)]
struct Algorithm {
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
    verification_alg: &'static dyn VerificationAlgorithm,
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        UnparsedPublicKey::new(self.verification_alg, public_key)
            .verify(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }
}

macro_rules! algorithm {
    ($name:ident, $public_key:expr, $signature:expr, $verify:ident) => {
        static $name: &dyn SignatureVerificationAlgorithm = &Algorithm {
            public_key_alg_id: $public_key,
            signature_alg_id: $signature,
            verification_alg: &signature::$verify,
        };
    };
}

algorithm!(
    ECDSA_P256_SHA256,
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA256,
    ECDSA_P256_SHA256_ASN1
);
algorithm!(
    ECDSA_P256_SHA384,
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA384,
    ECDSA_P256_SHA384_ASN1
);
algorithm!(
    ECDSA_P384_SHA256,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA256,
    ECDSA_P384_SHA256_ASN1
);
algorithm!(
    ECDSA_P384_SHA384,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA384,
    ECDSA_P384_SHA384_ASN1
);
algorithm!(
    ECDSA_P256_SHA512,
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA512,
    ECDSA_P256_SHA512_ASN1
);
algorithm!(
    ECDSA_P384_SHA512,
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA512,
    ECDSA_P384_SHA512_ASN1
);
algorithm!(
    ECDSA_P521_SHA256,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA256,
    ECDSA_P521_SHA256_ASN1
);
algorithm!(
    ECDSA_P521_SHA384,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA384,
    ECDSA_P521_SHA384_ASN1
);
algorithm!(
    ECDSA_P521_SHA512,
    alg_id::ECDSA_P521,
    alg_id::ECDSA_SHA512,
    ECDSA_P521_SHA512_ASN1
);
algorithm!(ED25519, alg_id::ED25519, alg_id::ED25519, ED25519);
algorithm!(ED448, alg_id::ED448, alg_id::ED448, ED448);
algorithm!(
    RSA_PSS_SHA256,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA256,
    RSA_PSS_2048_8192_SHA256
);
algorithm!(
    RSA_PSS_SHA384,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA384,
    RSA_PSS_2048_8192_SHA384
);
algorithm!(
    RSA_PSS_SHA512,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA512,
    RSA_PSS_2048_8192_SHA512
);
// RFC 8446's rsa_pss_pss_*: the key is id-RSASSA-PSS. Only keys without
// parameters match, as the signature's hash may then be any (RFC 4055 section 3.1).
algorithm!(
    RSA_PSS_PSS_SHA256,
    RSASSA_PSS,
    alg_id::RSA_PSS_SHA256,
    RSA_PSS_2048_8192_SHA256
);
algorithm!(
    RSA_PSS_PSS_SHA384,
    RSASSA_PSS,
    alg_id::RSA_PSS_SHA384,
    RSA_PSS_2048_8192_SHA384
);
algorithm!(
    RSA_PSS_PSS_SHA512,
    RSASSA_PSS,
    alg_id::RSA_PSS_SHA512,
    RSA_PSS_2048_8192_SHA512
);
algorithm!(
    RSA_PKCS1_SHA256,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA256,
    RSA_PKCS1_2048_8192_SHA256
);
algorithm!(
    RSA_PKCS1_SHA384,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA384,
    RSA_PKCS1_2048_8192_SHA384
);
algorithm!(
    RSA_PKCS1_SHA512,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA512,
    RSA_PKCS1_2048_8192_SHA512
);

// RFC 4055 section 5: the NULL parameters MUST be present, but implementations
// MUST also accept them absent.
algorithm!(
    RSA_PKCS1_SHA256_ABSENT_PARAMS,
    alg_id::RSA_ENCRYPTION,
    ABSENT_PARAMS_SHA256,
    RSA_PKCS1_2048_8192_SHA256
);
algorithm!(
    RSA_PKCS1_SHA384_ABSENT_PARAMS,
    alg_id::RSA_ENCRYPTION,
    ABSENT_PARAMS_SHA384,
    RSA_PKCS1_2048_8192_SHA384
);
algorithm!(
    RSA_PKCS1_SHA512_ABSENT_PARAMS,
    alg_id::RSA_ENCRYPTION,
    ABSENT_PARAMS_SHA512,
    RSA_PKCS1_2048_8192_SHA512
);

// The OIDs sha{256,384,512}WithRSAEncryption, 1.2.840.113549.1.1.{11,12,13}.
const ABSENT_PARAMS_SHA256: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b");
const ABSENT_PARAMS_SHA384: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c");
const ABSENT_PARAMS_SHA512: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d");

// id-RSASSA-PSS, 1.2.840.113549.1.1.10, without parameters.
const RSASSA_PSS: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a");

// The key and signature share an algorithm identifier (RFC 9881, RFC 9909).
macro_rules! pq {
    ($($name:ident),+) => {$(
        algorithm!($name, alg_id::$name, alg_id::$name, $name);
    )+};
}

pq!(
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_128F,
    SLH_DSA_SHA2_192S,
    SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHA2_256F,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_192S,
    SLH_DSA_SHAKE_192F,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_SHAKE_256F
);

/// `pki_types`' identifiers, plus SLH-DSA's: the OIDs
/// 2.16.840.1.101.3.4.3.{20..31} (RFC 9909 section 3), without parameters.
pub(crate) mod alg_id {
    use rustls::pki_types::AlgorithmIdentifier;
    pub(crate) use rustls::pki_types::alg_id::*;

    macro_rules! slh_dsa {
        ($($name:ident = $arc:literal;)+) => {$(
            pub(crate) const $name: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(
                &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, $arc],
            );
        )+};
    }

    slh_dsa! {
        SLH_DSA_SHA2_128S = 20;
        SLH_DSA_SHA2_128F = 21;
        SLH_DSA_SHA2_192S = 22;
        SLH_DSA_SHA2_192F = 23;
        SLH_DSA_SHA2_256S = 24;
        SLH_DSA_SHA2_256F = 25;
        SLH_DSA_SHAKE_128S = 26;
        SLH_DSA_SHAKE_128F = 27;
        SLH_DSA_SHAKE_192S = 28;
        SLH_DSA_SHAKE_192F = 29;
        SLH_DSA_SHAKE_256S = 30;
        SLH_DSA_SHAKE_256F = 31;
    }
}
