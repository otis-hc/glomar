use glomar::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};

/// The default set's algorithms, then `$all` in `all` (certificates) and
/// `$scheme => [$alg]` in `mapping` (handshakes).
macro_rules! sig_algs {
    ($($all:ident),* ; $($scheme:expr => [$($alg:ident),+]),*) => {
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
                $($all,)*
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
                $(($scheme, &[$($alg),+]),)*
            ],
        }
    };
}

/// [`SUPPORTED_SIG_ALGS`]'s algorithms, then `$all` and `$map` as in
/// `sig_algs!`.
macro_rules! supported_sig_algs {
    ($($all:ident),* ; $($map:tt)*) => {
        sig_algs!(
            ECDSA_BRAINPOOLP512R1_SHA512,
            ECDSA_BRAINPOOLP384R1_SHA384,
            ECDSA_BRAINPOOLP256R1_SHA256,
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
            SLH_DSA_SHAKE_128S,
            SM2_SM3
            $(, $all)*;
            scheme::ECDSA_BRAINPOOLP512R1_SHA512 => [ECDSA_BRAINPOOLP512R1_SHA512],
            scheme::ECDSA_BRAINPOOLP384R1_SHA384 => [ECDSA_BRAINPOOLP384R1_SHA384],
            scheme::ECDSA_BRAINPOOLP256R1_SHA256 => [ECDSA_BRAINPOOLP256R1_SHA256],
            scheme::SLH_DSA_SHA2_256F => [SLH_DSA_SHA2_256F],
            scheme::SLH_DSA_SHAKE_256F => [SLH_DSA_SHAKE_256F],
            scheme::SLH_DSA_SHA2_256S => [SLH_DSA_SHA2_256S],
            scheme::SLH_DSA_SHAKE_256S => [SLH_DSA_SHAKE_256S],
            scheme::SLH_DSA_SHA2_192F => [SLH_DSA_SHA2_192F],
            scheme::SLH_DSA_SHAKE_192F => [SLH_DSA_SHAKE_192F],
            scheme::SLH_DSA_SHA2_192S => [SLH_DSA_SHA2_192S],
            scheme::SLH_DSA_SHAKE_192S => [SLH_DSA_SHAKE_192S],
            scheme::SLH_DSA_SHA2_128F => [SLH_DSA_SHA2_128F],
            scheme::SLH_DSA_SHAKE_128F => [SLH_DSA_SHAKE_128F],
            scheme::SLH_DSA_SHA2_128S => [SLH_DSA_SHA2_128S],
            scheme::SLH_DSA_SHAKE_128S => [SLH_DSA_SHAKE_128S],
            scheme::SM2SIG_SM3 => [SM2SIG_SM3],
            SignatureScheme::RSA_PKCS1_SHA1 => [RSA_PKCS1_SHA1],
            SignatureScheme::ECDSA_SHA1_Legacy => [ECDSA_P256_SHA1, ECDSA_P384_SHA1, ECDSA_P521_SHA1]
            $($map)*
        )
    };
}

/// The signature algorithms of [`crate::default_provider`].
///
/// ring's webpki set, plus Ed448, P-521, RSASSA-PSS keys and ML-DSA
/// (draft-ietf-tls-mldsa). Leaves out Brainpool, which IANA does not
/// recommend, and SLH-DSA, which only an individual draft defines.
pub static DEFAULT_SIG_ALGS: WebPkiSupportedAlgorithms = sig_algs!(;);

/// All signature algorithms, most preferred first.
///
/// [`DEFAULT_SIG_ALGS`], then ECDSA on the Brainpool curves (RFC 8734, so
/// TLS 1.3 only, and certificates), SLH-DSA (draft-reddy-tls-slhdsa), SM2
/// (RFC 8998, TLS 1.3 only, and certificates), and TLS 1.2's SHA-1
/// `rsa_pkcs1_sha1` and `ecdsa_sha1` for legacy peers.
///
/// RFC 9155 forbids the SHA-1 schemes. They verify handshake signatures
/// only: certificates signed with SHA-1 are still rejected.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = supported_sig_algs!(;);

/// For a server's client-certificate verifier only.
///
/// [`SUPPORTED_SIG_ALGS`], then RFC 9963's `rsa_pkcs1_sha256_legacy`,
/// `_sha384_legacy` and `_sha512_legacy`, for TLS 1.3 clients whose RSA
/// keys sign only PKCS #1 v1.5, as some smart cards and TPMs do.
///
/// Never give it to a client: RFC 9963 forbids clients from offering these
/// schemes, and a client's provider offers all of its own. glomar's keys
/// never sign with them, as any key it loads can sign RSASSA-PSS.
///
/// # Example
///
/// ```
/// use std::sync::Arc;
///
/// let provider = Arc::new(rustls::crypto::CryptoProvider {
///     signature_verification_algorithms: glomar_rustls::CLIENT_AUTH_SIG_ALGS,
///     ..glomar_rustls::default_provider()
/// });
/// let roots = Arc::new(rustls::RootCertStore::empty());
/// let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider);
/// ```
pub static CLIENT_AUTH_SIG_ALGS: WebPkiSupportedAlgorithms = supported_sig_algs!(
    RSA_PKCS1_SHA512_LEGACY,
    RSA_PKCS1_SHA384_LEGACY,
    RSA_PKCS1_SHA256_LEGACY;
    , scheme::RSA_PKCS1_SHA512_LEGACY => [RSA_PKCS1_SHA512_LEGACY],
    scheme::RSA_PKCS1_SHA384_LEGACY => [RSA_PKCS1_SHA384_LEGACY],
    scheme::RSA_PKCS1_SHA256_LEGACY => [RSA_PKCS1_SHA256_LEGACY]
);

/// IANA's TLS `SignatureScheme` codepoints that rustls has no name for.
pub(crate) mod scheme {
    use rustls::SignatureScheme;

    pub(crate) const RSA_PSS_PSS_SHA256: SignatureScheme = SignatureScheme::Unknown(0x0809);
    pub(crate) const RSA_PSS_PSS_SHA384: SignatureScheme = SignatureScheme::Unknown(0x080a);
    pub(crate) const RSA_PSS_PSS_SHA512: SignatureScheme = SignatureScheme::Unknown(0x080b);
    pub(crate) const ECDSA_BRAINPOOLP256R1_SHA256: SignatureScheme =
        SignatureScheme::Unknown(0x081a);
    pub(crate) const ECDSA_BRAINPOOLP384R1_SHA384: SignatureScheme =
        SignatureScheme::Unknown(0x081b);
    pub(crate) const ECDSA_BRAINPOOLP512R1_SHA512: SignatureScheme =
        SignatureScheme::Unknown(0x081c);
    pub(crate) const RSA_PKCS1_SHA256_LEGACY: SignatureScheme = SignatureScheme::Unknown(0x0420);
    pub(crate) const RSA_PKCS1_SHA384_LEGACY: SignatureScheme = SignatureScheme::Unknown(0x0520);
    pub(crate) const RSA_PKCS1_SHA512_LEGACY: SignatureScheme = SignatureScheme::Unknown(0x0620);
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
    pub(crate) const SM2SIG_SM3: SignatureScheme = SignatureScheme::Unknown(0x0708);
}

/// RFC 8998 section 3.2.1's SM2 identifier for TLS 1.3 handshake
/// signatures; certificates use [`glomar::signature::SM2_DEFAULT_ID`].
pub(crate) const SM2_TLS13_ID: &[u8] = b"TLSv1.3+GM+Cipher+Suite";

/// `sm2sig_sm3` in `CertificateVerify`, hashing with [`SM2_TLS13_ID`].
#[derive(Debug)]
struct Sm2Tls13;

impl SignatureVerificationAlgorithm for Sm2Tls13 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let digest = signature::sm2_digest(public_key, SM2_TLS13_ID, message)
            .map_err(|_| InvalidSignature)?;
        UnparsedPublicKey::new(&signature::SM2_SM3_ASN1, public_key)
            .verify_digest(&digest, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::SM2
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        SM2_WITH_SM3
    }
}

static SM2SIG_SM3: &dyn SignatureVerificationAlgorithm = &Sm2Tls13;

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
algorithm!(
    ECDSA_BRAINPOOLP256R1_SHA256,
    alg_id::ECDSA_BRAINPOOLP256R1,
    alg_id::ECDSA_SHA256,
    ECDSA_BRAINPOOLP256R1_SHA256_ASN1
);
algorithm!(
    ECDSA_BRAINPOOLP384R1_SHA384,
    alg_id::ECDSA_BRAINPOOLP384R1,
    alg_id::ECDSA_SHA384,
    ECDSA_BRAINPOOLP384R1_SHA384_ASN1
);
algorithm!(
    ECDSA_BRAINPOOLP512R1_SHA512,
    alg_id::ECDSA_BRAINPOOLP512R1,
    alg_id::ECDSA_SHA512,
    ECDSA_BRAINPOOLP512R1_SHA512_ASN1
);
// Certificates: GM/T 0015's SM2 with the default identifier.
algorithm!(SM2_SM3, alg_id::SM2, SM2_WITH_SM3, SM2_SM3_ASN1);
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

algorithm!(
    RSA_PKCS1_SHA256_LEGACY,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA256,
    RSA_PKCS1_2048_8192_SHA256
);
algorithm!(
    RSA_PKCS1_SHA384_LEGACY,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA384,
    RSA_PKCS1_2048_8192_SHA384
);
algorithm!(
    RSA_PKCS1_SHA512_LEGACY,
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

// TLS 1.2's SHA-1 schemes (RFC 9155 forbids them), for handshakes only.
algorithm!(
    RSA_PKCS1_SHA1,
    alg_id::RSA_ENCRYPTION,
    SHA1_WITH_RSA,
    RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
);
algorithm!(
    ECDSA_P256_SHA1,
    alg_id::ECDSA_P256,
    ECDSA_WITH_SHA1,
    ECDSA_P256_SHA1_ASN1
);
algorithm!(
    ECDSA_P384_SHA1,
    alg_id::ECDSA_P384,
    ECDSA_WITH_SHA1,
    ECDSA_P384_SHA1_ASN1
);
algorithm!(
    ECDSA_P521_SHA1,
    alg_id::ECDSA_P521,
    ECDSA_WITH_SHA1,
    ECDSA_P521_SHA1_ASN1
);

// sha1WithRSAEncryption, 1.2.840.113549.1.1.5, with NULL parameters; and
// ecdsa-with-SHA1, 1.2.840.10045.4.1.
const SHA1_WITH_RSA: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00");
const ECDSA_WITH_SHA1: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x07\x2a\x86\x48\xce\x3d\x04\x01");

// SM2-with-SM3, 1.2.156.10197.1.501 (GM/T 0006-2012), without parameters.
const SM2_WITH_SM3: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(b"\x06\x08\x2a\x81\x1c\xcf\x55\x01\x83\x75");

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
/// 2.16.840.1.101.3.4.3.{20..31} (RFC 9909 section 3), without parameters;
/// and Brainpool keys': id-ecPublicKey with the curve 1.3.36.3.3.2.8.1.1.{7,
/// 11,13} (RFC 5639 section 4.1).
pub(crate) mod alg_id {
    use rustls::pki_types::AlgorithmIdentifier;
    pub(crate) use rustls::pki_types::alg_id::*;

    macro_rules! brainpool {
        ($($name:ident = $arc:literal;)+) => {$(
            pub(crate) const $name: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x09, 0x2b, 0x24,
                0x03, 0x03, 0x02, 0x08, 0x01, 0x01, $arc,
            ]);
        )+};
    }

    brainpool! {
        ECDSA_BRAINPOOLP256R1 = 7;
        ECDSA_BRAINPOOLP384R1 = 11;
        ECDSA_BRAINPOOLP512R1 = 13;
    }

    /// id-ecPublicKey with SM2's curve, 1.2.156.10197.1.301, as GM/T 0010
    /// and OpenSSL write SM2 keys.
    pub(crate) const SM2: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf,
        0x55, 0x01, 0x82, 0x2d,
    ]);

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

#[cfg(test)]
mod tests {
    use glomar::rand::SystemRandom;
    use glomar::signature::{self, EcdsaKeyPair};
    use rustls::pki_types::PrivateKeyDer;

    use super::{SM2_SM3, SM2SIG_SM3, scheme};

    /// Our `sm2sig_sm3` signer and verifier use RFC 8998's identifier, the
    /// certificate verifier GM/T 0009's, and neither accepts the other's.
    #[test]
    fn sm2_identifiers_stay_apart() -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let alg = &signature::SM2_SM3_ASN1_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng)?;
        let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng)?;
        let public_key = signature::KeyPair::public_key(&pair).as_ref();
        let message: [u8; 64] = rand::random();

        let certificate = pair.sign(&rng, &message)?;
        let der = PrivateKeyDer::Pkcs8(pkcs8.as_ref().to_vec().into());
        let handshake = crate::sign::any_supported_type(&der)?
            .choose_scheme(&[scheme::SM2SIG_SM3])
            .ok_or("no sm2sig_sm3")?
            .sign(&message)?;

        let verify = |alg: &dyn rustls::pki_types::SignatureVerificationAlgorithm, sig: &[u8]| {
            alg.verify_signature(public_key, &message, sig).is_ok()
        };
        assert!(verify(SM2_SM3, certificate.as_ref()));
        assert!(verify(SM2SIG_SM3, &handshake));
        assert!(!verify(SM2_SM3, &handshake));
        assert!(!verify(SM2SIG_SM3, certificate.as_ref()));
        Ok(())
    }
}
