//! Public-key algorithms (RFC 9580 §9.1, RFC 9980 §2,
//! draft-ietf-openpgp-nist-bp-comp-05 §3).

/// A public-key algorithm.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
#[non_exhaustive]
pub enum PublicKeyAlgorithm {
    /// RSA, encrypt or sign: 1.
    RSA,
    /// RSA, encrypt only (deprecated): 2.
    RSAEncrypt,
    /// RSA, sign only (deprecated): 3.
    RSASign,
    /// LibrePGP's ML-KEM with ECDH (draft-koch-librepgp-05 §14.1): 8.
    Kyber,
    /// ElGamal, encrypt only (deprecated): 16.
    ElgamalEncrypt,
    /// DSA (deprecated): 17.
    DSA,
    /// ECDH (RFC 9580 §5.5.5.6): 18.
    ECDH,
    /// ECDSA: 19.
    ECDSA,
    /// ElGamal, encrypt or sign (reserved): 20. Decrypts only.
    Elgamal,
    /// Diffie-Hellman (reserved): 21.
    DiffieHellman,
    /// EdDSA in the legacy encoding: 22.
    EdDSALegacy,
    /// X25519: 25.
    X25519,
    /// X448: 26.
    X448,
    /// Ed25519: 27.
    Ed25519,
    /// Ed448: 28.
    Ed448,
    /// ML-DSA-65 with Ed25519 (RFC 9980): 30.
    MlDsa65Ed25519,
    /// ML-DSA-87 with Ed448 (RFC 9980): 31.
    MlDsa87Ed448,
    /// SLH-DSA-SHAKE-128s (RFC 9980): 32.
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f (RFC 9980): 33.
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-256s (RFC 9980): 34.
    SlhDsaShake256s,
    /// ML-KEM-768 with X25519 (RFC 9980): 35.
    MlKem768X25519,
    /// ML-KEM-1024 with X448 (RFC 9980): 36.
    MlKem1024X448,
    /// ML-KEM-768 with ECDH on P-384 (draft-ietf-openpgp-nist-bp-comp-05): 37.
    MlKem768P384,
    /// ML-KEM-1024 with ECDH on P-521 (draft-ietf-openpgp-nist-bp-comp-05): 38.
    MlKem1024P521,
    /// ML-KEM-768 with ECDH on brainpoolP384r1
    /// (draft-ietf-openpgp-nist-bp-comp-05): 39.
    MlKem768BrainpoolP384,
    /// ML-KEM-1024 with ECDH on brainpoolP512r1
    /// (draft-ietf-openpgp-nist-bp-comp-05): 40.
    MlKem1024BrainpoolP512,
    /// ML-DSA-65 with ECDSA on P-384 (draft-ietf-openpgp-nist-bp-comp-05): 41.
    MlDsa65P384,
    /// ML-DSA-87 with ECDSA on P-521 (draft-ietf-openpgp-nist-bp-comp-05): 42.
    MlDsa87P521,
    /// ML-DSA-65 with ECDSA on brainpoolP384r1
    /// (draft-ietf-openpgp-nist-bp-comp-05): 43.
    MlDsa65BrainpoolP384,
    /// ML-DSA-87 with ECDSA on brainpoolP512r1
    /// (draft-ietf-openpgp-nist-bp-comp-05): 44.
    MlDsa87BrainpoolP512,
    /// Private 100.
    Private100,
    /// Private 101.
    Private101,
    /// Private 102.
    Private102,
    /// Private 103.
    Private103,
    /// Private 104.
    Private104,
    /// Private 105.
    Private105,
    /// Private 106.
    Private106,
    /// Private 107.
    Private107,
    /// Private 108.
    Private108,
    /// Private 109.
    Private109,
    /// Private 110.
    Private110,
    /// Any other algorithm.
    Unknown(u8),
}

macro_rules! codes {
    ($($variant:ident = $value:literal,)+) => {
        impl From<u8> for PublicKeyAlgorithm {
            fn from(value: u8) -> Self {
                match value {
                    $($value => Self::$variant,)+
                    other => Self::Unknown(other),
                }
            }
        }

        impl From<PublicKeyAlgorithm> for u8 {
            fn from(alg: PublicKeyAlgorithm) -> Self {
                match alg {
                    $(PublicKeyAlgorithm::$variant => $value,)+
                    PublicKeyAlgorithm::Unknown(other) => other,
                }
            }
        }
    };
}

codes! {
    RSA = 1,
    RSAEncrypt = 2,
    RSASign = 3,
    Kyber = 8,
    ElgamalEncrypt = 16,
    DSA = 17,
    ECDH = 18,
    ECDSA = 19,
    Elgamal = 20,
    DiffieHellman = 21,
    EdDSALegacy = 22,
    X25519 = 25,
    X448 = 26,
    Ed25519 = 27,
    Ed448 = 28,
    MlDsa65Ed25519 = 30,
    MlDsa87Ed448 = 31,
    SlhDsaShake128s = 32,
    SlhDsaShake128f = 33,
    SlhDsaShake256s = 34,
    MlKem768X25519 = 35,
    MlKem1024X448 = 36,
    MlKem768P384 = 37,
    MlKem1024P521 = 38,
    MlKem768BrainpoolP384 = 39,
    MlKem1024BrainpoolP512 = 40,
    MlDsa65P384 = 41,
    MlDsa87P521 = 42,
    MlDsa65BrainpoolP384 = 43,
    MlDsa87BrainpoolP512 = 44,
    Private100 = 100,
    Private101 = 101,
    Private102 = 102,
    Private103 = 103,
    Private104 = 104,
    Private105 = 105,
    Private106 = 106,
    Private107 = 107,
    Private108 = 108,
    Private109 = 109,
    Private110 = 110,
}

impl PublicKeyAlgorithm {
    /// Whether the algorithm can sign.
    #[must_use]
    pub const fn can_sign(self) -> bool {
        matches!(
            self,
            Self::RSA
                | Self::RSASign
                | Self::DSA
                | Self::ECDSA
                | Self::EdDSALegacy
                | Self::Ed25519
                | Self::Ed448
                | Self::MlDsa65Ed25519
                | Self::MlDsa87Ed448
                | Self::SlhDsaShake128s
                | Self::SlhDsaShake128f
                | Self::SlhDsaShake256s
                | Self::MlDsa65P384
                | Self::MlDsa87P521
                | Self::MlDsa65BrainpoolP384
                | Self::MlDsa87BrainpoolP512
        )
    }

    /// Whether the algorithm can encrypt.
    #[must_use]
    pub const fn can_encrypt(self) -> bool {
        matches!(
            self,
            Self::RSA
                | Self::RSAEncrypt
                | Self::Kyber
                | Self::ElgamalEncrypt
                | Self::Elgamal
                | Self::ECDH
                | Self::X25519
                | Self::X448
                | Self::MlKem768X25519
                | Self::MlKem1024X448
                | Self::MlKem768P384
                | Self::MlKem1024P521
                | Self::MlKem768BrainpoolP384
                | Self::MlKem1024BrainpoolP512
        )
    }

    /// Whether the algorithm is post-quantum.
    #[must_use]
    pub const fn is_pqc(&self) -> bool {
        matches!(
            self,
            Self::MlDsa65Ed25519
                | Self::MlDsa87Ed448
                | Self::SlhDsaShake128s
                | Self::SlhDsaShake128f
                | Self::SlhDsaShake256s
                | Self::Kyber
                | Self::MlKem768X25519
                | Self::MlKem1024X448
                | Self::MlKem768P384
                | Self::MlKem1024P521
                | Self::MlKem768BrainpoolP384
                | Self::MlKem1024BrainpoolP512
                | Self::MlDsa65P384
                | Self::MlDsa87P521
                | Self::MlDsa65BrainpoolP384
                | Self::MlDsa87BrainpoolP512
        )
    }
}
