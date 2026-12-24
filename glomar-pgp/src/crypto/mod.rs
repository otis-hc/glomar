//! The cryptographic algorithms, all of them glomar's.

// rPGP's `Decryptor` returns the zeroize crate's `Zeroizing`.
use zeroize::Zeroizing;

use crate::crypto::hash::HashAlgorithm;
use crate::errors::Result;
use crate::types::SignatureBytes;

pub mod aead;
pub mod aes_kw;
pub mod checksum;
pub(crate) mod der;
pub mod dsa;
pub(crate) mod ec;
pub mod ecc_curve;
pub mod ecdh;
pub mod ecdsa;
pub mod ed25519;
pub mod ed448;
pub mod eddsa_legacy;
pub mod elgamal;
pub mod hash;
pub(crate) mod kem;
pub mod kyber;
pub mod ml_dsa65_brainpool_p384;
pub mod ml_dsa65_ed25519;
pub mod ml_dsa65_p384;
pub mod ml_dsa87_brainpool_p512;
pub mod ml_dsa87_ed448;
pub mod ml_dsa87_p521;
pub mod ml_kem1024_brainpool_p512;
pub mod ml_kem1024_p521;
pub mod ml_kem1024_x448;
pub mod ml_kem768_brainpool_p384;
pub mod ml_kem768_p384;
pub mod ml_kem768_x25519;
pub(crate) mod pq_sig;
pub mod public_key;
pub mod rsa;
pub mod slh_dsa_shake128f;
pub mod slh_dsa_shake128s;
pub mod slh_dsa_shake256s;
pub mod sym;
pub mod x25519;
pub mod x448;

pub(crate) fn require_legacy(operation: &str) -> Result<()> {
    if cfg!(feature = "legacy") {
        Ok(())
    } else {
        Err(unsupported_err!("{operation} requires the legacy feature"))
    }
}

/// A secret key that signs digests.
pub trait Signer {
    /// Signs `digest`, the `hash` digest of the signed data and trailer.
    ///
    /// # Errors
    ///
    /// If the key cannot sign with `hash`.
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes>;
}

/// A secret key that decrypts session keys.
pub trait Decryptor {
    /// The algorithm's PKESK fields.
    type EncryptionFields<'a>;

    /// The decrypted session key encoding.
    ///
    /// # Errors
    ///
    /// If decryption fails.
    fn decrypt(&self, data: Self::EncryptionFields<'_>) -> Result<Zeroizing<Vec<u8>>>;
}
