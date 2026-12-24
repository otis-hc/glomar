//! OpenPGP's ElGamal encryption (RFC 4880 §5.1, §13.1). Decrypts with keys
//! of 1024 bits or more and encrypts only to 2048 bits or more; no keys are
//! generated (RFC 9580 §12.6).
//!
//! # Security
//!
//! **Legacy.** RFC 9580 §12.6 deprecates ElGamal: decrypt old messages, but
//! encrypt to it only for software that can read nothing else. Bad PKCS#1
//! padding is rejected implicitly, so the session key checksum fails
//! instead.

use std::io::Write;

use glomar::elgamal::{PrivateKey, PublicKey};

use crate::secret::Secret;

use crate::crypto::Decryptor;
use crate::errors::{Error, Result};
use crate::ser::Serialize;
use crate::types::{ElgamalPublicParams, Mpi, PkeskBytes};

/// An ElGamal secret key `x`, with its public key.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    x: Secret<Vec<u8>>,
    public: ElgamalPublicParams,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("elgamal::SecretKey(***)")
    }
}

fn key_err(e: impl std::fmt::Display) -> Error {
    format_err!("ElGamal key: {e}")
}

fn public_key(public: &ElgamalPublicParams) -> Result<PublicKey> {
    PublicKey::from_components(
        public.p.as_bytes(),
        public.g.as_bytes(),
        public.y.as_bytes(),
    )
    .map_err(key_err)
}

impl zeroize::Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.x.zeroize();
    }
}

// `x` is `Zeroizing`.
impl zeroize::ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    pub(crate) fn try_from_mpi(public: &ElgamalPublicParams, x: &Mpi) -> Self {
        Self {
            x: Secret::new(x.as_bytes().to_vec()),
            public: public.clone(),
        }
    }

    /// `x`, big-endian.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.x
    }
}

impl From<&SecretKey> for ElgamalPublicParams {
    fn from(key: &SecretKey) -> Self {
        key.public.clone()
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Mpi::from_slice(&self.x).to_writer(w)
    }

    fn write_len(&self) -> usize {
        Mpi::from_slice(&self.x).write_len()
    }
}

impl Decryptor for SecretKey {
    /// The PKESK's `g^k` and `m y^k`.
    type EncryptionFields<'a> = (&'a Mpi, &'a Mpi);

    fn decrypt(&self, (c1, c2): (&Mpi, &Mpi)) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let p = &self.public;
        let key =
            PrivateKey::from_components(p.p.as_bytes(), p.g.as_bytes(), p.y.as_bytes(), &self.x)
                .map_err(key_err)?;
        let mut out = zeroize::Zeroizing::new(vec![0; key.public_key().key_size_bytes()]);
        let len = key
            .decrypt(c1.as_bytes(), c2.as_bytes(), &mut out)
            .map_err(|_| format_err!("invalid ElGamal ciphertext"))?
            .len();
        out.truncate(len);
        Ok(out)
    }
}

/// Encrypts `plaintext` (the encoded session key) to `params`, of 2048
/// bits or more. The randomness comes from glomar's generator, not `rng`.
///
/// # Errors
///
/// For an invalid or too short key, or a too long plaintext.
pub fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
    _rng: R,
    params: &ElgamalPublicParams,
    plaintext: &[u8],
) -> Result<PkeskBytes> {
    super::require_legacy("ElGamal encryption")?;
    ensure!(
        params.encrypt_only,
        "refusing to encrypt to a sign-and-encrypt ElGamal key"
    );
    let key = public_key(params)?;
    let (mut c1, mut c2) = (vec![0; key.key_size_bytes()], vec![0; key.key_size_bytes()]);
    key.encrypt(plaintext, &mut c1, &mut c2)
        .map_err(|_| format_err!("ElGamal encryption needs a key of 2048 bits or more"))?;
    Ok(PkeskBytes::Elgamal {
        first: Mpi::from_slice(&c1),
        second: Mpi::from_slice(&c2),
    })
}
