//! X448 (RFC 9580 §5.1.7): HKDF and AES key wrap, no checksum or padding.

use std::io::Write;

use glomar::zeroize::Zeroizing;

use crate::secret::Secret;

use crate::crypto::Decryptor;
use crate::crypto::aes_kw;
use crate::crypto::ec::Montgomery;
use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::X448PublicParams;

/// The length of a key, public or secret.
pub const KEY_LEN: usize = 56;

/// A X448 secret key, in its native encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    secret: Secret<[u8; KEY_LEN]>,
    public: [u8; KEY_LEN],
}

impl zeroize::Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.secret.zeroize();
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("x448::SecretKey(***)")
    }
}

impl SecretKey {
    /// A fresh key from `rng`.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(mut rng: R) -> Self {
        loop {
            let secret = Montgomery::X448.generate(&mut rng);
            // Every octet string is a key; the loop only satisfies the types.
            if let Ok(key) = <[u8; KEY_LEN]>::try_from(secret.as_slice())
                .map_err(|_| format_err!("X448 secret"))
                .and_then(Self::try_from_bytes)
            {
                return key;
            }
        }
    }

    /// The key `bytes`.
    ///
    /// # Errors
    ///
    /// Never in practice: every octet string is a key.
    pub fn try_from_bytes(bytes: [u8; KEY_LEN]) -> Result<Self> {
        let secret = Zeroizing::new(bytes);
        let public = Montgomery::X448
            .public(secret.as_slice())?
            .try_into()
            .map_err(|_| format_err!("X448 public key"))?;
        Ok(Self {
            secret: secret.into(),
            public,
        })
    }

    /// The secret.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.secret
    }

    pub(crate) fn agree(&self, public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Montgomery::X448.agree(self.secret.as_slice(), public)
    }
}

impl From<&SecretKey> for X448PublicParams {
    fn from(key: &SecretKey) -> Self {
        Self { key: key.public }
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(w.write_all(self.secret.as_slice())?)
    }

    fn write_len(&self) -> usize {
        KEY_LEN
    }
}

/// The PKESK fields of an encryption.
#[derive(Debug)]
pub struct EncryptionFields<'a> {
    /// The ephemeral public key.
    pub ephemeral_public_point: [u8; KEY_LEN],
    /// The recipient's public key.
    pub recipient_public: [u8; KEY_LEN],
    /// The wrapped session key.
    pub encrypted_session_key: &'a [u8],
}

impl Decryptor for SecretKey {
    type EncryptionFields<'a> = EncryptionFields<'a>;

    fn decrypt(&self, data: EncryptionFields<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let shared = self.agree(&data.ephemeral_public_point)?;
        let shared: [u8; KEY_LEN] = shared
            .as_slice()
            .try_into()
            .map_err(|_| format_err!("X448 shared secret"))?;
        derive_session_key(
            data.ephemeral_public_point,
            &data.recipient_public,
            shared,
            data.encrypted_session_key,
        )
    }
}

/// The key-encryption key: HKDF over ephemeral, recipient and shared
/// secret, with no salt.
///
/// # Errors
///
/// If HKDF fails.
pub fn hkdf(
    ephemeral: &[u8; KEY_LEN],
    recipient_public: &[u8; KEY_LEN],
    shared_secret: &[u8; KEY_LEN],
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let ikm = Zeroizing::new([ephemeral.as_slice(), recipient_public, shared_secret].concat());
    let mut kek = zeroize::Zeroizing::new([0; 32]);
    crate::crypto::kem::hkdf(
        glomar::hkdf::HKDF_SHA512,
        &ikm,
        b"OpenPGP X448",
        kek.as_mut(),
    )?;
    Ok(kek)
}

/// Unwraps the session key.
///
/// # Errors
///
/// If the key does not unwrap.
pub fn derive_session_key(
    ephemeral: [u8; KEY_LEN],
    recipient_public: &[u8; KEY_LEN],
    mut shared_secret: [u8; KEY_LEN],
    encrypted_session_key: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let kek = hkdf(&ephemeral, recipient_public, &shared_secret);
    glomar::zeroize::Zeroize::zeroize(&mut shared_secret);
    Ok(aes_kw::unwrap(kek?.as_slice(), encrypted_session_key)?)
}

/// Wraps `session_key` to `recipient`: the ephemeral public key
/// and the wrapped key. The ephemeral key comes from glomar's generator.
///
/// # Errors
///
/// For an invalid recipient key or session key length.
pub fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
    _rng: R,
    recipient: &X448PublicParams,
    session_key: &[u8],
) -> Result<([u8; KEY_LEN], Vec<u8>)> {
    let recipient_public = &recipient.key;
    let (ephemeral, shared) = Montgomery::X448.encapsulate(recipient_public)?;
    let ephemeral: [u8; KEY_LEN] = ephemeral
        .try_into()
        .map_err(|_| format_err!("X448 ephemeral"))?;
    let shared: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(
        shared
            .as_slice()
            .try_into()
            .map_err(|_| format_err!("X448 shared secret"))?,
    );
    let kek = hkdf(&ephemeral, recipient_public, &shared)?;
    Ok((ephemeral, aes_kw::wrap(kek.as_slice(), session_key)?))
}
