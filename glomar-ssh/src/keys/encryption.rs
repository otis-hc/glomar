//! The encryption of `openssh-key-v1` private sections (OpenSSH's
//! `PROTOCOL.key`): a `bcrypt_pbkdf` key and IV, and AES in CTR, CBC or GCM.
//!
//! `chacha20-poly1305@openssh.com` keys aren't read: they authenticate no
//! length field, which glomar's OpenSSH ChaCha20-Poly1305 requires.

use glomar::aead::{self, Aad, LessSafeKey, Nonce, Tag, UnboundKey};
use glomar::cipher::{
    self, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use glomar::zeroize::Zeroizing;

use super::Error;
use super::bcrypt::bcrypt_pbkdf;
use crate::wire::{Reader, Writer as _};

/// The cipher written, `ssh-keygen`'s default, and its KDF parameters.
pub(super) const WRITTEN: (&str, Cipher) = ("aes256-ctr", Cipher::Ctr(&cipher::AES_256));
pub(super) const ROUNDS: u32 = 16;
/// 256 times ssh-keygen's default; more only stalls whoever opens the file.
const MAX_ROUNDS: u32 = 1 << 12;
pub(super) const SALT_LEN: usize = 16;

/// The block size to pad to, encrypted (AES) or not.
pub(super) const BLOCK_LEN: usize = 16;
pub(super) const UNENCRYPTED_BLOCK_LEN: usize = 8;

#[derive(Clone, Copy)]
pub(super) enum Cipher {
    Ctr(&'static cipher::Algorithm),
    Cbc(&'static cipher::Algorithm),
    Gcm(&'static aead::Algorithm),
}

impl Cipher {
    /// `None` for `none`.
    pub(super) fn from_name(name: &[u8]) -> Result<Option<Self>, Error> {
        Ok(Some(match name {
            b"none" => return Ok(None),
            b"aes128-ctr" => Self::Ctr(&cipher::AES_128),
            b"aes192-ctr" => Self::Ctr(&cipher::AES_192),
            b"aes256-ctr" => Self::Ctr(&cipher::AES_256),
            b"aes128-cbc" => Self::Cbc(&cipher::AES_128),
            b"aes192-cbc" => Self::Cbc(&cipher::AES_192),
            b"aes256-cbc" => Self::Cbc(&cipher::AES_256),
            b"aes128-gcm@openssh.com" => Self::Gcm(&aead::AES_128_GCM),
            b"aes256-gcm@openssh.com" => Self::Gcm(&aead::AES_256_GCM),
            _ => return Err(Error::unsupported(name)),
        }))
    }

    pub(super) const fn tag_len(self) -> usize {
        match self {
            Self::Gcm(_) => aead::MAX_TAG_LEN,
            Self::Ctr(_) | Self::Cbc(_) => 0,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Ctr(alg) | Self::Cbc(alg) => alg.key_len(),
            Self::Gcm(alg) => alg.key_len(),
        }
    }

    const fn iv_len(self) -> usize {
        match self {
            Self::Ctr(_) | Self::Cbc(_) => BLOCK_LEN,
            Self::Gcm(_) => aead::NONCE_LEN,
        }
    }

    /// The key and IV from the passphrase and the KDF's options.
    fn derive(self, password: &[u8], kdf: &Kdf<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut key_iv = Zeroizing::new(vec![0; self.key_len().saturating_add(self.iv_len())]);
        bcrypt_pbkdf(password, kdf.salt, kdf.rounds, &mut key_iv)?;
        Ok(key_iv)
    }

    /// Decrypts `data` in place, checking GCM's `tag`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyIsEncrypted`] for a GCM key that fails to authenticate,
    /// as with a wrong passphrase.
    pub(super) fn decrypt(
        self,
        password: &[u8],
        kdf: &Kdf<'_>,
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let key_iv = self.derive(password, kdf)?;
        let (key, iv) = key_iv.split_at(self.key_len());
        let failed = |_| Error::KeyIsCorrupt;
        match self {
            Self::Ctr(alg) => {
                let key = EncryptingKey::ctr(UnboundCipherKey::new(alg, key).map_err(failed)?)
                    .map_err(failed)?;
                let iv = EncryptionContext::Iv128(iv.try_into().map_err(failed)?);
                key.less_safe_encrypt(data, iv).map_err(failed)?;
            }
            Self::Cbc(alg) => {
                let key = DecryptingKey::cbc(UnboundCipherKey::new(alg, key).map_err(failed)?)
                    .map_err(failed)?;
                let iv = DecryptionContext::Iv128(iv.try_into().map_err(failed)?);
                key.decrypt(data, iv).map_err(failed)?;
            }
            Self::Gcm(alg) => {
                let key = LessSafeKey::new(UnboundKey::new(alg, key).map_err(failed)?);
                let nonce = Nonce::try_assume_unique_for_key(iv).map_err(failed)?;
                let tag = Tag::try_from(tag).map_err(failed)?;
                key.open_in_place_separate_tag(nonce, Aad::empty(), tag, data, 0..)
                    .map_err(|_| Error::KeyIsEncrypted)?;
            }
        }
        Ok(())
    }

    /// Encrypts `data` in place with [`WRITTEN`].
    pub(super) fn encrypt(password: &[u8], kdf: &Kdf<'_>, data: &mut [u8]) -> Result<(), Error> {
        // CTR decryption is encryption.
        WRITTEN.1.decrypt(password, kdf, data, &[])
    }
}

/// `bcrypt_pbkdf`'s options: `string salt`, `uint32 rounds`.
pub(super) struct Kdf<'a> {
    salt: &'a [u8],
    rounds: u32,
}

impl<'a> Kdf<'a> {
    pub(super) fn parse(name: &[u8], options: &'a [u8]) -> Result<Self, Error> {
        if name != b"bcrypt" {
            return Err(Error::unsupported(name));
        }
        let mut r = Reader::new(options);
        let kdf = Self {
            salt: r.string()?,
            rounds: r.u32()?,
        };
        r.finish()?;
        if kdf.rounds > MAX_ROUNDS {
            return Err(Error::InvalidParameters);
        }
        Ok(kdf)
    }

    pub(super) const fn new(salt: &'a [u8; SALT_LEN], rounds: u32) -> Self {
        Self { salt, rounds }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.put_string(self.salt);
        out.put_u32(self.rounds);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_are_capped() {
        let parse = |rounds| {
            Kdf::parse(b"bcrypt", &Kdf::new(&[3; SALT_LEN], rounds).encode()).map(|k| k.rounds)
        };
        let rounds = rand::random_range(0..=MAX_ROUNDS);
        assert_eq!(parse(rounds).unwrap(), rounds);
        assert!(matches!(
            parse(rand::random_range(MAX_ROUNDS + 1..=u32::MAX)),
            Err(Error::InvalidParameters)
        ));
    }
}
