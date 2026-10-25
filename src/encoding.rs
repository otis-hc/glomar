//! DER serializations of keys, API-compatible with `aws_lc_rs::encoding`
//! (for RSA keys only so far).
//!
//! The types own fixed-size buffers; their lifetime parameter is unused and
//! there only to match `aws-lc-rs`'s `Pkcs8V1Der<'static>` and
//! `PublicKeyX509Der<'static>`.

use crate::der::Writer;
use crate::error::Unspecified;
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use core::fmt;
use core::marker::PhantomData;

/// Serializes a key as `T`. Sealed.
pub trait AsDer<T>: sealed::Sealed {
    /// The DER encoding.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key cannot be encoded.
    fn as_der(&self) -> Result<T, Unspecified>;
}

/// The longest PKCS#8 document: an 8192-bit RSA key with a 33-bit `e`.
pub(crate) const MAX_PKCS8_LEN: usize = 4704;
/// The longest `SubjectPublicKeyInfo`: an 8192-bit RSA key.
const MAX_SPKI_LEN: usize = 1064;

/// A PKCS#8 v1 `PrivateKeyInfo` (RFC 5208). Contains the private key: it
/// is wiped from memory on drop (best effort).
#[derive(Clone)]
pub struct Pkcs8V1Der<'a> {
    bytes: [u8; MAX_PKCS8_LEN],
    len: usize,
    lifetime: PhantomData<&'a [u8]>,
}

impl Pkcs8V1Der<'_> {
    pub(crate) fn from_writer(write: impl FnOnce(&mut Writer<'_>)) -> Self {
        let mut bytes = [0; MAX_PKCS8_LEN];
        let mut w = Writer::new(&mut bytes);
        write(&mut w);
        let len = w.len();
        Self {
            bytes,
            len,
            lifetime: PhantomData,
        }
    }
}

impl AsRef<[u8]> for Pkcs8V1Der<'_> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for Pkcs8V1Der<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs8V1Der").finish_non_exhaustive()
    }
}

impl Drop for Pkcs8V1Der<'_> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// An X.509 `SubjectPublicKeyInfo` (RFC 5280 §4.1.2.7).
#[derive(Clone)]
pub struct PublicKeyX509Der<'a> {
    bytes: [u8; MAX_SPKI_LEN],
    len: usize,
    lifetime: PhantomData<&'a [u8]>,
}

impl PublicKeyX509Der<'_> {
    pub(crate) fn from_writer(write: impl FnOnce(&mut Writer<'_>)) -> Self {
        let mut bytes = [0; MAX_SPKI_LEN];
        let mut w = Writer::new(&mut bytes);
        write(&mut w);
        let len = w.len();
        Self {
            bytes,
            len,
            lifetime: PhantomData,
        }
    }
}

impl AsRef<[u8]> for PublicKeyX509Der<'_> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for PublicKeyX509Der<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKeyX509Der")
            .field(&Hex(self.as_ref()))
            .finish()
    }
}

pub(crate) mod sealed {
    pub trait Sealed {}
}
