//! Key serializations. The API follows `aws_lc_rs::encoding`.
//!
//! The types own fixed-size buffers; their lifetime parameter is unused and
//! there only to match `aws-lc-rs`'s `Pkcs8V1Der<'static>` and the like.
//! Those holding private keys are wiped from memory on drop (best effort).

use crate::der::Writer;
use crate::error::Unspecified;
use crate::field;
use crate::platform::array::ArrayBuf;
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use crate::weierstrass::MAX_POINT_LEN;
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

/// Serializes a key as the raw bytes `T`. Sealed.
pub trait AsRawBytes<T>: sealed::Sealed {
    /// The raw encoding.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key has no such encoding.
    fn as_raw_bytes(&self) -> Result<T, Unspecified>;
}

/// Serializes a key as the big-endian bytes `T`. Sealed.
pub trait AsBigEndian<T>: sealed::Sealed {
    /// The big-endian encoding.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key has no such encoding.
    fn as_be_bytes(&self) -> Result<T, Unspecified>;
}

/// The longest PKCS#8 document: an 8192-bit RSA key with a 33-bit `e`.
pub(crate) const MAX_PKCS8_LEN: usize = 4704;
/// The longest `SubjectPublicKeyInfo`: an ML-DSA-87 key.
pub(crate) const MAX_SPKI_LEN: usize = 2614;

macro_rules! encodings {
    ($($(#[$doc:meta])* $name:ident: $max:expr, $secrecy:ident;)+) => {$(
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name<'a> {
            bytes: ArrayBuf<{ $max }>,
            lifetime: PhantomData<&'a [u8]>,
        }

        impl $name<'_> {
            pub(crate) fn from_writer(
                write: impl FnOnce(&mut Writer<'_>),
            ) -> Result<Self, Unspecified> {
                let bytes = Writer::collect(write).ok_or(Unspecified)?;
                Ok(Self {
                    bytes,
                    lifetime: PhantomData,
                })
            }
        }

        impl AsRef<[u8]> for $name<'_> {
            fn as_ref(&self) -> &[u8] {
                self.bytes.as_ref()
            }
        }

        impl core::ops::Deref for $name<'_> {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                self.as_ref()
            }
        }

        secrecy!($secrecy $name);
    )+};
}

macro_rules! secrecy {
    (secret $name:ident) => {
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl Drop for $name<'_> {
            fn drop(&mut self) {
                self.bytes.zeroize();
            }
        }
    };
    (public $name:ident) => {
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name))
                    .field(&Hex(self.as_ref()))
                    .finish()
            }
        }
    };
}

encodings! {
    /// A PKCS#8 v1 `PrivateKeyInfo` (RFC 5208).
    Pkcs8V1Der: MAX_PKCS8_LEN, secret;
    /// A PKCS#8 v2 `OneAsymmetricKey` (RFC 5958), with its public key.
    Pkcs8V2Der: MAX_PKCS8_LEN, secret;
    /// An X.509 `SubjectPublicKeyInfo` (RFC 5280 §4.1.2.7).
    PublicKeyX509Der: MAX_SPKI_LEN, public;
    /// An Ed25519 seed (RFC 8032 §5.1.5), or an X25519 private key.
    Curve25519SeedBin: 32, secret;
    /// An expanded Ed25519 secret key as Tor stores it: the scalar
    /// (little-endian), then the nonce prefix.
    Ed25519ExpandedSecretBin: 64, secret;
    /// An Ed448 seed (RFC 8032 §5.2.5, 57 bytes), or an X448 private key
    /// (56 bytes).
    Curve448SeedBin: 57, secret;
    /// An EC private key as a fixed-length big-endian integer (SEC 1
    /// §2.3.7).
    EcPrivateKeyBin: field::MAX_LEN, secret;
    /// An RFC 5915 `ECPrivateKey`, with its curve and public key.
    EcPrivateKeyRfc5915Der: crate::pkcs8::MAX_EC_PRIVATE_KEY_LEN, secret;
    /// An EC public key in SEC 1 §2.3.3 compressed form, `02` or `03 || X`.
    EcPublicKeyCompressedBin: 1 + field::MAX_LEN, public;
    /// An EC public key in SEC 1 §2.3.3 uncompressed form, `04 || X || Y`.
    EcPublicKeyUncompressedBin: MAX_POINT_LEN, public;
    /// An expanded ML-DSA private key (FIPS 204 `skEncode`), an SLH-DSA
    /// one (FIPS 205 `SK`), or an encoded FN-DSA one.
    PqdsaPrivateKeyRaw: crate::mldsa::MAX_SK_LEN, secret;
    /// The seed a post-quantum key pair was generated from: ML-DSA's `ξ`
    /// (FIPS 204 §6.1), SLH-DSA's `SK.seed || SK.prf || PK.seed`, or UOV's
    /// `seed_sk`.
    PqdsaSeedRaw: crate::slhdsa::MAX_SEED_LEN, secret;
    /// An encapsulation key: ML-KEM's `ek` (FIPS 203), or a hybrid's
    /// `ek_PQ || ek_T`.
    EncapsulationKeyBytes: crate::kem::MAX_EK_LEN, public;
    /// A decapsulation key: ML-KEM's `dk` (FIPS 203), or a hybrid's 32-byte
    /// seed.
    DecapsulationKeyBytes: crate::kem::MAX_DK_LEN, secret;
    /// The seed a decapsulation key was generated from: ML-KEM's `d || z`
    /// (FIPS 203 Algorithm 16), or a hybrid's 32 bytes.
    DecapsulationKeySeedBytes: crate::kem::MAX_SEED_LEN, secret;
}

pub(crate) mod sealed {
    pub trait Sealed {}
}
