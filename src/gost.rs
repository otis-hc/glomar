//! What GOST protocols derive keys with and wrap them in: VKO, KEG, the
//! KDFs on Streebog, TLS's key tree, `KExp15` and CTR-ACPKM. Not in `ring`
//! or `aws-lc-rs`.
//!
//! | Purpose | Item | Standard |
//! |---|---|---|
//! | Agree on a key with a UKM | [`vko_256`], [`vko_512`] | RFC 7836 §4.3 |
//! | Agree on a pair of export keys | [`keg`] | RFC 9189 §8.3.1 |
//! | Derive keys from a key | [`kdf_256`], [`kdf_tree_256`] | RFC 7836 §4.4, §4.5 |
//! | A key for each TLS record | [`TlsTree`] | RFC 9189 §8.1, RFC 9367 §4.1.2 |
//! | Wrap a key | [`kexp15`], [`kimp15`] | RFC 9189 §8.2.1 |
//! | Encrypt long messages without authenticating | [`CtrAcpkm`] | RFC 8645 §6.2.2 |
//!
//! The algorithms themselves are with the others of their kind:
//!
//! | Algorithm | Items |
//! |---|---|
//! | Streebog, GOST R 34.11-2012 | [`digest::STREEBOG_256`](crate::digest::STREEBOG_256), [`hmac`](crate::hmac), [`hkdf`](crate::hkdf), [`pbkdf2`](crate::pbkdf2), [`tls_prf`](crate::tls_prf) |
//! | Kuznyechik and Magma, GOST R 34.12-2015 | [`aead::KUZNYECHIK_MGM`](crate::aead::KUZNYECHIK_MGM), [`cipher`](crate::cipher), [`cmac`](crate::cmac) |
//! | GOST R 34.10-2012 signatures | [`signature::GostKeyPair`](crate::signature::GostKeyPair) |
//! | ECDH on the same curves | [`agreement::ECDH_GC256A`](crate::agreement::ECDH_GC256A) |
//!
//! What these replaced is not here: GOST 28147-89, GOST R 34.11-94 and GOST
//! R 34.10-2001.

mod acpkm;
mod kdf;
mod kexp15;
pub(crate) mod kuznyechik;
pub(crate) mod magma;
mod pi;
mod simd;
pub(crate) mod streebog;
mod vko;

pub use acpkm::CtrAcpkm;
pub use kdf::{TlsTree, TlsTreeParameters, kdf_256, kdf_tree_256};
pub use kexp15::{kexp15, kimp15};
pub use vko::{keg, vko_256, vko_512};

pub(crate) use kuznyechik::Kuznyechik;
pub(crate) use magma::Magma;

/// The length in bytes of a Kuznyechik or Magma key.
pub const KEY_LEN: usize = 32;

/// A block cipher of GOST R 34.12-2015.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockCipher {
    /// Kuznyechik (RFC 7801), with 16-byte blocks.
    Kuznyechik,
    /// Magma (RFC 8891), with 8-byte blocks.
    Magma,
}

impl BlockCipher {
    /// The block length in bytes.
    #[must_use]
    pub const fn block_len(self) -> usize {
        match self {
            Self::Kuznyechik => 16,
            Self::Magma => 8,
        }
    }
}

#[cfg(test)]
mod tests;
