//! AES Key Wrap, KW (SP 800-38F §6.2, RFC 3394), API-compatible with
//! `aws-lc-rs::key_wrap`.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::key_wrap::{AES_128, AesKek, KeyWrap};
//!
//! let key = [0x42; 32];
//! let mut wrapped = [0; 40];
//! let wrapped = AesKek::new(&AES_128, &[7; 16])?.wrap(&key, &mut wrapped)?;
//! let mut unwrapped = [0; 32];
//! let unwrapped = AesKek::new(&AES_128, &[7; 16])?.unwrap(wrapped, &mut unwrapped)?;
//! assert_eq!(unwrapped, &key);
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

use crate::aes::{Aes, BLOCK_LEN};
use crate::ct::{self, Choice};
use crate::error::Unspecified;
use crate::zeroize::overwrite;
use core::fmt;

/// A block cipher identifier.
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BlockCipherId {
    /// AES-128.
    Aes128,
    /// AES-192.
    Aes192,
    /// AES-256.
    Aes256,
}

mod sealed {
    pub trait Sealed {}
}

/// A block cipher usable for key wrapping.
pub trait BlockCipher: 'static + fmt::Debug + sealed::Sealed {
    /// The cipher identifier.
    fn id(&self) -> BlockCipherId;

    /// The key length in bytes.
    fn key_len(&self) -> usize;
}

/// AES with one key size.
pub struct AesBlockCipher {
    id: BlockCipherId,
    key_len: usize,
}

impl BlockCipher for AesBlockCipher {
    fn id(&self) -> BlockCipherId {
        self.id
    }

    fn key_len(&self) -> usize {
        self.key_len
    }
}

impl sealed::Sealed for AesBlockCipher {}

impl fmt::Debug for AesBlockCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.id, f)
    }
}

/// AES-128.
pub const AES_128: AesBlockCipher = AesBlockCipher {
    id: BlockCipherId::Aes128,
    key_len: 16,
};

/// AES-192.
pub const AES_192: AesBlockCipher = AesBlockCipher {
    id: BlockCipherId::Aes192,
    key_len: 24,
};

/// AES-256.
pub const AES_256: AesBlockCipher = AesBlockCipher {
    id: BlockCipherId::Aes256,
    key_len: 32,
};

/// Key wrapping without padding (KW).
pub trait KeyWrap: sealed::Sealed {
    /// Wraps `plaintext`, a multiple of 8 bytes and at least 16, into
    /// `output`, which needs 8 bytes more.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a length is unsuitable.
    fn wrap<'output>(
        self,
        plaintext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified>;

    /// Unwraps `ciphertext` into `output`, which needs 8 bytes less.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a length is unsuitable or the integrity check
    /// fails; the output is then zeroed.
    fn unwrap<'output>(
        self,
        ciphertext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified>;
}

/// An AES key-encryption key.
pub type AesKek = KeyEncryptionKey<AesBlockCipher>;

/// A key-encryption key. Wiped on drop (best effort).
pub struct KeyEncryptionKey<Cipher: BlockCipher> {
    cipher: &'static Cipher,
    aes: Aes,
}

impl<Cipher: BlockCipher> KeyEncryptionKey<Cipher> {
    /// A key for `cipher`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key` is not `cipher.key_len()` bytes.
    pub fn new(cipher: &'static Cipher, key: &[u8]) -> Result<Self, Unspecified> {
        if key.len() != cipher.key_len() {
            return Err(Unspecified);
        }
        Ok(Self {
            cipher,
            aes: Aes::new(key).ok_or(Unspecified)?,
        })
    }

    /// The cipher's identifier.
    #[must_use]
    pub fn block_cipher_id(&self) -> BlockCipherId {
        self.cipher.id()
    }
}

impl<Cipher: BlockCipher> sealed::Sealed for KeyEncryptionKey<Cipher> {}

impl<Cipher: BlockCipher> fmt::Debug for KeyEncryptionKey<Cipher> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEncryptionKey")
            .field("cipher", self.cipher)
            .finish_non_exhaustive()
    }
}

impl KeyWrap for KeyEncryptionKey<AesBlockCipher> {
    fn wrap<'output>(
        self,
        plaintext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified> {
        let len = plaintext.len().checked_add(SEMIBLOCK).ok_or(Unspecified)?;
        let output = output.get_mut(..len).ok_or(Unspecified)?;
        let (a, r) = output
            .split_first_chunk_mut::<SEMIBLOCK>()
            .ok_or(Unspecified)?;
        let r = semiblocks(r)?;
        r.as_flattened_mut().copy_from_slice(plaintext);
        *a = wrap(&self.aes, ICV1, r);
        Ok(output)
    }

    fn unwrap<'output>(
        self,
        ciphertext: &[u8],
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], Unspecified> {
        let (a, c) = ciphertext
            .split_first_chunk::<SEMIBLOCK>()
            .ok_or(Unspecified)?;
        let output = output.get_mut(..c.len()).ok_or(Unspecified)?;
        let r = semiblocks(output)?;
        r.as_flattened_mut().copy_from_slice(c);
        let ok = unwrap(&self.aes, *a, r);
        if ok.bit() == 1 {
            Ok(output)
        } else {
            Err(Unspecified)
        }
    }
}

const SEMIBLOCK: usize = 8;
/// SP 800-38F §6.2: `ICV1 = 0xA6A6A6A6A6A6A6A6`.
const ICV1: [u8; SEMIBLOCK] = [0xa6; SEMIBLOCK];
/// SP 800-38F §5.3.1: fewer than `2^54` semiblocks.
const MAX_SEMIBLOCKS: u64 = (1 << 54) - 1;

/// At least two whole semiblocks, and not too many.
fn semiblocks(data: &mut [u8]) -> Result<&mut [[u8; SEMIBLOCK]], Unspecified> {
    match data.as_chunks_mut::<SEMIBLOCK>() {
        (r, []) if r.len() >= 2 && u64::try_from(r.len()).is_ok_and(|n| n <= MAX_SEMIBLOCKS) => {
            Ok(r)
        }
        _ => Err(Unspecified),
    }
}

/// W (Algorithm 1): six passes of `A || R_i = E(A || R_i)`, `A ^= t`.
/// Returns the final `A`; `semiblocks` holds the rest of the ciphertext.
fn wrap(aes: &Aes, icv: [u8; SEMIBLOCK], semiblocks: &mut [[u8; SEMIBLOCK]]) -> [u8; SEMIBLOCK] {
    let mut integrity = icv;
    let mut step = 0u64;
    for _ in 0..6 {
        for semiblock in semiblocks.iter_mut() {
            step = step.wrapping_add(1);
            let mut block = aes.encrypt_block(join(integrity, *semiblock));
            let (msb, lsb) = split(&block);
            integrity = (u64::from_be_bytes(msb) ^ step).to_be_bytes();
            *semiblock = lsb;
            overwrite(&mut block, [0; BLOCK_LEN]);
        }
    }
    integrity
}

/// W^-1 (Algorithm 2), then the ICV check (Algorithm 4); `semiblocks` is
/// zeroed if it fails.
fn unwrap(aes: &Aes, first: [u8; SEMIBLOCK], semiblocks: &mut [[u8; SEMIBLOCK]]) -> Choice {
    let mut integrity = first;
    let mut step = u64::try_from(semiblocks.len()).unwrap_or(0).wrapping_mul(6);
    for _ in 0..6 {
        for semiblock in semiblocks.iter_mut().rev() {
            let masked = (u64::from_be_bytes(integrity) ^ step).to_be_bytes();
            let mut block = aes.decrypt_block(join(masked, *semiblock));
            (integrity, *semiblock) = split(&block);
            step = step.wrapping_sub(1);
            overwrite(&mut block, [0; BLOCK_LEN]);
        }
    }
    let ok = ct::bytes_equal(&integrity, &ICV1);
    ct::keep_or_wipe(semiblocks.as_flattened_mut(), ok);
    ok
}

const fn join(msb: [u8; SEMIBLOCK], lsb: [u8; SEMIBLOCK]) -> [u8; BLOCK_LEN] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = msb;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = lsb;
    [
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ]
}

const fn split(b: &[u8; BLOCK_LEN]) -> ([u8; SEMIBLOCK], [u8; SEMIBLOCK]) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = *b;
    (
        [b0, b1, b2, b3, b4, b5, b6, b7],
        [b8, b9, b10, b11, b12, b13, b14, b15],
    )
}

/// Wrap then unwrap of `data` under `key`, with the unwrap verdict
/// unrevealed, for `tools/ct-audit`.
#[cfg(tachyon_audit)]
pub(crate) fn audit_round_trip(key: &[u8], data: &mut [[u8; SEMIBLOCK]]) -> Choice {
    let Some(aes) = Aes::new(key) else {
        return Choice::from_bit(0);
    };
    let a = wrap(&aes, ICV1, data);
    unwrap(&aes, a, data)
}

#[cfg(test)]
mod tests;
