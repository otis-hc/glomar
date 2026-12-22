//! CTR-ACPKM (RFC 8645 §6.2.2): CTR that replaces its key after each
//! section.

use super::{BlockCipher, KEY_LEN, Kuznyechik, Magma};
use crate::block::{BLOCK_LEN, Block, BlockCipher as _, BlockCipher64 as _};
use crate::error::Unspecified;
use crate::modes::sp800_38a::Blocks;
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;
use core::fmt;

/// `D_1 | ... | D_J` (RFC 8645 §6.2.1).
const D: [u8; KEY_LEN] = {
    let mut out = [0; KEY_LEN];
    let (mut rest, mut byte): (&mut [u8], u8) = (&mut out, 0x80);
    while let [d, tail @ ..] = rest {
        *d = byte;
        (rest, byte) = (tail, byte.wrapping_add(1));
    }
    out
};

#[allow(clippy::large_enum_variant, reason = "no_std without alloc")]
enum Cipher {
    Kuznyechik(Kuznyechik),
    Magma(Magma),
}

impl Cipher {
    fn new(cipher: BlockCipher, key: &[u8]) -> Option<Self> {
        match cipher {
            BlockCipher::Kuznyechik => Kuznyechik::new(key).map(Self::Kuznyechik),
            BlockCipher::Magma => Magma::new(key).map(Self::Magma),
        }
    }

    /// `ACPKM(K)`, expanded.
    fn next(&self) -> Option<Self> {
        let mut key = D;
        let next = match self {
            Self::Kuznyechik(cipher) => {
                Blocks::encrypt_blocks(cipher, key.as_chunks_mut().0);
                Self::new(BlockCipher::Kuznyechik, &key)
            }
            Self::Magma(cipher) => {
                Blocks::encrypt_blocks(cipher, key.as_chunks_mut().0);
                Self::new(BlockCipher::Magma, &key)
            }
        };
        overwrite(&mut key, [0; KEY_LEN]);
        next
    }

    /// CTR over `data`, all blocks whole but the last.
    fn ctr(&self, counter: &mut Block, data: &mut [u8]) {
        match self {
            Self::Kuznyechik(cipher) => Blocks::ctr(cipher, counter, data),
            Self::Magma(cipher) => {
                if let Some(counter) = counter.first_chunk_mut() {
                    Blocks::<8>::ctr(cipher, counter, data);
                }
            }
        }
    }
}

/// CTR-ACPKM: a stream cipher for long messages, which replaces its key
/// after each section (RFC 8645 §6.2.2).
///
/// Encryption and decryption are the same, over a message in any pieces.
/// Wiped on drop (best effort).
///
/// # Security
///
/// It does not authenticate: anyone can change what the receiver decrypts,
/// so send a MAC such as [`cmac`](crate::cmac) with it, or use
/// [`aead::KUZNYECHIK_MGM`](crate::aead::KUZNYECHIK_MGM). Each message under
/// a key needs its own `iv`.
///
/// ```
/// use glomar::gost::{BlockCipher, CtrAcpkm};
///
/// let (key, iv) = ([7; 32], [1; 8]);
/// let mut data = *b"attack at dawn";
/// CtrAcpkm::new(BlockCipher::Kuznyechik, &key, &iv, 4096)?.apply(&mut data)?;
/// CtrAcpkm::new(BlockCipher::Kuznyechik, &key, &iv, 4096)?.apply(&mut data)?;
/// assert_eq!(&data, b"attack at dawn");
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
pub struct CtrAcpkm {
    id: BlockCipher,
    cipher: Cipher,
    counter: Block,
    /// The last keystream block, whose last `keystream_left` bytes are
    /// still unused.
    keystream: Block,
    keystream_left: usize,
    section_len: usize,
    /// Bytes of the section still to draw keystream for.
    section_left: usize,
    /// Bytes of the message still allowed.
    message_left: u64,
}

impl CtrAcpkm {
    /// Starts a message. `iv` is half a block, the first half of the
    /// counter. The protocol fixes `section_len`, in bytes: TLS 1.2 has
    /// 4096 for Kuznyechik and 1024 for Magma (RFC 9189 §4.3.3).
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `iv` is not half a block, or `section_len` is not
    /// a positive multiple of the block.
    pub fn new(
        cipher: BlockCipher,
        key: &[u8; KEY_LEN],
        iv: &[u8],
        section_len: usize,
    ) -> Result<Self, Unspecified> {
        let block_len = cipher.block_len();
        if iv.len() != block_len >> 1 || section_len == 0 || !section_len.is_multiple_of(block_len)
        {
            return Err(Unspecified);
        }
        let mut counter = [0; BLOCK_LEN];
        copy(&mut counter, iv);
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            Ok(Self {
                id: cipher,
                cipher: Cipher::new(cipher, key).ok_or(Unspecified)?,
                counter,
                keystream: [0; BLOCK_LEN],
                keystream_left: 0,
                section_len,
                section_left: section_len,
                // `n · 2^(c - 1)` bits (§6.2.2), of which Kuznyechik's
                // 2^67 bytes are more than the type can count.
                message_left: match cipher {
                    BlockCipher::Kuznyechik => u64::MAX,
                    BlockCipher::Magma => 1 << 34,
                },
            })
        })
    }

    /// Encrypts or decrypts the next bytes of the message in place.
    ///
    /// # Errors
    ///
    /// [`Unspecified`], with `data` unchanged, if the message would pass the
    /// mode's limit: 16 GiB with Magma.
    pub fn apply(&mut self, data: &mut [u8]) -> Result<(), Unspecified> {
        self.message_left = u64::try_from(data.len())
            .ok()
            .and_then(|len| self.message_left.checked_sub(len))
            .ok_or(Unspecified)?;
        scrubbed::<{ stack::OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            self.crypt(data)
        })
    }

    fn crypt(&mut self, data: &mut [u8]) -> Result<(), Unspecified> {
        let block_len = self.id.block_len();
        let mut data = self.buffered(data);
        while !data.is_empty() {
            if self.section_left == 0 {
                self.cipher = self.cipher.next().ok_or(Unspecified)?;
                self.section_left = self.section_len;
            }
            // The block is a power of two.
            let whole = data.len() & block_len.wrapping_neg();
            if whole == 0 {
                self.keystream = [0; BLOCK_LEN];
                let block = self.keystream.get_mut(..block_len).unwrap_or_default();
                self.cipher.ctr(&mut self.counter, block);
                self.keystream_left = block_len;
                self.section_left = self.section_left.saturating_sub(block_len);
                self.buffered(data);
                break;
            }
            let (now, rest) = data
                .split_at_mut_checked(whole.min(self.section_left))
                .ok_or(Unspecified)?;
            self.cipher.ctr(&mut self.counter, now);
            self.section_left = self.section_left.saturating_sub(now.len());
            data = rest;
        }
        Ok(())
    }

    /// XORs what is left of the last keystream block into `data`; returns
    /// the rest of it.
    fn buffered<'a>(&mut self, data: &'a mut [u8]) -> &'a mut [u8] {
        let from = self.id.block_len().wrapping_sub(self.keystream_left);
        let taken = data.len().min(self.keystream_left);
        let (now, rest) = data.split_at_mut(taken);
        let keystream = self.keystream.iter().skip(from);
        now.iter_mut().zip(keystream).for_each(|(d, k)| *d ^= k);
        self.keystream_left = self.keystream_left.wrapping_sub(taken);
        rest
    }
}

impl Drop for CtrAcpkm {
    fn drop(&mut self) {
        overwrite(&mut self.keystream, [0; BLOCK_LEN]);
    }
}

impl fmt::Debug for CtrAcpkm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtrAcpkm")
            .field("cipher", &self.id)
            .field("section_len", &self.section_len)
            .finish_non_exhaustive()
    }
}
