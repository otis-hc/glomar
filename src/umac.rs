//! UMAC (RFC 4418) with AES-128, a nonce-based MAC. Not in `ring` or
//! `aws-lc-rs`.
//!
//! A Wegman-Carter MAC: the tag is a universal hash of the message xored
//! with a pad from the nonce. SSH's `umac-64@openssh.com` and
//! `umac-128@openssh.com` use it.
//!
//! **Each nonce may be used once per key.** Two tags under one nonce
//! reveal the xor of two hashes, and with it forgeries. Nonces are 1 to 16
//! bytes; SSH's is the 8-byte packet sequence number.
//!
//! A forgery succeeds with probability about `2^-30` per 32 bits of tag
//! (RFC 4418 §6.2), so prefer [`UMAC_128`] or [`UMAC_64`]; [`UMAC_32`] is
//! for links that can afford no more. Tags verify whole, never by prefix
//! (§6.5).
//!
//! # Example
//!
//! ```
//! use glomar::umac;
//!
//! let key = umac::Key::new(&umac::UMAC_128, &[0x42; 16])?;
//! let tag = umac::sign(&key, &7u64.to_be_bytes(), b"message")?;
//! umac::verify(&key, &7u64.to_be_bytes(), b"message", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aes::Aes;
use crate::block::{BLOCK_LEN, Block, BlockCipher as _};
use crate::error::Unspecified;
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;
use core::fmt;

/// The AES-128 key length.
pub const KEY_LEN: usize = 16;

/// The longest tag, and the longest nonce: one AES block.
const MAX_LEN: usize = BLOCK_LEN;

/// UHASH's iterations for the longest tag, one per 4 bytes.
const MAX_ITERS: usize = MAX_LEN >> 2;

/// L1-HASH's chunk, and the NH key it takes.
const CHUNK: usize = 1024;

/// NH's key for every iteration: each shifts the last by 16 bytes.
const NH_KEY_WORDS: usize = (CHUNK + 48) >> 2;

/// L1-HASH outputs hashed under the 64-bit prime before L2-HASH moves to
/// the 128-bit one: `2^17` bytes (§5.3.1).
const POLY64_WORDS: u64 = 1 << 14;

const P64_OFFSET: u64 = 59;
const P64: u64 = 0u64.wrapping_sub(59);
const P128_OFFSET: u64 = 159;
const P128: u128 = 0u128.wrapping_sub(159);

/// UMAC with one tag length.
pub struct Algorithm {
    name: &'static str,
    tag_len: usize,
}

impl Algorithm {
    /// The tag length in bytes.
    #[must_use]
    pub const fn tag_len(&self) -> usize {
        self.tag_len
    }

    /// The key length in bytes, 16.
    #[must_use]
    pub const fn key_len(&self) -> usize {
        KEY_LEN
    }

    const fn iters(&self) -> usize {
        self.tag_len >> 2
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.tag_len == other.tag_len
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// UMAC-32: a 4-byte tag.
pub static UMAC_32: Algorithm = Algorithm {
    name: "UMAC_32",
    tag_len: 4,
};

/// UMAC-64: an 8-byte tag, SSH's `umac-64@openssh.com`.
pub static UMAC_64: Algorithm = Algorithm {
    name: "UMAC_64",
    tag_len: 8,
};

/// UMAC-96: a 12-byte tag.
pub static UMAC_96: Algorithm = Algorithm {
    name: "UMAC_96",
    tag_len: 12,
};

/// UMAC-128: a 16-byte tag, SSH's `umac-128@openssh.com`.
pub static UMAC_128: Algorithm = Algorithm {
    name: "UMAC_128",
    tag_len: 16,
};

/// A UMAC key, expanded into UHASH's keys and the pad cipher. Wiped on
/// drop (best effort).
pub struct Key {
    algorithm: &'static Algorithm,
    nh: [u32; NH_KEY_WORDS],
    /// L2-HASH's and L3-HASH's keys in [`field`]'s Montgomery form.
    poly64: [u64; MAX_ITERS],
    poly128: [u128; MAX_ITERS],
    l3: [[u64; 8]; MAX_ITERS],
    l3_pad: [u32; MAX_ITERS],
    pad: Aes,
}

/// KDF (§3.2.1): AES-128 in counter mode, `index` in the upper 8 bytes.
fn kdf<const N: usize>(aes: &Aes, index: u8) -> [Block; N] {
    let mut out = [[0; BLOCK_LEN]; N];
    let mut i = 0u64;
    for block in &mut out {
        i = i.wrapping_add(1);
        let (high, low) = block.split_at_mut(8);
        if let (Some(last), Ok(low)) = (high.last_mut(), <&mut [u8; 8]>::try_from(low)) {
            *last = index;
            *low = i.to_be_bytes();
        }
    }
    aes.encrypt_blocks(&mut out);
    out
}

impl Key {
    /// A key for `algorithm` from 16 bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not 16 bytes.
    pub fn new(algorithm: &'static Algorithm, key_value: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let _dit = crate::platform::dit::enable();
            if key_value.len() != KEY_LEN {
                return Err(Unspecified);
            }
            let aes = Aes::new(key_value).ok_or(Unspecified)?;
            // Every iteration's keys, whatever the tag length: the KDF's
            // blocks don't depend on how many are taken.
            // 24 and 64 bytes per iteration.
            let mut nh_blocks: [Block; NH_KEY_WORDS >> 2] = kdf(&aes, 1);
            let mut l2_blocks: [Block; 6] = kdf(&aes, 2);
            let mut l3_blocks: [Block; 16] = kdf(&aes, 3);
            let mut l3_pad_blocks: [Block; 1] = kdf(&aes, 4);
            let mut pad_key: [Block; 1] = kdf(&aes, 0);

            let mut nh = [0; NH_KEY_WORDS];
            for (k, b) in nh.iter_mut().zip(nh_blocks.as_flattened().as_chunks().0) {
                *k = u32::from_be_bytes(*b);
            }
            let mut l2 = [(0, 0); MAX_ITERS];
            for (keys, b) in l2
                .iter_mut()
                .zip(l2_blocks.as_flattened().as_chunks::<24>().0)
            {
                let (k64, k128) = b.split_at(8);
                let (k64, k128) = (k64.try_into(), k128.try_into());
                *keys = (
                    k64.map_or(0, u64::from_be_bytes) & 0x01ff_ffff_01ff_ffff,
                    k128.map_or(0, u128::from_be_bytes) & 0x01ff_ffff_01ff_ffff_01ff_ffff_01ff_ffff,
                );
            }
            let mut l3 = [[0; 8]; MAX_ITERS];
            for (keys, b) in l3
                .iter_mut()
                .zip(l3_blocks.as_flattened().as_chunks::<64>().0)
            {
                for (k, b) in keys.iter_mut().zip(b.as_chunks().0) {
                    *k = field::key36(u64::from_be_bytes(*b));
                }
            }
            let mut l3_pad = [0; MAX_ITERS];
            for (k, b) in l3_pad
                .iter_mut()
                .zip(l3_pad_blocks.as_flattened().as_chunks().0)
            {
                *k = u32::from_be_bytes(*b);
            }
            let [pad_block] = &pad_key;
            let pad = Aes::new(pad_block).ok_or(Unspecified);

            overwrite(&mut nh_blocks, [[0; BLOCK_LEN]; _]);
            overwrite(&mut l2_blocks, [[0; BLOCK_LEN]; _]);
            overwrite(&mut l3_blocks, [[0; BLOCK_LEN]; _]);
            overwrite(&mut l3_pad_blocks, [[0; BLOCK_LEN]; _]);
            overwrite(&mut pad_key, [[0; BLOCK_LEN]; _]);
            Ok(Self {
                algorithm,
                nh,
                poly64: l2.map(|(k, _)| field::key64(k)),
                poly128: l2.map(|(_, k)| field::key128(k)),
                l3,
                l3_pad,
                pad: pad?,
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// UHASH (§5.1), every iteration in one pass over `msg`.
    fn uhash(&self, msg: &[u8]) -> [u8; MAX_LEN] {
        let iters = self.algorithm.iters();
        let long = msg.len() > CHUNK;
        let mut l2: [Poly; MAX_ITERS] =
            core::array::from_fn(|i| Poly::new(self.poly64.get(i), self.poly128.get(i)));
        let mut short = [0u64; MAX_ITERS];
        let mut chunks = msg.chunks(CHUNK);
        let first = chunks.next().unwrap_or_default();
        for chunk in core::iter::once(first).chain(chunks) {
            let bits = u64::try_from(chunk.len()).unwrap_or_default() << 3;
            for (i, (poly, a)) in (0..iters).zip(l2.iter_mut().zip(&mut short)) {
                let key = self.nh.get(i.wrapping_mul(4)..).unwrap_or_default();
                let y = nh(key, chunk).wrapping_add(bits);
                if long {
                    poly.absorb(y);
                } else {
                    *a = y;
                }
            }
        }
        let mut out = [0; MAX_LEN];
        for (i, out) in (0..iters).zip(out.as_chunks_mut::<4>().0) {
            let b = if long {
                l2.get(i).map_or(0, Poly::finish)
            } else {
                short.get(i).copied().map_or(0, u128::from)
            };
            let (Some(k1), Some(k2)) = (self.l3.get(i), self.l3_pad.get(i)) else {
                continue;
            };
            *out = l3_hash(k1, *k2, b).to_be_bytes();
        }
        out
    }

    /// PDF (§3.3.1). The nonce is public.
    fn pdf(&self, nonce: &[u8]) -> Result<[u8; MAX_LEN], Unspecified> {
        if nonce.is_empty() || nonce.len() > MAX_LEN {
            return Err(Unspecified);
        }
        let tag_len = self.algorithm.tag_len;
        let mut block = [0; BLOCK_LEN];
        block
            .get_mut(..nonce.len())
            .ok_or(Unspecified)?
            .copy_from_slice(nonce);
        // 4- and 8-byte pads share one block between nonces that differ
        // in their low bits, which pick the slice.
        let bits: u8 = match tag_len {
            4 => 0b11,
            8 => 0b1,
            _ => 0,
        };
        let last = block
            .get_mut(nonce.len().wrapping_sub(1))
            .ok_or(Unspecified)?;
        let index = usize::from(*last & bits);
        *last &= !bits;
        let t = self.pad.encrypt_block(block);
        let mut out = [0; MAX_LEN];
        let start = index.wrapping_mul(tag_len);
        let pad = t
            .get(start..start.wrapping_add(tag_len))
            .ok_or(Unspecified)?;
        out.get_mut(..tag_len)
            .ok_or(Unspecified)?
            .copy_from_slice(pad);
        Ok(out)
    }

    fn tag(&self, nonce: &[u8], msg: &[u8]) -> Result<Tag, Unspecified> {
        let mut tag = self.pdf(nonce)?;
        for (t, h) in tag.iter_mut().zip(self.uhash(msg)) {
            *t ^= h;
        }
        Ok(Tag {
            bytes: tag,
            len: self.algorithm.tag_len,
        })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        overwrite(&mut self.nh, [0; _]);
        overwrite(&mut self.poly64, [0; _]);
        overwrite(&mut self.poly128, [0; _]);
        overwrite(&mut self.l3, [[0; 8]; _]);
        overwrite(&mut self.l3_pad, [0; _]);
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// NH (§5.2.2) of a chunk zero-padded to 32 bytes, message words read
/// little-endian (ENDIAN-SWAP).
fn nh(key: &[u32], chunk: &[u8]) -> u64 {
    let (groups, tail) = chunk.as_chunks::<32>();
    let mut last = [0; 32];
    last.get_mut(..tail.len())
        .unwrap_or_default()
        .copy_from_slice(tail);
    // An empty chunk still hashes one zero group (zeropad).
    let padded = (!tail.is_empty() || groups.is_empty()).then_some(&last);
    let mut sum = 0u64;
    for (group, k) in groups.iter().chain(padded).zip(key.as_chunks::<8>().0) {
        let mut v = [0u64; 8];
        for ((v, m), k) in v.iter_mut().zip(group.as_chunks().0).zip(k) {
            *v = u64::from(u32::from_le_bytes(*m).wrapping_add(*k));
        }
        let [a0, a1, a2, a3, b0, b1, b2, b3] = v;
        sum = sum
            .wrapping_add(a0.wrapping_mul(b0))
            .wrapping_add(a1.wrapping_mul(b1))
            .wrapping_add(a2.wrapping_mul(b2))
            .wrapping_add(a3.wrapping_mul(b3));
    }
    sum
}

/// L3-HASH (§5.4.1) of L2-HASH's 16-byte output `b`.
fn l3_hash(k: &[u64; 8], pad: u32, b: u128) -> u32 {
    let m = b.to_be_bytes();
    let y = k.iter().zip(m.as_chunks().0).fold(0, |acc, (k, m)| {
        field::mul_add36(*k, u64::from(u16::from_be_bytes(*m)), acc)
    });
    let [.., b0, b1, b2, b3] = y.to_be_bytes();
    u32::from_be_bytes([b0, b1, b2, b3]) ^ pad
}

/// `x` as (low, high) halves.
const fn split(x: u128) -> (u64, u64) {
    match x.to_le_bytes().as_chunks::<8>().0 {
        [lo, hi] => (u64::from_le_bytes(*lo), u64::from_le_bytes(*hi)),
        _ => (0, 0),
    }
}

fn join(high: u64, low: u64) -> u128 {
    (u128::from(high) << 64) | u128::from(low)
}

/// `b` if `bit` is 1, else `a`.
fn select64(a: u64, b: u64, bit: u64) -> u64 {
    let mask = 0u64.wrapping_sub(ct::opaque(bit & 1));
    a ^ ((a ^ b) & mask)
}

fn select128(a: u128, b: u128, bit: u64) -> u128 {
    let mask = 0u64.wrapping_sub(ct::opaque(bit & 1));
    a ^ ((a ^ b) & join(mask, mask))
}

/// L2-HASH (§5.3), fed one L1-HASH word at a time. POLY's out-of-range
/// words take both of their steps, but every word costs the same
/// (§6.6).
struct Poly {
    k64: u64,
    k128: u128,
    y64: u64,
    y128: u128,
    words: u64,
    high: u64,
}

impl Poly {
    fn new(k64: Option<&u64>, k128: Option<&u128>) -> Self {
        Self {
            k64: k64.copied().unwrap_or_default(),
            k128: k128.copied().unwrap_or_default(),
            y64: 1,
            y128: 1,
            words: 0,
            high: 0,
        }
    }

    fn absorb(&mut self, m: u64) {
        if self.words < POLY64_WORDS {
            // m >= 2^64 - 2^32: hash `marker`, then `m - offset`.
            let big = ct::Choice::is_zero((m >> 32) ^ 0xffff_ffff).bit();
            let big = u64::from(big);
            let marked = field::mul_add64(self.k64, self.y64, P64.wrapping_sub(1));
            let base = select64(self.y64, marked, big);
            let m = select64(m, m.wrapping_sub(P64_OFFSET), big);
            self.y64 = field::mul_add64(self.k64, base, m);
        } else if self.words == POLY64_WORDS {
            self.y128 = self.step128(u128::from(self.y64));
            self.high = m;
        } else if (self.words.wrapping_sub(POLY64_WORDS)) & 1 == 1 {
            self.y128 = self.step128((u128::from(self.high) << 64) | u128::from(m));
        } else {
            self.high = m;
        }
        self.words = self.words.wrapping_add(1);
    }

    fn step128(&self, m: u128) -> u128 {
        let big = u64::from(ct::Choice::is_zero((split(m).1 >> 32) ^ 0xffff_ffff).bit());
        let marked = field::mul_add128(self.k128, self.y128, P128.wrapping_sub(1));
        let base = select128(self.y128, marked, big);
        let m = select128(m, m.wrapping_sub(u128::from(P128_OFFSET)), big);
        field::mul_add128(self.k128, base, m)
    }

    fn finish(&self) -> u128 {
        if self.words <= POLY64_WORDS {
            return u128::from(self.y64);
        }
        // The words after the first 2^14, then 0x80, zero-padded to 16
        // bytes; `high` holds an unpaired word.
        let pending = (self.words.wrapping_sub(POLY64_WORDS)) & 1 == 1;
        let last = if pending {
            (u128::from(self.high) << 64) | (0x80 << 56)
        } else {
            0x80 << 120
        };
        self.step128(last)
    }
}

/// A computed UMAC tag.
#[derive(Clone, Copy)]
pub struct Tag {
    bytes: [u8; MAX_LEN],
    len: usize,
}

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tag")
            .field(&crate::platform::hex::Hex(self.as_ref()))
            .finish()
    }
}

/// The UMAC of `msg` under `key` and `nonce` (1 to 16 bytes), which must
/// not repeat.
///
/// # Errors
///
/// [`Unspecified`] if `nonce` is empty or longer than 16 bytes.
pub fn sign(key: &Key, nonce: &[u8], msg: &[u8]) -> Result<Tag, Unspecified> {
    scrubbed::<{ stack::AES_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        key.tag(nonce, msg)
    })
}

/// Checks `tag` against the UMAC of `msg`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag, or `nonce` is
/// empty or longer than 16 bytes.
pub fn verify(key: &Key, nonce: &[u8], msg: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::AES_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let mut expected = key.tag(nonce, msg)?;
        let ok = ct::bytes_equal(expected.as_ref(), tag);
        overwrite(&mut expected.bytes, [0; MAX_LEN]);
        if ok.declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    })
}

mod field;
#[cfg(test)]
mod tests;
