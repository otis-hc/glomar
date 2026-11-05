//! Poly1305 (RFC 8439 §2.5), a one-time authenticator. Neither `ring` nor
//! `aws-lc-rs` exposes it.
//!
//! The arithmetic modulo `2^130 - 5` is fiat-crypto's, verified; with AVX2,
//! long inputs run four blocks at once in hand-written vector arithmetic.
//!
//! **A key authenticates one message.** Two tags under the same key reveal
//! it, and with it forgeries of any message. [`Key`] is consumed by
//! [`sign`], [`verify`] and [`Context::with_key`] to make reuse harder; a
//! protocol derives a fresh key per message, as `ChaCha20-Poly1305` does
//! (RFC 8439 §2.6).
//!
//! # Example
//!
//! ```
//! use glomar::poly1305;
//!
//! let key_bytes = [0x42; 32]; // in practice, fresh for every message
//! let tag = poly1305::sign(poly1305::Key::new(&key_bytes)?, b"message");
//! poly1305::verify(poly1305::Key::new(&key_bytes)?, b"message", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

#[cfg(test)]
mod tests;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::error::Unspecified;
use crate::fiat::poly1305::{
    fiat_poly1305_add, fiat_poly1305_carry_mul, fiat_poly1305_loose_field_element as Loose,
    fiat_poly1305_relax, fiat_poly1305_tight_field_element as Tight, fiat_poly1305_to_bytes,
};
use crate::platform::cpu::Poly1305Tier;
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;
use core::fmt;

/// The key length in bytes: `r` then `s`.
pub const KEY_LEN: usize = 32;

/// The tag length in bytes.
pub const TAG_LEN: usize = 16;

type Block = [u8; TAG_LEN];

/// Fewer blocks than this cost more to vectorise, with the powers of `r`
/// to compute and the lanes to sum, than they save.
const WIDE_MIN_BLOCKS: usize = 16;

/// A one-time Poly1305 key. Wiped on drop (best effort).
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// A key from its bytes, which must authenticate only one message.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not [`KEY_LEN`] bytes.
    pub fn new(key_value: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            <[u8; KEY_LEN]>::try_from(key_value)
                .map(Self)
                .map_err(|_| Unspecified)
        })
    }
}

impl Key {
    fn start(self) -> Poly1305 {
        Poly1305::new(&self.0)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        overwrite(&mut self.0, [0; KEY_LEN]);
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

/// A computed Poly1305 tag.
#[derive(Clone, Copy)]
pub struct Tag([u8; TAG_LEN]);

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tag")
            .field(&crate::platform::hex::Hex(&self.0))
            .finish()
    }
}

/// An in-progress Poly1305 computation.
pub struct Context(Poly1305);

impl Context {
    /// Starts a computation with `key`, which it consumes.
    #[must_use]
    pub fn with_key(key: Key) -> Self {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            Self(key.start())
        })
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            self.0.update(data);
        });
    }

    /// Finishes and returns the tag.
    #[must_use]
    pub fn sign(self) -> Tag {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            Tag(self.0.finish())
        })
    }

    /// Finishes and checks `tag` in constant time.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is not the full, correct tag.
    pub fn verify(self, tag: &[u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
            let _dit = crate::platform::dit::enable();
            check(self.0, tag)
        })
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context").finish_non_exhaustive()
    }
}

/// The tag of `data` under `key`.
#[must_use]
pub fn sign(key: Key, data: &[u8]) -> Tag {
    scrubbed::<{ stack::SMALL_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let mut mac = key.start();
        mac.update(data);
        Tag(mac.finish())
    })
}

/// Checks `tag` against `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::SMALL_OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let mut mac = key.start();
        mac.update(data);
        check(mac, tag)
    })
}

/// Finishes `mac` and checks `tag` in constant time.
fn check(mac: Poly1305, tag: &[u8]) -> Result<(), Unspecified> {
    let mut expected = mac.finish();
    let ok = ct::bytes_equal(&expected, tag);
    overwrite(&mut expected, [0; TAG_LEN]);
    if ok.declassify() {
        Ok(())
    } else {
        Err(Unspecified)
    }
}

/// The accumulator `h`, updated as `h = (h + block) * r` per 16-byte block,
/// with a partial block buffered. Wiped on drop (best effort).
pub(crate) struct Poly1305 {
    r: Loose,
    h: Tight,
    s: u128,
    buffer: [u8; TAG_LEN],
    buffered: usize,
}

impl Poly1305 {
    /// §2.5.1: `r` is the key's first half, clamped; `s` its second.
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let [r, s] = key
            .as_chunks::<16>()
            .0
            .first_chunk()
            .map_or([0; 2], |[r, s]| {
                [u128::from_le_bytes(*r), u128::from_le_bytes(*s)]
            });
        let mut r_bytes = (r & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff).to_le_bytes();
        let mut tight = tight(&r_bytes, 0);
        let mut r = Loose([0; 3]);
        fiat_poly1305_relax(&mut r, &tight);
        overwrite(&mut r_bytes, [0; 16]);
        overwrite(&mut tight.0, [0; 3]);
        Self {
            r,
            h: Tight([0; 3]),
            s,
            buffer: [0; TAG_LEN],
            buffered: 0,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.update_with(Poly1305Tier::get(), data);
    }

    fn update_with(&mut self, tier: Poly1305Tier, mut data: &[u8]) {
        if self.buffered != 0 {
            let free = self.buffer.get_mut(self.buffered..).unwrap_or_default();
            let n = free.len().min(data.len());
            for (b, d) in free.iter_mut().zip(data) {
                *b = *d;
            }
            self.buffered = self.buffered.wrapping_add(n);
            data = data.get(n..).unwrap_or_default();
            if self.buffered < TAG_LEN {
                return;
            }
            self.absorb_buffer();
        }
        let (blocks, tail) = data.as_chunks::<16>();
        for block in self.absorb_wide(tier, blocks) {
            self.absorb(block, 1);
        }
        for (b, t) in self.buffer.iter_mut().zip(tail) {
            *b = *t;
        }
        self.buffered = tail.len();
    }

    /// `data`, then zeros up to a block boundary (RFC 8439 §2.8's `pad16`).
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        self.update(data);
        if self.buffered != 0 {
            self.buffer
                .get_mut(self.buffered..)
                .unwrap_or_default()
                .fill(0);
            self.absorb_buffer();
        }
    }

    /// §2.5.1: a partial last block gets its `0x01` after its bytes, not at
    /// bit 128; the tag is `(h + s) mod 2^128`.
    pub(crate) fn finish(mut self) -> [u8; TAG_LEN] {
        if self.buffered != 0 {
            let mut block = [0; TAG_LEN];
            let message = self.buffer.get(..self.buffered).unwrap_or_default();
            for (b, m) in block.iter_mut().zip(message) {
                *b = *m;
            }
            if let Some(one) = block.get_mut(self.buffered) {
                *one = 1;
            }
            self.absorb(&block, 0);
            overwrite(&mut block, [0; TAG_LEN]);
        }
        let mut h = [0; 17];
        fiat_poly1305_to_bytes(&mut h, &self.h);
        let low = h.first_chunk::<16>().map_or(0, |h| u128::from_le_bytes(*h));
        overwrite(&mut h, [0; 17]);
        low.wrapping_add(self.s).to_le_bytes()
    }

    fn absorb_buffer(&mut self) {
        let block = self.buffer;
        self.absorb(&block, 1);
        self.buffered = 0;
    }

    /// Absorbs as many groups of four blocks as `tier` takes at once, and
    /// returns the blocks left.
    fn absorb_wide<'a>(&mut self, tier: Poly1305Tier, blocks: &'a [Block]) -> &'a [Block] {
        match tier {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Poly1305Tier::Poly1305Avx2(t) if blocks.len() >= WIDE_MIN_BLOCKS => {
                let (groups, rest) = blocks.as_chunks::<4>();
                x86::absorb(t, &mut self.h, &self.r, groups);
                rest
            }
            _ => blocks,
        }
    }

    /// `h = (h + block + top * 2^128) * r`.
    fn absorb(&mut self, block: &Block, top: u8) {
        let mut m = tight(block, top);
        let mut sum = Loose([0; 3]);
        fiat_poly1305_add(&mut sum, &self.h, &m);
        fiat_poly1305_carry_mul(&mut self.h, &sum, &self.r);
        overwrite(&mut m.0, [0; 3]);
        overwrite(&mut sum.0, [0; 3]);
    }
}

/// `block + top * 2^128` in fiat's 44, 43 and 43-bit limbs: what
/// `fiat_poly1305_from_bytes` returns, from two loads rather than 17.
fn tight(block: &Block, top: u8) -> Tight {
    let word = |b: Option<&[u8; 8]>| u64::from_le_bytes(*b.unwrap_or(&[0; 8]));
    let (lo, hi) = (word(block.first_chunk()), word(block.last_chunk()));
    Tight([
        lo & ((1 << 44) - 1),
        (lo >> 44 | hi << 20) & ((1 << 43) - 1),
        hi >> 23 | u64::from(top) << 41,
    ])
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        overwrite(&mut self.r.0, [0; 3]);
        overwrite(&mut self.h.0, [0; 3]);
        overwrite(&mut self.s, 0);
        overwrite(&mut self.buffer, [0; TAG_LEN]);
    }
}
