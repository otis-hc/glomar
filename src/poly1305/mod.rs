//! Poly1305 (RFC 8439 §2.5), a one-time authenticator. Neither `ring` nor
//! `aws-lc-rs` exposes it.
//!
//! The arithmetic modulo `2^130 - 5` is fiat-crypto's, verified. Long inputs
//! run four blocks at once with AVX2, or two with SSE2, in hand-written vector
//! arithmetic.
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
//! use glomar::hazmat::poly1305;
//!
//! let key_bytes = [0x42; 32]; // in practice, fresh for every message
//! let tag = poly1305::sign(poly1305::Key::new(&key_bytes)?, b"message");
//! poly1305::verify(poly1305::Key::new(&key_bytes)?, b"message", tag.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(test)]
mod tests;
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
mod vector;
#[cfg(all(
    target_arch = "wasm32",
    any(target_feature = "simd128", feature = "wasm-simd")
))]
mod wasm;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::error::Unspecified;
use crate::fiat::poly1305::{
    fiat_poly1305_add, fiat_poly1305_carry, fiat_poly1305_carry_mul, fiat_poly1305_carry_square,
    fiat_poly1305_loose_field_element as Loose, fiat_poly1305_relax,
    fiat_poly1305_tight_field_element as Tight, fiat_poly1305_to_bytes,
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

/// Fewer blocks than these cost more to vectorise, with the powers of `r`
/// to compute and the lanes to sum, than they save (measured on Coffee Lake;
/// AVX-512 against AVX2 on Sapphire Rapids; Advanced SIMD on Graviton4;
/// SIMD128 in Node 26 on Coffee Lake).
#[cfg(target_feature = "sse2")]
const AVX512_MIN_BLOCKS: usize = 128;
#[cfg(target_feature = "sse2")]
const AVX2_MIN_BLOCKS: usize = 20;
#[cfg(target_feature = "sse2")]
const SSE2_MIN_BLOCKS: usize = 28;
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
const NEON_MIN_BLOCKS: usize = 28;
#[cfg(all(
    target_arch = "wasm32",
    any(target_feature = "simd128", feature = "wasm-simd")
))]
const SIMD128_MIN_BLOCKS: usize = 8;

/// A one-time Poly1305 key. Wiped on drop (best effort).
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// A key from its bytes, which must authenticate only one message.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not [`KEY_LEN`] bytes.
    pub fn new(key_value: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_OP }, _>(|| {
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
        scrubbed::<{ stack::SMALL_OP }, _>(|| Self(key.start()))
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        scrubbed::<{ stack::OP }, _>(|| {
            self.0.update(data);
        });
    }

    /// Finishes and returns the tag.
    #[must_use]
    pub fn sign(self) -> Tag {
        scrubbed::<{ stack::OP }, _>(|| Tag(self.0.finish()))
    }

    /// Finishes and checks `tag` in constant time.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `tag` is not the full, correct tag.
    pub fn verify(self, tag: &[u8]) -> Result<(), Unspecified> {
        scrubbed::<{ stack::OP }, _>(|| check(self.0, tag))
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
    scrubbed::<{ stack::OP }, _>(|| {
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
    scrubbed::<{ stack::OP }, _>(|| {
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
    r2: Loose,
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
        let mut r2 = Loose([0; 3]);
        fiat_poly1305_carry_square(&mut tight, &r);
        fiat_poly1305_relax(&mut r2, &tight);
        overwrite(&mut tight.0, [0; 3]);
        Self {
            r,
            r2,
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
        #[cfg(target_feature = "sse2")]
        let blocks = match tier {
            Poly1305Tier::Poly1305Avx512(t) if blocks.len() >= AVX512_MIN_BLOCKS => {
                let (groups, rest) = blocks.as_chunks::<8>();
                x86::absorb_avx512(t, &mut self.h, &self.r, &self.r2, groups);
                rest
            }
            Poly1305Tier::Poly1305Avx512(t) if blocks.len() >= AVX2_MIN_BLOCKS => {
                let (groups, rest) = blocks.as_chunks::<4>();
                x86::absorb_avx2(t, &mut self.h, &self.r, &self.r2, groups);
                rest
            }
            Poly1305Tier::Poly1305Avx2(t) if blocks.len() >= AVX2_MIN_BLOCKS => {
                let (groups, rest) = blocks.as_chunks::<4>();
                x86::absorb_avx2(t, &mut self.h, &self.r, &self.r2, groups);
                rest
            }
            Poly1305Tier::Poly1305Sse2(t) if blocks.len() >= SSE2_MIN_BLOCKS => {
                let (pairs, rest) = blocks.as_chunks::<2>();
                x86::absorb_sse2(t, &mut self.h, &self.r, &self.r2, pairs);
                rest
            }
            _ => blocks,
        };
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        let blocks = match tier {
            Poly1305Tier::Poly1305Neon(t) if blocks.len() >= NEON_MIN_BLOCKS => {
                let (pairs, rest) = blocks.as_chunks::<2>();
                aarch64::absorb_neon(t, &mut self.h, &self.r, &self.r2, pairs);
                rest
            }
            _ => blocks,
        };
        #[cfg(all(
            target_arch = "wasm32",
            any(target_feature = "simd128", feature = "wasm-simd")
        ))]
        let blocks = match tier {
            Poly1305Tier::Poly1305Simd128(t) if blocks.len() >= SIMD128_MIN_BLOCKS => {
                let (pairs, rest) = blocks.as_chunks::<2>();
                wasm::absorb_simd128(t, &mut self.h, &self.r, &self.r2, pairs);
                rest
            }
            _ => blocks,
        };
        #[cfg(not(any(
            target_feature = "sse2",
            all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ),
            all(
                target_arch = "wasm32",
                any(target_feature = "simd128", feature = "wasm-simd")
            )
        )))]
        let Poly1305Tier::SoftPoly1305(_) = tier;
        let (pairs, blocks) = blocks.as_chunks::<2>();
        if !pairs.is_empty() {
            self.absorb2(pairs);
        }
        for block in blocks {
            self.absorb(block, 1);
        }
        for (b, t) in self.buffer.iter_mut().zip(tail) {
            *b = *t;
        }
        self.buffered = tail.len();
    }

    /// `data`, then zeros up to a block boundary (RFC 8439 §2.8's `pad16`).
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        if self.buffered == 0 {
            // The tail read into registers: through the buffer, stored a byte
            // at a time, it stalls the loads of it.
            let (blocks, tail) = data.as_chunks::<16>();
            self.update(blocks.as_flattened());
            if !tail.is_empty() {
                self.absorb(&crate::block::padded_le(tail).to_le_bytes(), 1);
            }
            return;
        }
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

    /// [`Self::update`] with the block `block.to_le_bytes()`.
    pub(crate) fn update_block(&mut self, block: u128) {
        if self.buffered == 0 {
            self.absorb(&block.to_le_bytes(), 1);
        } else {
            self.update(&block.to_le_bytes());
        }
    }

    fn absorb_buffer(&mut self) {
        let block = self.buffer;
        self.absorb(&block, 1);
        self.buffered = 0;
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

    /// `h = (h + b0) * r^2 + b1 * r` per pair: two independent products,
    /// where block by block each waits on the last.
    /// Out of line, its frame sits beside the vector kernels', not under it.
    #[inline(never)]
    fn absorb2(&mut self, pairs: &[[Block; 2]]) {
        let (mut s0, mut s1) = (Loose([0; 3]), Loose([0; 3]));
        let (mut p0, mut p1) = (Tight([0; 3]), Tight([0; 3]));
        for [b0, b1] in pairs {
            fiat_poly1305_add(&mut s0, &self.h, &tight(b0, 1));
            fiat_poly1305_relax(&mut s1, &tight(b1, 1));
            fiat_poly1305_carry_mul(&mut p0, &s0, &self.r2);
            fiat_poly1305_carry_mul(&mut p1, &s1, &self.r);
            fiat_poly1305_add(&mut s0, &p0, &p1);
            fiat_poly1305_carry(&mut self.h, &s0);
        }
        for limbs in [&mut s0.0, &mut s1.0, &mut p0.0, &mut p1.0] {
            overwrite(limbs, [0; 3]);
        }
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
        overwrite(&mut self.r2.0, [0; 3]);
        overwrite(&mut self.h.0, [0; 3]);
        overwrite(&mut self.s, 0);
        overwrite(&mut self.buffer, [0; TAG_LEN]);
    }
}
