//! `BLAKE2b` and `BLAKE2s` (RFC 7693), transcribed from §3: sequential mode
//! with a key and output length, salt and personalization zero. Only add,
//! rotate and XOR: constant time by construction.

use crate::platform::array::copy;
use crate::platform::cpu::Blake2Tier;
use crate::platform::zeroize::overwrite;
use crate::sha2::{SHA256_IV, SHA512_IV};

/// §2.7. `BLAKE2b`'s rounds 10 and 11 reuse rows 0 and 1.
pub(super) const SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// One engine per word size (§2.1): its rounds, `G`'s rotations, and the
/// IV, which is SHA-512's or SHA-256's (§2.6).
macro_rules! blake2 {
    ($(#[$doc:meta])* $name:ident, $word:ty, $rounds:literal, [$r1:literal, $r2:literal, $r3:literal, $r4:literal], $iv:expr, $dispatch:ident) => {
        $(#[$doc])*
        /// Wiped on drop (best effort): a keyed state is secret.
        #[derive(Clone)]
        pub(crate) struct $name {
            h: [$word; 8],
            /// The byte counter `t`, low word first.
            t: [$word; 2],
            /// The last block, held back until it is known whether it is
            /// the final one.
            buffer: [u8; 16 * size_of::<$word>()],
            buffered: usize,
            out_len: usize,
        }

        // No padding, so a copy carries no stale bytes (see `digest::State`).
        const _: () = assert!(
            size_of::<$name>()
                == 10 * size_of::<$word>() + $name::BLOCK_LEN + 2 * size_of::<usize>()
        );

        impl $name {
            pub(crate) const BLOCK_LEN: usize = 16 * size_of::<$word>();
            const ROUNDS: usize = $rounds;
            /// The longest output, and the longest key.
            pub(crate) const MAX_LEN: usize = 8 * size_of::<$word>();

            /// `None` unless `1 <= out_len <= MAX_LEN` and the key is at most
            /// `MAX_LEN` bytes.
            pub(crate) fn new(out_len: usize, key: &[u8]) -> Option<Self> {
                if !(1..=Self::MAX_LEN).contains(&out_len) || key.len() > Self::MAX_LEN {
                    return None;
                }
                let mut state = Self::init(out_len, key.len());
                // §3.3: the key, zero-padded, is the first block.
                if !key.is_empty() {
                    copy(&mut state.buffer, key);
                    state.buffered = Self::BLOCK_LEN;
                }
                Some(state)
            }

            /// Unkeyed, for an `out_len` the caller has checked.
            pub(crate) const fn unkeyed(out_len: usize) -> Self {
                Self::init(out_len, 0)
            }

            const fn init(out_len: usize, key_len: usize) -> Self {
                // §2.5: parameter block word 0, `0x0101kknn`.
                let [nn, kk, ..] = (key_len << 8 | out_len).to_le_bytes();
                let param = match [nn, kk, 1, 1, 0, 0, 0, 0].split_first_chunk() {
                    Some((bytes, _)) => <$word>::from_le_bytes(*bytes),
                    None => 0,
                };
                let mut h = $iv;
                h[0] ^= param;
                Self {
                    h,
                    t: [0; 2],
                    buffer: [0; Self::BLOCK_LEN],
                    buffered: 0,
                    out_len,
                }
            }

            pub(crate) const fn out_len(&self) -> usize {
                self.out_len
            }

            pub(crate) fn update(&mut self, mut data: &[u8]) {
                let free = Self::BLOCK_LEN.wrapping_sub(self.buffered);
                if data.len() > free {
                    let (head, rest) = data.split_at(free);
                    copy(self.buffer.get_mut(self.buffered..).unwrap_or_default(), head);
                    let block = self.buffer;
                    self.compress(&block, Self::BLOCK_LEN, false);
                    data = rest;
                    while let Some((block, rest)) = data.split_first_chunk::<{ Self::BLOCK_LEN }>()
                        && !rest.is_empty()
                    {
                        self.compress(block, Self::BLOCK_LEN, false);
                        data = rest;
                    }
                    self.buffered = 0;
                }
                copy(self.buffer.get_mut(self.buffered..).unwrap_or_default(), data);
                self.buffered = self.buffered.wrapping_add(data.len());
            }

            /// The digest in its first `out_len` bytes, then zeros.
            pub(crate) fn finish(mut self) -> [u8; Self::MAX_LEN] {
                self.buffer
                    .iter_mut()
                    .skip(self.buffered)
                    .for_each(|b| *b = 0);
                let mut block = self.buffer;
                self.compress(&block, self.buffered, true);
                overwrite(&mut block, [0; Self::BLOCK_LEN]);
                let mut out = [0; Self::MAX_LEN];
                for (chunk, word) in out
                    .as_chunks_mut::<{ size_of::<$word>() }>()
                    .0
                    .iter_mut()
                    .zip(self.h)
                {
                    *chunk = word.to_le_bytes();
                }
                out.iter_mut().skip(self.out_len).for_each(|b| *b = 0);
                out
            }

            /// §3.2 `F`, after counting the block's `len` bytes into `t`.
            fn compress(&mut self, block: &[u8; Self::BLOCK_LEN], len: usize, last: bool) {
                let len = <$word>::try_from(len).unwrap_or(0);
                self.t[0] = self.t[0].wrapping_add(len);
                if self.t[0] < len {
                    self.t[1] = self.t[1].wrapping_add(1);
                }
                let f = if last { <$word>::MAX } else { 0 };
                $dispatch(Blake2Tier::get(), &mut self.h, block, self.t, f);
            }

            pub(super) fn portable(h: &mut [$word; 8], block: &[u8; Self::BLOCK_LEN], t: [$word; 2], f: $word) {
                let mut m = [0; 16];
                for (word, bytes) in m
                    .iter_mut()
                    .zip(block.as_chunks::<{ size_of::<$word>() }>().0)
                {
                    *word = <$word>::from_le_bytes(*bytes);
                }
                let iv: [$word; 8] = $iv;
                let [h0, h1, h2, h3, h4, h5, h6, h7] = *h;
                let [i0, i1, i2, i3, i4, i5, i6, i7] = iv;
                let mut v = [
                    h0, h1, h2, h3, h4, h5, h6, h7,
                    i0, i1, i2, i3,
                    i4 ^ t[0], i5 ^ t[1], i6 ^ f, i7,
                ];
                Self::round::<0>(&mut v, &m);
                Self::round::<1>(&mut v, &m);
                Self::round::<2>(&mut v, &m);
                Self::round::<3>(&mut v, &m);
                Self::round::<4>(&mut v, &m);
                Self::round::<5>(&mut v, &m);
                Self::round::<6>(&mut v, &m);
                Self::round::<7>(&mut v, &m);
                Self::round::<8>(&mut v, &m);
                Self::round::<9>(&mut v, &m);
                if Self::ROUNDS > 10 {
                    Self::round::<10>(&mut v, &m);
                    Self::round::<11>(&mut v, &m);
                }
                let (low, high) = v.split_at(8);
                for ((h, l), r) in h.iter_mut().zip(low).zip(high) {
                    *h ^= l ^ r;
                }
            }

            /// Round `R` of §3.2's loop. `SIGMA`'s row is fixed at compile
            /// time: read at run time, it lets LLVM load the message words
            /// with AVX2 gathers, which are off Intel's DOIT list.
            fn round<const R: usize>(v: &mut [$word; 16], m: &[$word; 16]) {
                let s = const {
                    assert!(R < SIGMA.len());
                    match SIGMA.split_at_checked(R) {
                        Some((_, [row, ..])) => *row,
                        _ => [0; 16],
                    }
                };
                let x = |i: u8| m.get(usize::from(i & 15)).copied().unwrap_or(0);
                let [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15] = v;
                Self::g(v0, v4, v8, v12, x(s[0]), x(s[1]));
                Self::g(v1, v5, v9, v13, x(s[2]), x(s[3]));
                Self::g(v2, v6, v10, v14, x(s[4]), x(s[5]));
                Self::g(v3, v7, v11, v15, x(s[6]), x(s[7]));
                Self::g(v0, v5, v10, v15, x(s[8]), x(s[9]));
                Self::g(v1, v6, v11, v12, x(s[10]), x(s[11]));
                Self::g(v2, v7, v8, v13, x(s[12]), x(s[13]));
                Self::g(v3, v4, v9, v14, x(s[14]), x(s[15]));
            }

            /// §3.1.
            const fn g(a: &mut $word, b: &mut $word, c: &mut $word, d: &mut $word, x: $word, y: $word) {
                *a = a.wrapping_add(*b).wrapping_add(x);
                *d = (*d ^ *a).rotate_right($r1);
                *c = c.wrapping_add(*d);
                *b = (*b ^ *c).rotate_right($r2);
                *a = a.wrapping_add(*b).wrapping_add(y);
                *d = (*d ^ *a).rotate_right($r3);
                *c = c.wrapping_add(*d);
                *b = (*b ^ *c).rotate_right($r4);
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                overwrite(&mut self.h, [0; 8]);
                overwrite(&mut self.buffer, [0; Self::BLOCK_LEN]);
            }
        }
    };
}

blake2!(
    /// `BLAKE2b`: 64-bit words, 12 rounds.
    Blake2b,
    u64,
    12,
    [32, 24, 16, 63],
    SHA512_IV,
    compress_b
);
blake2!(
    /// `BLAKE2s`: 32-bit words, 10 rounds.
    Blake2s,
    u32,
    10,
    [16, 12, 8, 7],
    SHA256_IV,
    compress_s
);

pub(super) fn compress_b(
    tier: Blake2Tier,
    h: &mut [u64; 8],
    block: &[u8; 128],
    t: [u64; 2],
    f: u64,
) {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Blake2Tier::Blake2Avx2(tier) => super::x86::blake2b(tier, h, block, t, f),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Blake2Tier::Blake2Ssse3(tier) => super::xmm::blake2b_ssse3(tier, h, block, t, f),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Blake2Tier::Blake2Sse2(tier) => super::xmm::blake2b_sse2(tier, h, block, t, f),
        Blake2Tier::SoftBlake2(_) => Blake2b::portable(h, block, t, f),
    }
}

pub(super) fn compress_s(
    tier: Blake2Tier,
    h: &mut [u32; 8],
    block: &[u8; 64],
    t: [u32; 2],
    f: u32,
) {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Blake2Tier::Blake2Avx2(tier) => super::xmm::blake2s_avx2(tier, h, block, t, f),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Blake2Tier::Blake2Ssse3(tier) => super::xmm::blake2s_ssse3(tier, h, block, t, f),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        Blake2Tier::Blake2Sse2(tier) => super::xmm::blake2s_sse2(tier, h, block, t, f),
        Blake2Tier::SoftBlake2(_) => Blake2s::portable(h, block, t, f),
    }
}
