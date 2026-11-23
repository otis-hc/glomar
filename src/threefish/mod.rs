//! Threefish-256, Threefish-512 and Threefish-1024, Skein's tweakable block
//! ciphers. Neither `ring` nor `aws-lc-rs` has them.
//!
//! From Ferguson et al., "The Skein Hash Function Family", v1.3, 2010;
//! section numbers are its.
//!
//! Each is a raw block cipher: a call encrypts one block under the key and
//! a 128-bit tweak, with no mode, padding or authentication around it. The
//! key is as long as the block. Additions, rotations and xors only, so
//! constant time without tables.
//!
//! # Security
//!
//! No standard (NIST, ISO, IETF) specifies Threefish or a mode for it. It is
//! deterministic: the same key, tweak and block always give the same output,
//! and nothing detects tampering. Prefer [`crate::aead`] unless a protocol
//! needs Threefish itself.
//!
//! # Example
//!
//! ```
//! use glomar::hazmat::threefish::{TWEAK_LEN, Threefish512};
//!
//! let key = Threefish512::new(&[0x42; Threefish512::BLOCK_LEN]);
//! let tweak = [0x24; TWEAK_LEN];
//! let mut block = [0x5a; Threefish512::BLOCK_LEN];
//! key.encrypt_block(&tweak, &mut block);
//! key.decrypt_block(&tweak, &mut block);
//! assert_eq!(block, [0x5a; Threefish512::BLOCK_LEN]);
//! ```

use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, overwrite};
use core::fmt;

/// The tweak length in bytes: `t0` then `t1`, each little-endian.
pub const TWEAK_LEN: usize = 16;

/// §3.3.2's `C240`.
const C240: u64 = 0x1bd1_1bda_a9fc_1a22;

/// One width of Threefish: `W` words, `H = W / 2` MIXes a round.
struct Params<const W: usize, const H: usize> {
    /// §3.3's `R_{d,j}`, Table 4: rows `d = 0..4`, then `d = 4..8`.
    rotations: [[[u32; H]; 4]; 2],
    /// §3.3's `π`, Table 3.
    permutation: [usize; W],
    /// `N_r / 4`, even for every width: [`decrypt`] relies on it.
    groups: usize,
}

const P256: Params<4, 2> = Params {
    rotations: [
        [[14, 16], [52, 57], [23, 40], [5, 37]],
        [[25, 33], [46, 12], [58, 22], [32, 32]],
    ],
    permutation: [0, 3, 2, 1],
    groups: 18,
};

const P512: Params<8, 4> = Params {
    rotations: [
        [
            [46, 36, 19, 37],
            [33, 27, 14, 42],
            [17, 49, 36, 39],
            [44, 9, 54, 56],
        ],
        [
            [39, 30, 34, 24],
            [13, 50, 10, 17],
            [25, 29, 39, 43],
            [8, 35, 56, 22],
        ],
    ],
    permutation: [2, 1, 4, 7, 6, 5, 0, 3],
    groups: 18,
};

const P1024: Params<16, 8> = Params {
    rotations: [
        [
            [24, 13, 8, 47, 8, 17, 22, 37],
            [38, 19, 10, 55, 49, 18, 23, 52],
            [33, 4, 51, 13, 34, 41, 59, 17],
            [5, 20, 48, 41, 47, 28, 16, 25],
        ],
        [
            [41, 9, 37, 31, 12, 47, 44, 30],
            [16, 34, 56, 51, 4, 53, 42, 41],
            [31, 44, 47, 46, 19, 42, 44, 25],
            [9, 48, 35, 52, 23, 31, 37, 20],
        ],
    ],
    permutation: [0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1],
    groups: 20,
};

/// §3.3.2's key schedule at subkey `s`. Instead of indexing `k` mod `N_w +
/// 1` and `t` mod 3, both cycles rotate one place per subkey.
#[derive(Clone)]
struct Schedule<const W: usize> {
    /// `k_s` to `k_{s + N_w - 1}`; `parity` is the cycle's last word.
    key: [u64; W],
    parity: u64,
    /// `t_{s mod 3}`, then the next two.
    tweak: [u64; 3],
    s: u64,
}

impl<const W: usize> Schedule<W> {
    fn new(key: &[u8]) -> Self {
        let mut words = [0; W];
        for (word, bytes) in words.iter_mut().zip(key.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        Self {
            parity: words.iter().fold(C240, |acc, k| acc ^ k),
            key: words,
            tweak: [0; 3],
            s: 0,
        }
    }

    fn with_tweak(&self, tweak: &[u8; TWEAK_LEN]) -> Self {
        let [t0, t1] = tweak.as_chunks::<8>().0 else {
            return self.clone();
        };
        let (t0, t1) = (u64::from_le_bytes(*t0), u64::from_le_bytes(*t1));
        let mut out = self.clone();
        out.tweak = [t0, t1, t0 ^ t1];
        out
    }

    const fn next(&mut self) {
        self.key.rotate_left(1);
        if let Some(last) = self.key.last_mut() {
            core::mem::swap(last, &mut self.parity);
        }
        self.tweak.rotate_left(1);
        self.s = self.s.wrapping_add(1);
    }

    const fn prev(&mut self) {
        if let Some(last) = self.key.last_mut() {
            core::mem::swap(last, &mut self.parity);
        }
        self.key.rotate_right(1);
        self.tweak.rotate_right(1);
        self.s = self.s.wrapping_sub(1);
    }

    /// `v + k_s`, word by word, with `op` as the addition.
    fn inject(&self, v: &mut [u64; W], op: fn(u64, u64) -> u64) {
        for (x, &k) in v.iter_mut().zip(&self.key) {
            *x = op(*x, k);
        }
        let [t0, t1, _] = self.tweak;
        if let [.., a, b, c] = v.as_mut_slice() {
            *a = op(*a, t0);
            *b = op(*b, t1);
            *c = op(*c, self.s);
        }
    }
}

impl<const W: usize> Drop for Schedule<W> {
    fn drop(&mut self) {
        self.key.zeroize();
        overwrite(&mut self.parity, 0);
        self.tweak.zeroize();
    }
}

/// §3.3: a subkey before every four rounds and after the last. Each word
/// passes through [`ct::opaque`]: vectorised, LLVM emits AVX-512 gathers and
/// variable rotates, which are not in Intel's DOIT list.
fn encrypt<const W: usize, const H: usize>(
    p: &Params<W, H>,
    mut ks: Schedule<W>,
    v: &mut [u64; W],
) {
    for rows in p.rotations.iter().cycle().take(p.groups) {
        ks.inject(v, u64::wrapping_add);
        ks.next();
        for row in rows {
            for ([x0, x1], &r) in v.as_chunks_mut::<2>().0.iter_mut().zip(row) {
                *x0 = x0.wrapping_add(*x1);
                *x1 = ct::opaque(x1.rotate_left(r)) ^ *x0;
            }
            let e = *v;
            *v = core::array::from_fn(|i| {
                p.permutation
                    .get(i)
                    .and_then(|&j| e.get(j))
                    .map_or(0, |&x| ct::opaque(x))
            });
        }
    }
    ks.inject(v, u64::wrapping_add);
}

/// [`encrypt`] run backwards.
fn decrypt<const W: usize, const H: usize>(
    p: &Params<W, H>,
    mut ks: Schedule<W>,
    v: &mut [u64; W],
) {
    for _ in 0..p.groups {
        ks.next();
    }
    ks.inject(v, u64::wrapping_sub);
    // `groups` is even, so the last group used the second half of the rows.
    for rows in p.rotations.iter().rev().cycle().take(p.groups) {
        for row in rows.iter().rev() {
            let f = *v;
            for (&j, &x) in p.permutation.iter().zip(&f) {
                if let Some(y) = v.get_mut(j) {
                    *y = ct::opaque(x);
                }
            }
            for ([x0, x1], &r) in v.as_chunks_mut::<2>().0.iter_mut().zip(row) {
                *x1 = ct::opaque((*x1 ^ *x0).rotate_right(r));
                *x0 = x0.wrapping_sub(*x1);
            }
        }
        ks.prev();
        ks.inject(v, u64::wrapping_sub);
    }
}

/// `cipher` on `block` as little-endian words.
fn on_words<const W: usize>(block: &mut [u8], cipher: impl FnOnce(&mut [u64; W])) {
    let mut v = [0; W];
    for (word, bytes) in v.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    cipher(&mut v);
    for (bytes, word) in block.as_chunks_mut::<8>().0.iter_mut().zip(&v) {
        *bytes = word.to_le_bytes();
    }
    v.zeroize();
}

macro_rules! threefish {
    ($(#[$doc:meta])* $name:ident, $words:literal, $bytes:literal, $params:ident) => {
        $(#[$doc])*
        ///
        /// Wiped on drop (best effort).
        #[derive(Clone)]
        pub struct $name(Schedule<$words>);

        impl $name {
            /// The block length in bytes, which is also the key length.
            pub const BLOCK_LEN: usize = $bytes;

            /// A key from its [`Self::BLOCK_LEN`] bytes, little-endian words.
            #[must_use]
            pub fn new(key: &[u8; $bytes]) -> Self {
                scrubbed::<{ stack::KEY }, _>(|| Self(Schedule::new(key)))
            }

            /// Encrypts `block` in place under `tweak`.
            pub fn encrypt_block(&self, tweak: &[u8; TWEAK_LEN], block: &mut [u8; $bytes]) {
                scrubbed::<{ stack::SMALL_OP }, _>(|| {
                    on_words(block, |v| encrypt(&$params, self.0.with_tweak(tweak), v));
                });
            }

            /// Decrypts `block` in place under `tweak`.
            pub fn decrypt_block(&self, tweak: &[u8; TWEAK_LEN], block: &mut [u8; $bytes]) {
                scrubbed::<{ stack::SMALL_OP }, _>(|| {
                    on_words(block, |v| decrypt(&$params, self.0.with_tweak(tweak), v));
                });
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

threefish!(
    /// A Threefish-256 key: 32-byte blocks, 72 rounds.
    Threefish256,
    4,
    32,
    P256
);
threefish!(
    /// A Threefish-512 key: 64-byte blocks, 72 rounds.
    Threefish512,
    8,
    64,
    P512
);
threefish!(
    /// A Threefish-1024 key: 128-byte blocks, 80 rounds.
    Threefish1024,
    16,
    128,
    P1024
);

#[cfg(test)]
mod tests;
