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

use crate::platform::cpu::{SoftThreefish, ThreefishTier};
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::unroll;
use crate::platform::zeroize::{Zeroize, overwrite};
use core::fmt;

/// The tweak length in bytes: `t0` then `t1`, each little-endian.
pub const TWEAK_LEN: usize = 16;

/// §3.3.2's `C240`.
const C240: u64 = 0x1bd1_1bda_a9fc_1a22;

/// One width of Threefish: `H` MIXes a round.
struct Params<const H: usize> {
    /// §3.3's `R_{d,j}`, Table 4: rows `d = 0..4`, then `d = 4..8`.
    rotations: [[[u32; H]; 4]; 2],
    /// Round `d mod 4`'s MIX inputs as slots of the state. Rounds apply
    /// §3.3's `π` (Table 3) by renaming words instead of moving them; `π⁴`
    /// is the identity, so every subkey meets the words in place.
    pairs: [[[usize; 2]; H]; 4],
    /// `N_r / 8`: eight rounds a pass, so every rotation is by a constant.
    passes: usize,
}

const P256: Params<2> = Params {
    rotations: [
        [[14, 16], [52, 57], [23, 40], [5, 37]],
        [[25, 33], [46, 12], [58, 22], [32, 32]],
    ],
    pairs: [
        [[0, 1], [2, 3]],
        [[0, 3], [2, 1]],
        [[0, 1], [2, 3]],
        [[0, 3], [2, 1]],
    ],
    passes: 9,
};

const P512: Params<4> = Params {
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
    pairs: [
        [[0, 1], [2, 3], [4, 5], [6, 7]],
        [[2, 1], [4, 7], [6, 5], [0, 3]],
        [[4, 1], [6, 3], [0, 5], [2, 7]],
        [[6, 1], [0, 7], [2, 5], [4, 3]],
    ],
    passes: 9,
};

const P1024: Params<8> = Params {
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
    pairs: [
        [
            [0, 1],
            [2, 3],
            [4, 5],
            [6, 7],
            [8, 9],
            [10, 11],
            [12, 13],
            [14, 15],
        ],
        [
            [0, 9],
            [2, 13],
            [6, 11],
            [4, 15],
            [10, 7],
            [12, 3],
            [14, 5],
            [8, 1],
        ],
        [
            [0, 7],
            [2, 5],
            [4, 3],
            [6, 1],
            [12, 15],
            [14, 13],
            [8, 11],
            [10, 9],
        ],
        [
            [0, 15],
            [2, 11],
            [6, 13],
            [4, 9],
            [14, 1],
            [8, 5],
            [10, 3],
            [12, 7],
        ],
    ],
    passes: 10,
};

/// §3.3.2's key words `k_0, …, k_{N_w}` (the last is the parity), repeated
/// to `L` words: subkey `s` takes words `s..s + N_w`, with no reduction mod
/// `N_w + 1`. `L = N_r / 4 + N_w` reaches the last subkey.
#[derive(Clone)]
struct Key<const W: usize, const L: usize>([u64; L]);

impl<const W: usize, const L: usize> Key<W, L> {
    fn new(key: &[u8]) -> Self {
        let mut k = [0; W];
        for (word, bytes) in k.iter_mut().zip(key.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        let parity = k.iter().fold(C240, |acc, k| acc ^ k);
        let mut words = [0; L];
        let cycle = k.iter().chain([&parity]).cycle();
        for (word, &k) in words.iter_mut().zip(cycle) {
            *word = k;
        }
        k.zeroize();
        Self(words)
    }
}

impl<const W: usize, const L: usize> Drop for Key<W, L> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// `t_0, t_1, t_2` (§3.3.2).
const fn tweak_words(tweak: &[u8; TWEAK_LEN]) -> [u64; 3] {
    let [t0, t1] = tweak.as_chunks::<8>().0 else {
        return [0; 3];
    };
    let (t0, t1) = (u64::from_le_bytes(*t0), u64::from_le_bytes(*t1));
    [t0, t1, t0 ^ t1]
}

/// `t_{s mod 3}, …` to `t_{s + 1 mod 3}, …`. Destructured, as LLVM keeps
/// `rotate_left`'s arrays in memory.
const fn next([t0, t1, t2]: [u64; 3]) -> [u64; 3] {
    [t1, t2, t0]
}

/// [`next`] undone.
const fn prev([t0, t1, t2]: [u64; 3]) -> [u64; 3] {
    [t2, t0, t1]
}

/// `v + k_s` with `op` as the addition. `tweak` starts at `t_{s mod 3}`.
/// The opaque subkey words keep LLVM from chaining the tweak's additions
/// onto the state's critical path.
fn inject<const W: usize, const L: usize>(
    v: &mut [u64; W],
    key: &Key<W, L>,
    tweak: &[u64; 3],
    s: usize,
    op: impl Fn(u64, u64) -> u64,
) {
    let Some(k) = key.0.get(s..).and_then(<[u64]>::first_chunk::<W>) else {
        return;
    };
    let mut k = *k;
    let [t0, t1, _] = *tweak;
    if let [.., a, b, c] = k.as_mut_slice() {
        *a = ct::opaque(a.wrapping_add(t0));
        *b = ct::opaque(b.wrapping_add(t1));
        *c = ct::opaque(c.wrapping_add(u64::try_from(s).unwrap_or_default()));
    }
    for (x, k) in v.iter_mut().zip(k) {
        *x = op(*x, k);
    }
}

/// §3.3.1's MIX on slots `a` and `b` of `v`. Without the opaque sum, LLVM
/// reassociates additions across MIXes and computes some twice.
fn mix<const W: usize>(v: &mut [u64; W], [a, b]: [usize; 2], r: u32) {
    let (Some(&x0), Some(&x1)) = (v.get(a), v.get(b)) else {
        return;
    };
    let y0 = ct::opaque(x0.wrapping_add(x1));
    let y1 = x1.rotate_left(r) ^ y0;
    if let Some(x) = v.get_mut(a) {
        *x = y0;
    }
    if let Some(x) = v.get_mut(b) {
        *x = y1;
    }
}

/// [`mix`] inverted.
fn unmix<const W: usize>(v: &mut [u64; W], [a, b]: [usize; 2], r: u32) {
    let (Some(&y0), Some(&y1)) = (v.get(a), v.get(b)) else {
        return;
    };
    let x1 = (y1 ^ y0).rotate_right(r);
    let x0 = y0.wrapping_sub(x1);
    if let Some(x) = v.get_mut(a) {
        *x = x0;
    }
    if let Some(x) = v.get_mut(b) {
        *x = x1;
    }
}

/// `$f` on every MIX of rounds `$d` with rotation rows `$half`, each with
/// its slots and rotation. A macro, so both are constants even where LLVM
/// would not inline a function.
macro_rules! rounds {
    ($p:expr, $half:expr, $v:expr, $f:ident, [$($d:literal),+]) => {
        unroll!(d in [$($d),+] {
            let rotations = $p.rotations.get($half).and_then(|r| r.get(d));
            if let (Some(pairs), Some(rotations)) = ($p.pairs.get(d), rotations) {
                unroll!(j in [0, 1, 2, 3, 4, 5, 6, 7] {
                    if let (Some(&pair), Some(&r)) = (pairs.get(j), rotations.get(j)) {
                        $f($v, pair, r);
                    }
                });
            }
        });
    };
}

/// [`encrypt`] and [`decrypt`] under `$attr`.
macro_rules! ciphers {
    ($(#[$attr:meta])* $encrypt:ident, $decrypt:ident) => {
        /// §3.3: a subkey before every four rounds and after the last.
        $(#[$attr])*
        fn $encrypt<const W: usize, const H: usize, const L: usize>(
            p: &Params<H>,
            key: &Key<W, L>,
            tweak: &[u8; TWEAK_LEN],
            v: &mut [u64; W],
        ) {
            let mut t = tweak_words(tweak);
            let mut s = 0_usize;
            for _ in 0..p.passes {
                unroll!(half in [0, 1] {
                    inject(v, key, &t, s, u64::wrapping_add);
                    t = next(t);
                    s = s.wrapping_add(1);
                    rounds!(p, half, v, mix, [0, 1, 2, 3]);
                });
            }
            inject(v, key, &t, s, u64::wrapping_add);
            overwrite(&mut t, [0; 3]);
        }

        /// [`encrypt`] run backwards.
        $(#[$attr])*
        fn $decrypt<const W: usize, const H: usize, const L: usize>(
            p: &Params<H>,
            key: &Key<W, L>,
            tweak: &[u8; TWEAK_LEN],
            v: &mut [u64; W],
        ) {
            let mut t = tweak_words(tweak);
            let mut s = L.wrapping_sub(W);
            for _ in 0..s {
                t = next(t);
            }
            inject(v, key, &t, s, u64::wrapping_sub);
            for _ in 0..p.passes {
                unroll!(half in [1, 0] {
                    rounds!(p, half, v, unmix, [3, 2, 1, 0]);
                    t = prev(t);
                    s = s.wrapping_sub(1);
                    inject(v, key, &t, s, u64::wrapping_sub);
                });
            }
            overwrite(&mut t, [0; 3]);
        }
    };
}

ciphers!(encrypt, decrypt);
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
ciphers!(
    #[target_feature(enable = "bmi2")]
    encrypt_rorx,
    decrypt_rorx
);

/// `cipher` on `block` as little-endian words. The opaque loads keep LLVM
/// from gathering the words MIX pairs, a GDS-exposed VPGATHERDQ on AVX-512.
fn on_words<const W: usize>(block: &mut [u8], cipher: impl FnOnce(&mut [u64; W])) {
    let mut v = [0; W];
    for (word, bytes) in v.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = ct::opaque(u64::from_le_bytes(*bytes));
    }
    cipher(&mut v);
    for (bytes, word) in block.as_chunks_mut::<8>().0.iter_mut().zip(&v) {
        *bytes = word.to_le_bytes();
    }
    v.zeroize();
}

const PORTABLE: ThreefishTier = ThreefishTier::SoftThreefish(SoftThreefish);

/// `$rorx`: whether the BMI2 tier runs this width. At 256 and 512 bits,
/// RORX measured flat or slower: the rounds are bound by latency and by
/// spills, not by the copies it saves, and even detecting the tier
/// perturbs their register allocation.
macro_rules! threefish {
    (
        $(#[$doc:meta])* $name:ident, $words:literal, $bytes:literal, $params:ident, $cycle:literal,
        $rorx:literal
    ) => {
        $(#[$doc])*
        ///
        /// Wiped on drop (best effort).
        #[derive(Clone)]
        pub struct $name(Key<$words, $cycle>);

        const _: () = assert!($cycle == 2 * $params.passes + $words);

        impl $name {
            /// The block length in bytes, which is also the key length.
            pub const BLOCK_LEN: usize = $bytes;

            /// A key from its [`Self::BLOCK_LEN`] bytes, little-endian words.
            #[must_use]
            pub fn new(key: &[u8; $bytes]) -> Self {
                scrubbed::<{ stack::KEY }, _>(|| Self(Key::new(key)))
            }

            /// Encrypts `block` in place under `tweak`.
            pub fn encrypt_block(&self, tweak: &[u8; TWEAK_LEN], block: &mut [u8; $bytes]) {
                let tier = if $rorx { ThreefishTier::get() } else { PORTABLE };
                self.encrypt_with(tier, tweak, block);
            }

            /// Decrypts `block` in place under `tweak`.
            pub fn decrypt_block(&self, tweak: &[u8; TWEAK_LEN], block: &mut [u8; $bytes]) {
                let tier = if $rorx { ThreefishTier::get() } else { PORTABLE };
                self.decrypt_with(tier, tweak, block);
            }

            fn encrypt_with(
                &self,
                tier: ThreefishTier,
                tweak: &[u8; TWEAK_LEN],
                block: &mut [u8; $bytes],
            ) {
                let key = &self.0;
                scrubbed::<{ stack::SMALL_OP }, _>(|| {
                    on_words(block, |v| match tier {
                        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                        ThreefishTier::ThreefishBmi2(t) if $rorx => {
                            Self::encrypt_bmi2(t, key, tweak, v);
                        }
                        _ => encrypt(&$params, key, tweak, v),
                    });
                });
            }

            fn decrypt_with(
                &self,
                tier: ThreefishTier,
                tweak: &[u8; TWEAK_LEN],
                block: &mut [u8; $bytes],
            ) {
                let key = &self.0;
                scrubbed::<{ stack::SMALL_OP }, _>(|| {
                    on_words(block, |v| match tier {
                        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                        ThreefishTier::ThreefishBmi2(t) if $rorx => {
                            Self::decrypt_bmi2(t, key, tweak, v);
                        }
                        _ => decrypt(&$params, key, tweak, v),
                    });
                });
            }

            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            crate::platform::cpu::kernel! { ThreefishBmi2 =>
                fn encrypt_bmi2(
                    key: &Key<$words, $cycle>,
                    tweak: &[u8; TWEAK_LEN],
                    v: &mut [u64; $words],
                ) {
                    encrypt_rorx(&$params, key, tweak, v);
                }
            }

            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            crate::platform::cpu::kernel! { ThreefishBmi2 =>
                fn decrypt_bmi2(
                    key: &Key<$words, $cycle>,
                    tweak: &[u8; TWEAK_LEN],
                    v: &mut [u64; $words],
                ) {
                    decrypt_rorx(&$params, key, tweak, v);
                }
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
    P256,
    22,
    false
);
threefish!(
    /// A Threefish-512 key: 64-byte blocks, 72 rounds.
    Threefish512,
    8,
    64,
    P512,
    26,
    false
);
threefish!(
    /// A Threefish-1024 key: 128-byte blocks, 80 rounds.
    Threefish1024,
    16,
    128,
    P1024,
    36,
    true
);

#[cfg(test)]
mod tests;
