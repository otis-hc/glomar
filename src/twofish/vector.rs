//! What the vector tiers share. A register holds `[R0, ROL(R1, 8)]` of
//! each of its blocks (two per 128 bits), so one `g` pass computes both of
//! a round's `g` calls. `h` runs on nibbles: each byte's high nibble `a`
//! and low nibble `b` in their own registers, a 16-entry byte shuffle
//! (PSHUFB, TBL) looking up each `t_i`.
//!
//! Which of `q0` and `q1` a byte takes rides in a tag bit on its `a`: the
//! mix of §4.3.5 carries it from `a0` to `a1` and `b1`, the `q1` tables of
//! `t0` keep it on `a2`, and so on `a3` and `b3`; `t2` and `t3` drop it.
//! The key nibbles, XOR-ed in after each stage, add the next stage's tags.
//! On x86 the tag is bit 7, which PSHUFB reads as "zero", so a lookup is
//! `q0`'s table at the untagged bytes OR-ed with `q1`'s at the others; on
//! `AArch64` it is bit 4, which moves the index into `q1`'s half of a
//! 32-entry TBL.

use super::{Q0, Q1, STAGES};
use crate::platform::zeroize::overwrite;

#[cfg(target_feature = "sse2")]
pub(super) const TAG: u8 = 0x80;
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
pub(super) const TAG: u8 = 0x10;

/// `t0` to `t3`, each `q0`'s then `q1`'s; `q1`'s `t0` outputs tagged.
pub(super) const TABLES: [[[u8; 16]; 2]; 4] = {
    let [a0, a1, a2, a3] = Q0;
    let [b0, b1, b2, b3] = Q1;
    [[a0, tagged(b0)], [a1, b1], [a2, b2], [a3, b3]]
};

/// `ROR4(b, 1)` for each nibble `b`.
pub(super) const ROR4: [u8; 16] = {
    let mut out = [0; 16];
    let (mut i, mut rest): (u8, &mut [u8]) = (0, &mut out);
    while let [x, tail @ ..] = rest {
        *x = (i >> 1 | i << 3) & 0x0f;
        (i, rest) = (i.wrapping_add(1), tail);
    }
    out
};

/// `ROL(R1, 8)` of the odd words; the even ones as they are.
pub(super) const ROL8_ODD: [u8; 16] = [0, 1, 2, 3, 7, 4, 5, 6, 8, 9, 10, 11, 15, 12, 13, 14];

/// All ones in the odd words.
pub(super) const ODD: [u8; 16] = {
    let (z, f) = (0, 0xff);
    [z, z, z, z, f, f, f, f, z, z, z, z, f, f, f, f]
};

/// The products by `0x5b` and by `0xef` (§4.2), of each low nibble, then of
/// each high one.
pub(super) const MUL_5B: [[u8; 16]; 2] = [products(0x5b, 0), products(0x5b, 4)];
pub(super) const MUL_EF: [[u8; 16]; 2] = [products(0xef, 0), products(0xef, 4)];

/// Index that shuffles a byte to zero.
const Z: u8 = 0xff;

/// The MDS matrix (§4.2) as byte shuffles of the products: output byte `j`
/// of each word takes these input bytes. `0x01` once a row, `0x5b` and
/// `0xef` twice in some.
pub(super) const MDS_01: [u8; 16] = per_word([0, 3, 2, 1]);
pub(super) const MDS_5B: [[u8; 16]; 2] = [per_word([2, 0, 1, 3]), per_word([3, Z, Z, Z])];
pub(super) const MDS_EF: [[u8; 16]; 2] = [per_word([1, 1, 0, 0]), per_word([Z, 2, 3, 2])];

const fn tagged(t: [u8; 16]) -> [u8; 16] {
    let mut out = t;
    let mut rest: &mut [u8] = &mut out;
    while let [x, tail @ ..] = rest {
        *x |= TAG;
        rest = tail;
    }
    out
}

/// `c` times `i << shift` for each nibble `i`, in GF(2)\[x\]/v(x), `v(x) =
/// x^8 + x^6 + x^5 + x^3 + 1`.
const fn products(c: u8, shift: u32) -> [u8; 16] {
    let mut out = [0; 16];
    let (mut i, mut rest): (u8, &mut [u8]) = (0, &mut out);
    while let [x, tail @ ..] = rest {
        let (mut a, mut product, mut bit) = (i << shift, 0, 0u8);
        while bit < 8 {
            if (c >> bit) & 1 == 1 {
                product ^= a;
            }
            a = a << 1 ^ (0u8.wrapping_sub(a >> 7) & 0x69);
            bit = bit.wrapping_add(1);
        }
        *x = product;
        (i, rest) = (i.wrapping_add(1), tail);
    }
    out
}

/// `pattern`'s byte indices in each of the four words.
const fn per_word(pattern: [u8; 4]) -> [u8; 16] {
    const fn at(i: u8, word: u8) -> u8 {
        if i == Z { Z } else { i.wrapping_add(word) }
    }
    let [a, b, c, d] = pattern;
    [
        at(a, 0),
        at(b, 0),
        at(c, 0),
        at(d, 0),
        at(a, 4),
        at(b, 4),
        at(c, 4),
        at(d, 4),
        at(a, 8),
        at(b, 8),
        at(c, 8),
        at(d, 8),
        at(a, 12),
        at(b, 12),
        at(c, 12),
        at(d, 12),
    ]
}

/// `h`'s list `L` as the vector tiers XOR it in: after stage `t` of `k + 1`
/// (the last has none), word `L_{k-1-t}` split into high nibbles, tagged
/// for stage `t + 1`, and low ones. Even words take a list word's low half,
/// odd ones its high half. Wiped on drop (best effort).
#[derive(Clone)]
pub(super) struct Nibbles {
    /// The first stage's tags.
    pub(super) first: [u8; 16],
    pub(super) high: [[u8; 16]; 4],
    pub(super) low: [[u8; 16]; 4],
}

impl Nibbles {
    pub(super) fn new(l: &[u64; 4], words: usize) -> Self {
        let first = 4usize.wrapping_sub(words);
        let tags = |stage: usize| -> [u8; 16] {
            let q1 = STAGES.get(stage).copied().unwrap_or_default();
            core::array::from_fn(|i| {
                if q1.get(i & 3).copied().unwrap_or_default() {
                    TAG
                } else {
                    0
                }
            })
        };
        let mut out = Self {
            first: tags(first),
            high: [[0; 16]; 4],
            low: [[0; 16]; 4],
        };
        let stages = out.high.iter_mut().zip(&mut out.low);
        for (t, (high, low)) in (0..words).zip(stages) {
            let word = l
                .get(words.wrapping_sub(t).wrapping_sub(1))
                .copied()
                .unwrap_or(0);
            let bytes = word.to_le_bytes();
            let next = tags(first.wrapping_add(t).wrapping_add(1));
            for (i, ((high, low), tag)) in high.iter_mut().zip(low).zip(next).enumerate() {
                let byte = bytes.get(i & 7).copied().unwrap_or(0);
                *high = byte >> 4 ^ tag;
                *low = byte & 0x0f;
            }
        }
        out
    }
}

impl Drop for Nibbles {
    fn drop(&mut self) {
        overwrite(&mut self.high, [[0; 16]; 4]);
        overwrite(&mut self.low, [[0; 16]; 4]);
    }
}

/// The rounds, over a backend in scope: a vector type `V` of `BLOCKS`
/// blocks, `LANES` words and `PAIRS = LANES / 2` subkey pairs, and the
/// functions below on it. `shuffle(v, i)` takes byte `i` of `v`'s 128-bit
/// lane, or zero for an index of `0x80` and up; `lookup` is the tagged
/// `t_i` lookup (see [`self`]); `blend_odd(e, o)` takes `e`'s even words and
/// `o`'s odd ones; `split` and `join` move between bytes and nibbles;
/// `eight(a)` is `8a mod 16`. `load` and `store` move each block's words
/// `0, 1` and `2, 3` into and out of two registers.
macro_rules! rounds {
    ($feature:literal) => {
        use $crate::block::Block;
        use $crate::platform::zeroize::overwrite;
        use $crate::twofish::vector::{self as shared, Nibbles, TABLES};
        use $crate::twofish::{Twofish, key, subkeys};

        struct Keys {
            first: V,
            high: [V; 4],
            low: [V; 4],
        }

        #[target_feature(enable = $feature)]
        fn keys(n: &Nibbles) -> Keys {
            Keys {
                first: splat16(&n.first),
                high: n.high.each_ref().map(|b| splat16(b)),
                low: n.low.each_ref().map(|b| splat16(b)),
            }
        }

        /// §4.3.5's `a ^ b` and `a ^ ROR4(b, 1) ^ 8a mod 16`.
        #[target_feature(enable = $feature)]
        fn mix(a: V, b: V) -> (V, V) {
            let ror = shuffle(splat16(&shared::ROR4), b);
            (xor(a, b), xor(xor(a, ror), eight(a)))
        }

        /// `q` on each byte, from its high and low nibbles to the output's.
        #[target_feature(enable = $feature)]
        fn q(high: V, low: V) -> (V, V) {
            let [t0, t1, t2, t3] = &TABLES;
            let (a1, b1) = mix(high, low);
            let (a3, b3) = mix(lookup(t0, a1), lookup(t1, b1));
            (lookup(t3, b3), lookup(t2, a3))
        }

        /// §4.2's MDS product of each word.
        #[target_feature(enable = $feature)]
        fn mds(high: V, low: V) -> V {
            let product =
                |[l, h]: &[[u8; 16]; 2]| xor(shuffle(splat16(l), low), shuffle(splat16(h), high));
            let (p5b, pef) = (product(&shared::MUL_5B), product(&shared::MUL_EF));
            let [b0, b1] = &shared::MDS_5B;
            let [e0, e1] = &shared::MDS_EF;
            let z = xor(
                shuffle(join(high, low), splat16(&shared::MDS_01)),
                xor(shuffle(p5b, splat16(b0)), shuffle(p5b, splat16(b1))),
            );
            xor(z, xor(shuffle(pef, splat16(e0)), shuffle(pef, splat16(e1))))
        }

        /// §4.3.2's `h` of each word, then the MDS product: `g` with `K`
        /// key words.
        #[target_feature(enable = $feature)]
        fn g<const K: usize>(x: V, keys: &Keys) -> V {
            let (high, low) = split(x);
            let (mut high, mut low) = (xor(high, keys.first), low);
            for (kh, kl) in keys.high.iter().zip(&keys.low).take(K) {
                let (h, l) = q(high, low);
                (high, low) = (xor(h, *kh), xor(l, *kl));
            }
            let (high, low) = q(high, low);
            mds(high, low)
        }

        /// `K_i` in the even words and `K_{i+1}` in the odd ones.
        #[target_feature(enable = $feature)]
        fn key_pair(k: &[u32; 40], i: usize) -> V {
            splat64(u64::from(key(k, i)) | u64::from(key(k, i.wrapping_add(1))) << 32)
        }

        /// §4.1's `F` of `[R0, R1]`, in the even and odd words.
        #[target_feature(enable = $feature)]
        fn f<const K: usize>(x: V, keys: &Keys, round_keys: V) -> V {
            let t = g::<K>(shuffle(x, splat16(&shared::ROL8_ODD)), keys);
            let pht = add32(t, swap_pairs(t));
            add32(pht, add32(and(t, splat16(&shared::ODD)), round_keys))
        }

        /// §4 on `N` registers at once, or its inverse.
        #[target_feature(enable = $feature)]
        fn crypt<const K: usize, const N: usize>(
            key: &Twofish,
            keys: &Keys,
            blocks: &mut [[Block; BLOCKS]; N],
            decrypt: bool,
        ) {
            let k = &key.k;
            let mut state = blocks.each_ref().map(|b| load(b));
            if decrypt {
                for (low, high) in &mut state {
                    (*low, *high) = (xor(*high, key_pair(k, 6)), xor(*low, key_pair(k, 4)));
                }
                for round in (0..16usize).rev() {
                    let round_keys = key_pair(k, round.wrapping_mul(2).wrapping_add(8));
                    for (x, y) in &mut state {
                        let x1 = xor(blend_odd(rol1(*x), *x), f::<K>(*y, keys, round_keys));
                        (*x, *y) = (*y, blend_odd(x1, ror1(x1)));
                    }
                }
                for (x, y) in &mut state {
                    (*x, *y) = (xor(*x, key_pair(k, 0)), xor(*y, key_pair(k, 2)));
                }
            } else {
                for (low, high) in &mut state {
                    (*low, *high) = (xor(*low, key_pair(k, 0)), xor(*high, key_pair(k, 2)));
                }
                for round in 0..16usize {
                    let round_keys = key_pair(k, round.wrapping_mul(2).wrapping_add(8));
                    for (x, y) in &mut state {
                        let y1 = xor(blend_odd(*y, rol1(*y)), f::<K>(*x, keys, round_keys));
                        (*x, *y) = (blend_odd(ror1(y1), y1), *x);
                    }
                }
                for (x, y) in &mut state {
                    (*x, *y) = (xor(*y, key_pair(k, 4)), xor(*x, key_pair(k, 6)));
                }
            }
            for (block, (low, high)) in blocks.iter_mut().zip(state) {
                *block = store(low, high);
            }
        }

        /// Pairs of registers, then single ones, then the last blocks
        /// zero-padded into one.
        #[target_feature(enable = $feature)]
        fn run_k<const K: usize>(key: &Twofish, blocks: &mut [Block], decrypt: bool) {
            let keys = keys(&key.nibbles);
            let (sets, rest) = blocks.as_chunks_mut::<BLOCKS>();
            let (pairs, single) = sets.as_chunks_mut::<2>();
            for pair in pairs {
                crypt::<K, 2>(key, &keys, pair, decrypt);
            }
            for set in single.as_chunks_mut::<1>().0 {
                crypt::<K, 1>(key, &keys, set, decrypt);
            }
            if !rest.is_empty() {
                let mut padded = [[[0; 16]; BLOCKS]];
                let [set] = &mut padded;
                set.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
                crypt::<K, 1>(key, &keys, &mut padded, decrypt);
                let [set] = &padded;
                rest.iter_mut().zip(set).for_each(|(d, s)| *d = *s);
                overwrite(&mut padded, [[[0; 16]; BLOCKS]]);
            }
        }

        #[target_feature(enable = $feature)]
        pub(super) fn run(key: &Twofish, blocks: &mut [Block], decrypt: bool) {
            match key.words {
                2 => run_k::<2>(key, blocks, decrypt),
                3 => run_k::<3>(key, blocks, decrypt),
                _ => run_k::<4>(key, blocks, decrypt),
            }
        }

        /// §4.3.4's `K0` to `K39`, `PAIRS` at a time: the even words run
        /// `h(2iρ, Me)` and the odd ones `h((2i + 1)ρ, Mo)`.
        #[target_feature(enable = $feature)]
        fn expand_k<const K: usize>(me_mo: &Nibbles) -> [u32; 40] {
            let keys = keys(me_mo);
            let mut k = [0; 40];
            let sets = k.as_chunks_mut::<2>().0.as_chunks_mut::<PAIRS>().0;
            // `ρ·i` per lane, advanced in place: LLVM builds a fresh array of
            // them with VALIGND, which is not in Intel's DOIT list.
            let mut i = 0u32;
            let mut x = from_words(&core::array::from_fn(|_| {
                i = i.wrapping_add(1);
                i.wrapping_sub(1).wrapping_mul(0x0101_0101)
            }));
            let stride =
                splat64(u64::from(i.wrapping_mul(0x0101_0101)).wrapping_mul(0x1_0000_0001));
            for set in sets {
                let mut t = to_words(g::<K>(x, &keys));
                x = add32(x, stride);
                for (pair, [a, b]) in set.iter_mut().zip(t.as_chunks::<2>().0) {
                    *pair = subkeys(*a, *b);
                }
                overwrite(&mut t, [0; LANES]);
            }
            k
        }

        #[target_feature(enable = $feature)]
        pub(super) fn expand(me_mo: &Nibbles, words: usize) -> [u32; 40] {
            match words {
                2 => expand_k::<2>(me_mo),
                3 => expand_k::<3>(me_mo),
                _ => expand_k::<4>(me_mo),
            }
        }
    };
}
pub(super) use rounds;
