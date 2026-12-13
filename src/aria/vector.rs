//! ARIA byte-sliced, sixteen blocks per 128-bit lane, for every vector tier:
//! a 16x16 byte transpose puts byte `j` of each block in register `j`, so
//! each register takes one S-box and `A` is whole-register XORs and
//! renaming.
//!
//! With AES instructions, `SB1` is AESENCLAST (AESE) with a zero key and
//! `SB3` AESDECLAST (AESD); `SB2` and `SB4` add an affine map as byte
//! lookups of each nibble, after the first and before the second. Both
//! permute the bytes, so the blocks: the first by `ShiftRows`, the second by
//! `InvShiftRows`. A `ShiftRows²` shuffle before each AESDECLAST makes that
//! `ShiftRows` too, so every register moves the same way each round;
//! `ShiftRows` has order 4, and 14 rounds (192-bit keys) undo the remaining
//! `ShiftRows²` at the end. GFNI computes each S-box in place.

use super::{POST2, POST2_C, PRE4, PRE4_C};
use crate::block::Block;
use crate::block::affine::nibble_tables;
use crate::platform::zeroize::overwrite;

pub(super) const POST2_TABLES: [[u8; 16]; 2] = nibble_tables(POST2, POST2_C);
pub(super) const PRE4_TABLES: [[u8; 16]; 2] = nibble_tables(PRE4, PRE4_C);
/// Byte shuffle: `ShiftRows` twice, `out[r + 4c] = in[r + 4 ((c + 2r) mod
/// 4)]`. An involution.
pub(super) const SHIFT_ROWS2: [u8; 16] = [0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 5, 14, 7];

/// The last one to fifteen blocks, through sixteen zero-padded ones.
#[inline]
pub(super) fn tail(
    keys: &[Block],
    rest: &mut [Block],
    crypt: impl Fn(&[Block], &mut [[Block; 16]]),
) {
    if rest.is_empty() {
        return;
    }
    let mut set = [[[0; 16]; 16]];
    let [padded] = &mut set;
    padded
        .iter_mut()
        .zip(rest.iter())
        .for_each(|(d, s)| *d = *s);
    crypt(keys, &mut set);
    let [padded] = &set;
    rest.iter_mut().zip(padded).for_each(|(d, s)| *d = *s);
    overwrite(&mut set, [[[0; 16]; 16]]);
}

/// Registers in bit-reversed order (an involution): the transpose leaves
/// the blocks in that order across each register.
pub(super) const fn bit_reverse<T: Copy>(x: [T; 16]) -> [T; 16] {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
    ] = x;
    [
        a0, a8, a4, a12, a2, a10, a6, a14, a1, a9, a5, a13, a3, a11, a7, a15,
    ]
}

pub(super) const fn words<T: Copy>(x: [T; 16]) -> [[T; 4]; 4] {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
    ] = x;
    [
        [a0, a1, a2, a3],
        [a4, a5, a6, a7],
        [a8, a9, a10, a11],
        [a12, a13, a14, a15],
    ]
}

pub(super) const fn flatten<T: Copy>(x: [[T; 4]; 4]) -> [T; 16] {
    let [
        [a0, a1, a2, a3],
        [a4, a5, a6, a7],
        [a8, a9, a10, a11],
        [a12, a13, a14, a15],
    ] = x;
    [
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15,
    ]
}

/// One unpack round: `out[2i..2i + 2]` is the low and high unpack of
/// `x[i]` and `x[i + 8]`. Destructured, not a loop: LLVM leaves a loop over
/// 512-bit registers rolled and the whole state in memory.
#[inline]
pub(super) fn interleave<V: Copy>(x: [V; 16], unpack: impl Fn(V, V) -> [V; 2]) -> [V; 16] {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
    ] = x;
    let [
        [c0, c1],
        [c2, c3],
        [c4, c5],
        [c6, c7],
        [c8, c9],
        [c10, c11],
        [c12, c13],
        [c14, c15],
    ] = [
        unpack(a0, b0),
        unpack(a1, b1),
        unpack(a2, b2),
        unpack(a3, b3),
        unpack(a4, b4),
        unpack(a5, b5),
        unpack(a6, b6),
        unpack(a7, b7),
    ];
    [
        c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15,
    ]
}

/// Defines `$name`, `A` (§2.4.3) on the four words of a block (byte
/// `4w + k` is `x[w][k]`), as OpenSSL factors it: `M1`, each byte the XOR of
/// the other three in its word; `DW`, six word XORs; `DB`, a byte
/// permutation of words 1 to 3; `DW` again. 76 XORs. A macro so that each
/// width's copy has its target features: through a generic function, LLVM
/// called every vector XOR out of line.
macro_rules! diffusion {
    ($(#[$attr:meta])* fn $name:ident($v:ty, $xor:expr)) => {
        $(#[$attr])*
        fn $name(x: [[$v; 4]; 4]) -> [[$v; 4]; 4] {
            let xor = $xor;
            let word = |[a0, a1, a2, a3]: [$v; 4], [b0, b1, b2, b3]: [$v; 4]| {
                [xor(a0, b0), xor(a1, b1), xor(a2, b2), xor(a3, b3)]
            };
            // `DW`: T1 ^= T2, T2 ^= T3, T0 ^= T1, T3 ^= T1, T2 ^= T0, T1 ^= T2.
            let words = |[mut t0, mut t1, mut t2, mut t3]: [[$v; 4]; 4]| {
                t1 = word(t1, t2);
                t2 = word(t2, t3);
                t0 = word(t0, t1);
                t3 = word(t3, t1);
                t2 = word(t2, t0);
                t1 = word(t1, t2);
                [t0, t1, t2, t3]
            };
            let m1 = x.map(|[b0, b1, b2, b3]| {
                let sum = xor(xor(b0, b1), xor(b2, b3));
                [xor(sum, b0), xor(sum, b1), xor(sum, b2), xor(sum, b3)]
            });
            let [t0, [b0, b1, b2, b3], [c0, c1, c2, c3], [d0, d1, d2, d3]] = words(m1);
            words([t0, [b1, b0, b3, b2], [c2, c3, c0, c1], [d3, d2, d1, d0]])
        }
    };
}

pub(super) use diffusion;

/// A module of one register width's operations and S-boxes, then the rounds
/// (§2.3) on sets of `$n` blocks through them. `$ops` defines `V`, `LANES`
/// (128-bit lanes per register), `mask` (a 16-byte pattern in each lane),
/// `set1`, `xor`, `nibbles` (the low and high nibble of each byte),
/// `shuffle` (a byte lookup in each lane), `unpack8` to `unpack64` (the low and high
/// interleaves of each element size, per lane) and `load_lanes` /
/// `store_lanes`, register `i` holding blocks `LANES i` onwards, one per
/// lane. `$sboxes` defines `sb1` to `sb4` and `SHIFTED`, whether they move
/// the blocks by `ShiftRows`.
macro_rules! width {
    (
        $(#[$doc:meta])* $name:ident: $feature:literal, $n:literal,
        $ops:ident!($($arg:tt)*), $sboxes:ident!($($sarg:tt)*);
    ) => {
        $(#[$doc])*
        mod $name {
            use super::*;

            $ops!($feature, $($arg)*);
            $sboxes!($feature, $($sarg)*);

            const _: () = assert!($n == 16 * LANES);

            /// §2.3.1 on each set: `keys` holds the `n + 1` round keys of
            /// `n` rounds, `n` even.
            #[target_feature(enable = $feature)]
            pub(super) fn crypt(keys: &[Block], sets: &mut [[Block; $n]]) {
                for set in sets {
                    crypt_set(keys, set);
                }
            }

            /// Out of line: inside the loop over sets, LLVM hoists every
            /// round key's broadcasts and spills them, 8.5 KiB of stack.
            #[inline(never)]
            #[target_feature(enable = $feature)]
            fn crypt_set(keys: &[Block], set: &mut [Block; $n]) {
                let Some((last, rounds)) = keys.split_last() else {
                    return;
                };
                let Some((final_even, rounds)) = rounds.split_last() else {
                    return;
                };
                let mut x = load(set);
                // One `diffuse` call site, so that LLVM inlines it.
                for (key, odd) in rounds.iter().zip([true, false].into_iter().cycle()) {
                    let y = add_key(x, key);
                    x = diffuse(if odd { sl1(y) } else { sl2(y) });
                }
                x = add_key(sl2(add_key(x, final_even)), last);
                // 14 rounds.
                if SHIFTED && keys.len() == 15 {
                    let m = mask(&SHIFT_ROWS2);
                    x = x.map(|w| w.map(|v| shuffle(v, m)));
                }
                store(x, set);
            }

            /// Byte `j` of `key` across register `j`.
            #[target_feature(enable = $feature)]
            fn add_key(x: [[V; 4]; 4], key: &Block) -> [[V; 4]; 4] {
                let k = mask(key);
                let mut j = 0i8;
                x.map(|w| {
                    w.map(|v| {
                        let byte = shuffle(k, set1(j));
                        j = j.wrapping_add(1);
                        xor(v, byte)
                    })
                })
            }

            diffusion! {
                #[target_feature(enable = $feature)]
                fn diffuse(V, |a, b| xor(a, b))
            }

            #[target_feature(enable = $feature)]
            fn sl1(x: [[V; 4]; 4]) -> [[V; 4]; 4] {
                x.map(|[a, b, c, d]| [sb1(a), sb2(b), sb3(c), sb4(d)])
            }

            #[target_feature(enable = $feature)]
            fn sl2(x: [[V; 4]; 4]) -> [[V; 4]; 4] {
                x.map(|[a, b, c, d]| [sb3(a), sb4(b), sb1(c), sb2(d)])
            }

            /// The 16x16 byte transpose of each lane, as four rounds of
            /// unpacks of registers `i` and `i + 8`: register `j` takes byte
            /// `j` of each register, in [`bit_reverse`]d order.
            #[target_feature(enable = $feature)]
            fn transpose(x: [V; 16]) -> [V; 16] {
                let x = interleave(x, |a, b| unpack8(a, b));
                let x = interleave(x, |a, b| unpack16(a, b));
                let x = interleave(x, |a, b| unpack32(a, b));
                interleave(x, |a, b| unpack64(a, b))
            }

            #[target_feature(enable = $feature)]
            fn load(set: &[Block; $n]) -> [[V; 4]; 4] {
                let mut x = [set1(0); 16];
                for (v, lanes) in x.iter_mut().zip(set.as_chunks::<LANES>().0) {
                    *v = load_lanes(lanes);
                }
                words(transpose(x))
            }

            #[target_feature(enable = $feature)]
            fn store(x: [[V; 4]; 4], set: &mut [Block; $n]) {
                let x = bit_reverse(transpose(bit_reverse(flatten(x))));
                for (lanes, v) in set.as_chunks_mut::<LANES>().0.iter_mut().zip(x) {
                    *lanes = store_lanes(v);
                }
            }
        }
    };
}

pub(super) use width;

/// The S-boxes through `enc` (AESENCLAST or AESE, zero key) and `dec`
/// (AESDECLAST or AESD), the affine maps as nibble lookups.
macro_rules! aes_sboxes {
    ($feature:literal, |$y:ident| $enc:expr, |$z:ident| $dec:expr) => {
        const SHIFTED: bool = true;

        #[target_feature(enable = $feature)]
        fn enc($y: V) -> V {
            $enc
        }

        #[target_feature(enable = $feature)]
        fn dec($z: V) -> V {
            $dec
        }

        #[target_feature(enable = $feature)]
        fn sb1(x: V) -> V {
            enc(x)
        }

        #[target_feature(enable = $feature)]
        fn sb2(x: V) -> V {
            affine(enc(x), &POST2_TABLES)
        }

        #[target_feature(enable = $feature)]
        fn sb3(x: V) -> V {
            dec(shuffle(x, mask(&SHIFT_ROWS2)))
        }

        #[target_feature(enable = $feature)]
        fn sb4(x: V) -> V {
            dec(shuffle(affine(x, &PRE4_TABLES), mask(&SHIFT_ROWS2)))
        }

        #[target_feature(enable = $feature)]
        fn affine(x: V, [low, high]: &[[u8; 16]; 2]) -> V {
            let [lo, hi] = nibbles(x);
            xor(shuffle(mask(low), lo), shuffle(mask(high), hi))
        }
    };
}

pub(super) use aes_sboxes;
