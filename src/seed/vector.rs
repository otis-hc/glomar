//! SEED on four blocks per 128-bit lane, for every vector tier: as for SM4,
//! a 4x4 transpose of words in each lane puts word `k` of four blocks in
//! register `k` (`L0`, `L1`, `R0`, `R1`), and the rounds run on whole
//! registers. Two sets run interleaved, as each `G` waits on the last.
//!
//! `G`'s S-boxes (see [`super`]) are GFNI's affine maps around its
//! inversion, or nibble lookups into AES's field, AESENCLAST (AESE) with a
//! zero key, then both output maps the same way; an `InvShiftRows` shuffle
//! before the AES instruction undoes its `ShiftRows`. Both ways, the two
//! outputs are blended per byte. The mix is three byte rotations and masks.

use super::{POST0, POST0_C, POST1, POST1_C, PRE};
use crate::block::affine::nibble_tables;

/// Byte shuffles. Lanes hold each big-endian word as a native one.
pub(super) const ROTL8: [u8; 16] = [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];
pub(super) const ROTL16: [u8; 16] = [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13];
pub(super) const ROTL24: [u8; 16] = [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12];
/// AES's `InvShiftRows`, which undoes the `ShiftRows` of AESENCLAST and
/// AESE.
pub(super) const INV_SHIFT_ROWS: [u8; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];
/// Bytes 1 and 3 of each word, which take `S1`.
pub(super) const ODD_BYTES: [u8; 16] = [
    0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff, 0, 0xff,
];

pub(super) const PRE_TABLES: [[u8; 16]; 2] = nibble_tables(PRE, 0);
pub(super) const POST0_TABLES: [[u8; 16]; 2] = nibble_tables(POST0, POST0_C);
pub(super) const POST1_TABLES: [[u8; 16]; 2] = nibble_tables(POST1, POST1_C);

/// A module of one register width's operations and S-boxes, then the 16
/// rounds (§2) on `K` sets of `$n` blocks at a time through them. `$ops`
/// defines `V`, `mask` (a 16-byte pattern in each lane), `set1`, `xor`,
/// `and`, `add`, `nibbles` (the low and high nibble of each byte),
/// `shuffle` (a byte lookup in each lane),
/// `select` (bitwise `m ? a : b`) and `load`/`store` of `$n` blocks as
/// transposed big-endian words; `$sboxes` defines `sboxes`, `S0` on bytes
/// 0 and 2 of each word and `S1` on bytes 1 and 3.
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

            #[target_feature(enable = $feature)]
            pub(super) fn crypt<const K: usize>(
                round_keys: &[u32; 32],
                chunks: &mut [[[Block; $n]; K]],
            ) {
                // In place, not through `map`: at opt-levels `s` and `z` each
                // `map` stays a call with a fresh array, past SEED-GCM's stack
                // wipe on 512-bit registers.
                for chunk in chunks {
                    let mut x = [[set1(0); 4]; K];
                    for (x, set) in x.iter_mut().zip(chunk.iter()) {
                        *x = load(set);
                    }
                    let mut t = [[set1(0); 2]; K];
                    for [k0, k1] in round_keys.as_chunks::<2>().0 {
                        let (k0, k1) = (set1(*k0), set1(*k1));
                        // F (§2.1) stage by stage across the sets.
                        for (t, [_, _, r0, r1]) in t.iter_mut().zip(&x) {
                            let c = xor(*r0, k0);
                            *t = [c, xor(xor(c, *r1), k1)];
                        }
                        for [_, d] in &mut t {
                            *d = g(*d);
                        }
                        for [c, t1] in &mut t {
                            *c = g(add(*c, *t1));
                        }
                        for [t0, t1] in &mut t {
                            *t1 = g(add(*t1, *t0));
                        }
                        for [t0, t1] in &mut t {
                            *t0 = add(*t0, *t1);
                        }
                        for (set, [t0, t1]) in x.iter_mut().zip(&t) {
                            let [l0, l1, r0, r1] = *set;
                            *set = [r0, r1, xor(l0, *t0), xor(l1, *t1)];
                        }
                    }
                    // The last round does not swap: the output is `R || L`.
                    for (set, xi) in chunk.iter_mut().zip(x) {
                        let [l0, l1, r0, r1] = xi;
                        *set = store([r0, r1, l0, l1]);
                    }
                }
            }

            /// `G` (§2.2) on each word.
            #[target_feature(enable = $feature)]
            fn g(x: V) -> V {
                let y = sboxes(x);
                let [m0, m1, m2, m3] = MIX;
                xor(
                    xor(and(y, set1(m0)), and(shuffle(y, mask(&ROTL8)), set1(m1))),
                    xor(
                        and(shuffle(y, mask(&ROTL16)), set1(m2)),
                        and(shuffle(y, mask(&ROTL24)), set1(m3)),
                    ),
                )
            }
        }
    };
}

pub(super) use width;

/// The S-boxes through `enc` (AESENCLAST or AESE, zero key) between nibble
/// lookups.
macro_rules! aes_sboxes {
    ($feature:literal, |$y:ident| $enc:expr) => {
        #[target_feature(enable = $feature)]
        fn enc($y: V) -> V {
            $enc
        }

        #[target_feature(enable = $feature)]
        fn sboxes(x: V) -> V {
            let lookup = |[lo, hi]: [V; 2], [low, high]: &[[u8; 16]; 2]| {
                xor(shuffle(mask(low), lo), shuffle(mask(high), hi))
            };
            let s = enc(shuffle(
                lookup(nibbles(x), &PRE_TABLES),
                mask(&INV_SHIFT_ROWS),
            ));
            let s = nibbles(s);
            let (y0, y1) = (lookup(s, &POST0_TABLES), lookup(s, &POST1_TABLES));
            select(mask(&ODD_BYTES), y1, y0)
        }
    };
}

pub(super) use aes_sboxes;
