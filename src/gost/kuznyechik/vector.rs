//! Kuznyechik on byte shuffles, for every vector tier, two ways:
//!
//! - Sixteen blocks per 128-bit lane, byte `j` of each in register `j`. The
//!   shift register keeps each byte's nibbles beside it, so a step looks a
//!   coefficient's product up in two shuffles.
//! - One block, for the modes that chain and the last few of a batch: `L` as
//!   a matrix. Bit `t` of each byte selects, by AND, a constant for each of
//!   the 16 rotations that together give every byte of the output.

use super::{matrix, mul};

/// `c` times each low, then each high nibble.
pub(super) const fn products(c: u8) -> [[u8; 16]; 2] {
    let (mut low, mut high) = ([0; 16], [0; 16]);
    let (mut lows, mut highs): (&mut [u8], &mut [u8]) = (&mut low, &mut high);
    let mut x = 0u8;
    while let ([l, l_rest @ ..], [h, h_rest @ ..]) = (lows, highs) {
        *l = mul(c, x);
        *h = mul(c, x << 4);
        (lows, highs, x) = (l_rest, h_rest, x.wrapping_add(1));
    }
    [low, high]
}

/// By register `r`, bit `t` from the top and lane, for rotation
/// `d = LANES r + lane`: byte `i` is what bit `t` of byte `i` adds to byte `i - d`.
pub(super) type Selected<const REGS: usize, const LANES: usize> = [[[[u8; 16]; LANES]; 8]; REGS];

pub(super) const fn selected<const REGS: usize, const LANES: usize>() -> Selected<REGS, LANES> {
    let mut out = [[[[0; 16]; LANES]; 8]; REGS];
    let mut rest: &mut [[u8; 16]] = out.as_flattened_mut().as_flattened_mut();
    let mut n = 0u32;
    let bits = LANES.trailing_zeros();
    while let [constants, tail @ ..] = rest {
        let t = n.wrapping_shr(bits) & 7;
        let register = n.wrapping_shr(bits.wrapping_add(3));
        let lane = n & 1u32.wrapping_shl(bits).wrapping_sub(1);
        let d = register.wrapping_shl(bits) | lane;
        let (mut bytes, mut i): (&mut [u8], u32) = (constants, 0);
        while let [byte, bytes_tail @ ..] = bytes {
            *byte = mul(0x80u8.wrapping_shr(t), matrix(i.wrapping_sub(d) & 15, i));
            (bytes, i) = (bytes_tail, i.wrapping_add(1));
        }
        (rest, n) = (tail, n.wrapping_add(1));
    }
    out
}

/// Byte shuffles, by register and lane as [`selected`]: `j` is `j + d mod
/// 16`.
pub(super) const fn rotations<const REGS: usize, const LANES: usize>() -> [[[u8; 16]; LANES]; REGS]
{
    let mut out = [[[0; 16]; LANES]; REGS];
    let mut rest: &mut [[u8; 16]] = out.as_flattened_mut();
    let mut d = 0u8;
    while let [rotation, tail @ ..] = rest {
        let (mut bytes, mut j): (&mut [u8], u8) = (rotation, d);
        while let [byte, bytes_tail @ ..] = bytes {
            *byte = j & 15;
            (bytes, j) = (bytes_tail, j.wrapping_add(1));
        }
        (rest, d) = (tail, d.wrapping_add(1));
    }
    out
}

/// Byte shuffle: reversed.
pub(super) const REVERSE: [u8; 16] = [15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0];

/// `crypt` and `expand` on the operations of [`crate::gost::simd`] in scope.
/// `$sum` adds a register's lanes, leaving the sum in each; from `$wide`
/// blocks on, a padded batch is faster than one at a time.
macro_rules! rounds {
    ($width:ident, $feature:literal, $wide:literal, $sum:expr) => {
        use super::super::shift_register;
        use super::*;
        use crate::gost::pi::tables;
        use crate::gost::simd::$width::*;

        const REGS: usize = 16 >> LANES.trailing_zeros();
        const BLOCKS: usize = 16 * LANES;
        static SELECTED: Selected<REGS, LANES> = selected();
        static ROTATIONS: [[[u8; 16]; LANES]; REGS] = rotations();
        /// Of 148, 32, 133, 16, 194, 192 and 251.
        static PRODUCTS: [[[u8; 16]; 2]; 7] = [
            products(148),
            products(32),
            products(133),
            products(16),
            products(194),
            products(192),
            products(251),
        ];

        vector_pi!($feature);
        vector_pi_inv!($feature);

        #[target_feature(enable = $feature)]
        fn pi(x: V) -> V {
            lookup2(&[tables::OMEGA_L, tables::OMEGA_R_EXP], pi_halves(x))
        }

        #[target_feature(enable = $feature)]
        pub(super) fn expand(key: &[u8; 32]) -> RoundKeys {
            crate::gost::kuznyechik::expand(key, |block| {
                let [out, ..] = store(linear_one(pi(splat(&block))));
                out
            })
        }

        #[target_feature(enable = $feature)]
        pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
            let (batches, rest) = blocks.as_chunks_mut::<BLOCKS>();
            for batch in batches {
                crypt_batch(keys, direction, batch);
            }
            if rest.len() < $wide {
                for block in rest {
                    *block = crypt_one(keys, direction, block);
                }
            } else {
                let mut batch = [[0; 16]; BLOCKS];
                batch
                    .iter_mut()
                    .zip(rest.iter())
                    .for_each(|(d, s)| *d = *s);
                crypt_batch(keys, direction, &mut batch);
                rest.iter_mut().zip(&batch).for_each(|(d, s)| *d = *s);
                overwrite(&mut batch, [[0; 16]; BLOCKS]);
            }
        }

        #[target_feature(enable = $feature)]
        fn crypt_one(keys: &RoundKeys, direction: Direction, block: &Block) -> Block {
            let mut x = splat(block);
            match direction {
                Direction::Encrypt => {
                    let [rounds @ .., last] = keys;
                    for key in rounds {
                        x = linear_one(pi(xor(x, splat(key))));
                    }
                    x = xor(x, splat(last));
                }
                Direction::Decrypt => {
                    let [first, rounds @ ..] = keys;
                    x = xor(shuffle(x, splat(&REVERSE)), splat(first));
                    for key in rounds {
                        x = xor(pi_inv(linear_one(x)), splat(key));
                    }
                    x = shuffle(x, splat(&REVERSE));
                }
            }
            let [out, ..] = store(x);
            out
        }

        /// `L` of the block in every lane.
        #[target_feature(enable = $feature)]
        #[inline]
        fn linear_one(mut x: V) -> V {
            let mut bits = [x; 8];
            for bit in &mut bits {
                *bit = top_bit8(x);
                x = add8(x, x);
            }
            let mut out = set1(0);
            for (selected, rotation) in SELECTED.iter().zip(&ROTATIONS) {
                let mut term = set1(0);
                for (bit, constants) in bits.iter().zip(selected) {
                    term = xor(term, and(*bit, load(constants)));
                }
                out = xor(out, shuffle(term, load(rotation)));
            }
            ($sum)(out)
        }

        #[target_feature(enable = $feature)]
        fn crypt_batch(keys: &RoundKeys, direction: Direction, blocks: &mut [Block; BLOCKS]) {
            let mut x = [set1(0); 16];
            let mut lanes = [[[0; 16]; LANES]; 16];
            for (at, sixteen) in blocks.as_chunks::<16>().0.iter().enumerate() {
                for (lanes, block) in lanes.iter_mut().zip(sixteen) {
                    if let Some(lane) = lanes.get_mut(at) {
                        *lane = *block;
                    }
                }
            }
            for (x, lanes) in x.iter_mut().zip(&lanes) {
                *x = load(lanes);
            }
            x = transpose(x);
            match direction {
                Direction::Encrypt => {
                    let [rounds @ .., last] = keys;
                    for key in rounds {
                        for (x, &k) in x.iter_mut().zip(key) {
                            *x = pi(xor(*x, set1(k)));
                        }
                        x = linear(x);
                    }
                    for (x, &k) in x.iter_mut().zip(last) {
                        *x = xor(*x, set1(k));
                    }
                }
                Direction::Decrypt => {
                    let [first, rounds @ ..] = keys;
                    x.reverse();
                    for (x, &k) in x.iter_mut().zip(first) {
                        *x = xor(*x, set1(k));
                    }
                    for key in rounds {
                        x = linear(x);
                        for (x, &k) in x.iter_mut().zip(key) {
                            *x = xor(pi_inv(*x), set1(k));
                        }
                    }
                    x.reverse();
                }
            }
            for (x, lanes) in transpose(x).iter().zip(&mut lanes) {
                *lanes = store(*x);
            }
            for (at, sixteen) in blocks.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                for (lanes, block) in lanes.iter().zip(sixteen) {
                    if let Some(lane) = lanes.get(at) {
                        *block = *lane;
                    }
                }
            }
            overwrite(&mut lanes, [[[0; 16]; LANES]; 16]);
        }

        /// `L` of every block. A place holds a byte and its nibbles.
        #[target_feature(enable = $feature)]
        #[inline]
        fn linear(x: [V; 16]) -> [V; 16] {
            let place = |x| {
                let [low, high] = nibbles(x);
                (x, low, high)
            };
            let [a15, a14, a13, a12, a11, a10, a9, a8, a7, a6, a5, a4, a3, a2, a1, a0] = x;
            let (mut a0, mut a1, mut a2, mut a3) = (place(a0), place(a1), place(a2), place(a3));
            let (mut a4, mut a5, mut a6, mut a7) = (place(a4), place(a5), place(a6), place(a7));
            let (mut a8, mut a9, mut a10, mut a11) =
                (place(a8), place(a9), place(a10), place(a11));
            let (mut a12, mut a13, mut a14, mut a15) =
                (place(a12), place(a13), place(a14), place(a15));
            let [c148, c32, c133, c16, c194, c192, c251] = &PRODUCTS;
            let product =
                |table: &[[u8; 16]; 2], a: (V, V, V), b: (V, V, V)| {
                    lookup2(table, [xor(a.1, b.1), xor(a.2, b.2)])
                };
            macro_rules! step {
                ($a0:ident, $a1:ident, $a2:ident, $a3:ident, $a4:ident, $a5:ident, $a6:ident,
                 $a7:ident, $a8:ident, $a9:ident, $a10:ident, $a11:ident, $a12:ident, $a13:ident,
                 $a14:ident, $a15:ident) => {
                    $a0 = place(xor(
                        xor(
                            xor(
                                xor($a0.0, xor($a7.0, $a9.0)),
                                lookup2(c251, [$a8.1, $a8.2]),
                            ),
                            xor(product(c148, $a1, $a15), product(c32, $a2, $a14)),
                        ),
                        xor(
                            xor(product(c133, $a3, $a13), product(c16, $a4, $a12)),
                            xor(product(c194, $a5, $a11), product(c192, $a6, $a10)),
                        ),
                    ));
                };
            }
            shift_register!(step: a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15);
            [
                a15.0, a14.0, a13.0, a12.0, a11.0, a10.0, a9.0, a8.0, a7.0, a6.0, a5.0, a4.0,
                a3.0, a2.0, a1.0, a0.0,
            ]
        }

        /// Byte `j` of register `i` to byte `i` of register `j`: each of
        /// four rounds rotates the 8-bit index of every byte by one.
        #[target_feature(enable = $feature)]
        #[inline]
        fn transpose(mut x: [V; 16]) -> [V; 16] {
            for _ in 0..4 {
                let mut next = x;
                let (low, high) = x.split_at(8);
                for ((pair, a), b) in next.as_chunks_mut::<2>().0.iter_mut().zip(low).zip(high) {
                    *pair = zip8(*a, *b);
                }
                x = next;
            }
            x
        }
    };
}

pub(super) use rounds;
