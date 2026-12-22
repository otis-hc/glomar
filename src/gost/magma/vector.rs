//! Magma on byte shuffles, for every vector tier, two ways:
//!
//! - Sixteen blocks per 128-bit lane, byte `j` of each in register `j`. The
//!   addition carries from byte to byte through compares with the key's
//!   complement, and each S-box lookup shifts by the rotation's last three
//!   bits; its other eight rename registers.
//! - Up to four blocks per lane, for the modes that chain and short calls:
//!   a word to each 32-bit element. Each S-box is a shuffle of its nibbles
//!   in every byte, with the bytes of the other three places set to `0x80`,
//!   which a shuffle reads as zero.

use super::{RoundKeys, SBOXES};

/// By place of a byte in its word: `0x80` in the bytes of the others.
pub(super) static PLACES: [[u8; 16]; 4] = {
    let mut out = [[0x80; 16]; 4];
    let (mut rest, mut place): (&mut [[u8; 16]], usize) = (&mut out, 0);
    while let [masks, tail @ ..] = rest {
        let (mut bytes, mut i): (&mut [u8], usize) = (masks, 0);
        while let [byte, bytes_tail @ ..] = bytes {
            if i & 3 == place {
                *byte = 0;
            }
            (bytes, i) = (bytes_tail, i.wrapping_add(1));
        }
        (rest, place) = (tail, place.wrapping_add(1));
    }
    out
};

/// By place of a byte in its word: the S-box of its low nibble, and of its
/// high one, shifted into place.
pub(super) static PLACE_SBOXES: [[[u8; 16]; 2]; 4] = {
    let mut out = [[[0; 16]; 2]; 4];
    let (mut rest, mut boxes): (&mut [[[u8; 16]; 2]], &[[u8; 16]]) = (&mut out, &SBOXES);
    while let ([[low, high], tail @ ..], [even, odd, boxes_tail @ ..]) = (rest, boxes) {
        *low = *even;
        let (mut bytes, mut values): (&mut [u8], &[u8]) = (high, odd);
        while let ([byte, bytes_tail @ ..], [value, values_tail @ ..]) = (bytes, values) {
            *byte = *value << 4;
            (bytes, values) = (bytes_tail, values_tail);
        }
        (rest, boxes) = (tail, boxes_tail);
    }
    out
};

/// By byte: the low nibble's S-box shifted left by 3, and what of the high
/// nibble's, shifted left by 7, stays in the byte and goes to the next.
pub(super) static LOOKUPS: [[[u8; 16]; 3]; 4] = {
    let mut out = [[[0; 16]; 3]; 4];
    let (mut rest, mut boxes): (&mut [[[u8; 16]; 3]], &[[u8; 16]]) = (&mut out, &SBOXES);
    while let ([[low, stay, carry], tail @ ..], [low_box, high_box, boxes_tail @ ..]) =
        (rest, boxes)
    {
        let (mut l, mut s, mut c): (&mut [u8], &mut [u8], &mut [u8]) = (low, stay, carry);
        let (mut lb, mut hb): (&[u8], &[u8]) = (low_box, high_box);
        while let (
            [l0, l_tail @ ..],
            [s0, s_tail @ ..],
            [c0, c_tail @ ..],
            [lb0, lb_tail @ ..],
            [hb0, hb_tail @ ..],
        ) = (l, s, c, lb, hb)
        {
            (*l0, *s0, *c0) = (*lb0 << 3, *hb0 << 7, *hb0 >> 1);
            (l, s, c, lb, hb) = (l_tail, s_tail, c_tail, lb_tail, hb_tail);
        }
        (rest, boxes) = (tail, boxes_tail);
    }
    out
};

/// Each key byte's addend, with the carry an all-ones "no carry" cancels,
/// and complement; the lowest byte first.
pub(super) fn key_bytes(keys: &RoundKeys) -> [[(u8, u8); 4]; 8] {
    keys.map(|key| {
        let [k0, k1, k2, k3] = key.to_le_bytes();
        [
            (k0, !k0),
            (k1.wrapping_add(1), !k1),
            (k2.wrapping_add(1), !k2),
            (k3.wrapping_add(1), !k3),
        ]
    })
}

/// `crypt` on the operations of [`crate::gost::simd`] in scope.
macro_rules! rounds {
    ($width:ident, $feature:literal) => {
        use super::*;
        use crate::gost::simd::$width::*;

        const BLOCKS: usize = 16 * LANES;
        const FEW: usize = 4 * LANES;

        #[target_feature(enable = $feature)]
        pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
            let (batches, rest) = blocks.as_chunks_mut::<BLOCKS>();
            if !batches.is_empty() || rest.len() > FEW {
                let mut bytes = key_bytes(keys);
                let mut round_keys = [[(set1(0), set1(0)); 4]; 8];
                for (round_key, bytes) in round_keys.iter_mut().zip(&bytes) {
                    for (k, &(addend, complement)) in round_key.iter_mut().zip(bytes) {
                        *k = (set1(addend), set1(complement));
                    }
                }
                overwrite(&mut bytes, [[(0, 0); 4]; 8]);
                for batch in batches {
                    crypt_batch(&round_keys, direction, batch);
                }
                if rest.len() > FEW {
                    let mut batch = [[0; BLOCK_LEN]; BLOCKS];
                    batch.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
                    crypt_batch(&round_keys, direction, &mut batch);
                    rest.iter_mut().zip(&batch).for_each(|(d, s)| *d = *s);
                    overwrite(&mut batch, [[0; BLOCK_LEN]; BLOCKS]);
                    return;
                }
            }
            if !rest.is_empty() {
                crypt_few(keys, direction, rest);
            }
        }

        #[target_feature(enable = $feature)]
        fn crypt_batch(
            keys: &[[(V, V); 4]; 8],
            direction: Direction,
            blocks: &mut [Block; BLOCKS],
        ) {
            let mut x = [set1(0); 8];
            for (x, lanes) in x.iter_mut().zip(blocks.as_chunks::<{ 2 * LANES }>().0) {
                *x = load(&pairs(lanes));
            }
            // Four of seven rounds, each rotating the 7-bit index of every
            // byte by one, take a block's bytes from the low three bits of
            // the index to the register's.
            for _ in 0..4 {
                x = interleave(x);
            }
            let [h3, h2, h1, h0, l3, l2, l1, l0] = x;
            let (mut high, mut low) = ([h0, h1, h2, h3], [l0, l1, l2, l3]);
            for backwards in passes(direction) {
                for key in pass(keys, backwards) {
                    for (h, g) in high.iter_mut().zip(g(&low, key)) {
                        *h = xor(*h, g);
                    }
                    core::mem::swap(&mut high, &mut low);
                }
            }
            // The last round does not swap.
            let ([l0, l1, l2, l3], [h0, h1, h2, h3]) = (high, low);
            x = [h3, h2, h1, h0, l3, l2, l1, l0];
            for _ in 0..3 {
                x = interleave(x);
            }
            for (x, lanes) in x.iter().zip(blocks.as_chunks_mut::<{ 2 * LANES }>().0) {
                for (pair, lane) in lanes.as_chunks_mut::<2>().0.iter_mut().zip(store(*x)) {
                    if let ([a, b], _) = lane.as_chunks::<8>() {
                        *pair = [*a, *b];
                    }
                }
            }
        }

        /// Up to [`FEW`] blocks, the high words in one register and the low
        /// in another.
        #[target_feature(enable = $feature)]
        fn crypt_few(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
            let mut words = [[[0; 16]; LANES]; 2];
            let [high, low] = &mut words;
            let places = high.as_flattened_mut().as_chunks_mut::<4>().0.iter_mut();
            let places = places.zip(low.as_flattened_mut().as_chunks_mut::<4>().0);
            for ((h, l), block) in places.zip(blocks.iter()) {
                let (a1, a0) = crate::block::halves64(*block);
                (*h, *l) = (a1.to_le_bytes(), a0.to_le_bytes());
            }
            let [mut high, mut low] = words.each_ref().map(|w| load(w));
            overwrite(&mut words, [[[0; 16]; LANES]; 2]);
            let mut bytes = keys.map(|key| {
                let mut lane = [0; 16];
                lane.as_chunks_mut::<4>().0.fill(key.to_le_bytes());
                lane
            });
            let round_keys = bytes.each_ref().map(|lane| splat(lane));
            overwrite(&mut bytes, [[0; 16]; 8]);
            for backwards in passes(direction) {
                for key in pass(&round_keys, backwards) {
                    (high, low) = (low, xor(high, g_few(low, *key)));
                }
            }
            // The last round does not swap.
            let mut words = [store(low), store(high)];
            let [high, low] = &words;
            let places = high.as_flattened().as_chunks::<4>().0.iter();
            let places = places.zip(low.as_flattened().as_chunks::<4>().0);
            for ((h, l), block) in places.zip(blocks) {
                *block = crate::block::join64(u32::from_le_bytes(*h), u32::from_le_bytes(*l));
            }
            overwrite(&mut words, [[[0; 16]; LANES]; 2]);
        }

        /// `g[k]` on words.
        #[target_feature(enable = $feature)]
        #[inline]
        fn g_few(x: V, key: V) -> V {
            let [low, high] = nibbles(add32(x, key));
            let mut out = set1(0);
            for (place, [low_box, high_box]) in PLACES.iter().zip(&PLACE_SBOXES) {
                let place = splat(place);
                out = xor(out, shuffle(splat(low_box), or(low, place)));
                out = xor(out, shuffle(splat(high_box), or(high, place)));
            }
            rotate32::<11, 21>(out)
        }

        /// `g[k]` (RFC 8891 §4.2).
        #[target_feature(enable = $feature)]
        #[inline]
        fn g([x0, x1, x2, x3]: &[V; 4], [k0, k1, k2, k3]: &[(V, V); 4]) -> [V; 4] {
            // Byte `i` carries if it is above the key's complement, or equal
            // to it with a carry in. An addend after the first has a one
            // that no carry in takes back.
            let no_carry = ge8(k0.1, *x0);
            let s0 = add8(*x0, k0.0);
            let s1 = add8(add8(*x1, k1.0), no_carry);
            let no_carry = andnot(andnot(no_carry, eq8(k1.1, *x1)), ge8(k1.1, *x1));
            let s2 = add8(add8(*x2, k2.0), no_carry);
            let no_carry = andnot(andnot(no_carry, eq8(k2.1, *x2)), ge8(k2.1, *x2));
            let s3 = add8(add8(*x3, k3.0), no_carry);

            let mut shifted = [(set1(0), set1(0)); 4];
            for ((out, s), [low, stay, carry]) in
                shifted.iter_mut().zip([s0, s1, s2, s3]).zip(&LOOKUPS)
            {
                let [l, h] = nibbles(s);
                *out = (
                    xor(shuffle(splat(low), l), shuffle(splat(stay), h)),
                    shuffle(splat(carry), h),
                );
            }
            let [(y0, c0), (y1, c1), (y2, c2), (y3, c3)] = shifted;
            [xor(y3, c2), xor(y0, c3), xor(y1, c0), xor(y2, c1)]
        }

        #[target_feature(enable = $feature)]
        #[inline]
        fn interleave([x0, x1, x2, x3, x4, x5, x6, x7]: [V; 8]) -> [V; 8] {
            let ([a, b], [c, d]) = (zip8(x0, x4), zip8(x1, x5));
            let ([e, f], [g, h]) = (zip8(x2, x6), zip8(x3, x7));
            [a, b, c, d, e, f, g, h]
        }

        /// Two blocks per lane.
        fn pairs(blocks: &[Block; 2 * LANES]) -> [[u8; 16]; LANES] {
            let mut out = [[0; 16]; LANES];
            for (lane, block) in out
                .as_flattened_mut()
                .as_chunks_mut()
                .0
                .iter_mut()
                .zip(blocks)
            {
                *lane = *block;
            }
            out
        }
    };
}

pub(super) use rounds;
