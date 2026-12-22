//! Magma on AVX-512 VBMI (Intel Intrinsics Guide): sixteen blocks in a pair
//! of registers, the high words in one and the low in the other, a word to
//! each dword. VPADDD adds the key. Each nibble indexes, with the byte's
//! place in its word, a table of four S-boxes that VPERMB looks up, and
//! VPROLD rotates.

use super::{BLOCK_LEN, Block, RoundKeys, SBOXES, pass, passes};
use crate::block::Direction;
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m512i, _mm512_add_epi32, _mm512_or_si512, _mm512_permutex2var_epi8, _mm512_permutexvar_epi8,
    _mm512_rol_epi32, _mm512_set1_epi8, _mm512_set1_epi32, _mm512_setzero_si512, _mm512_srli_epi16,
    _mm512_ternarylogic_epi32, _mm512_xor_si512,
};
use crate::platform::simd::{load_blocks64, load_u8x64, load512, store_blocks64};
use crate::platform::zeroize::overwrite;

const PAIR: usize = 16;
type Pair = [Block; PAIR];

/// The S-boxes of the low nibbles, `π'_0`, `π'_2`, `π'_4` and `π'_6`, and
/// of the high ones, shifted into place: sixteen entries for each byte of a
/// word.
static SBOX_TABLES: [[[u8; 16]; 4]; 2] = {
    let mut out = [[[0; 16]; 4]; 2];
    let [low, high] = &mut out;
    let (mut low, mut high): (&mut [[u8; 16]], &mut [[u8; 16]]) = (low, high);
    let mut boxes: &[[u8; 16]] = &SBOXES;
    while let ([l, l_tail @ ..], [h, h_tail @ ..], [even, odd, rest @ ..]) = (low, high, boxes) {
        (*l, *h) = (*even, high_nibbles(odd));
        (low, high, boxes) = (l_tail, h_tail, rest);
    }
    out
};

const fn high_nibbles(sbox: &[u8; 16]) -> [u8; 16] {
    let mut out = *sbox;
    let mut rest: &mut [u8] = &mut out;
    while let [x, tail @ ..] = rest {
        *x = *x << 4;
        rest = tail;
    }
    out
}

/// VPERMT2B's indexes into eight blocks and the next eight: the high words,
/// then the low ones, as little-endian dwords.
static GATHER: [[u8; 64]; 2] = indexes(false);

/// Back, from the high words and then the low ones: the first eight
/// blocks, then the next.
static SCATTER: [[u8; 64]; 2] = indexes(true);

const fn indexes(scatter: bool) -> [[u8; 64]; 2] {
    let mut out = [[0; 64]; 2];
    let (mut rest, mut half): (&mut [[u8; 64]], u8) = (&mut out, 0);
    while let [table, tail @ ..] = rest {
        let (mut bytes, mut n): (&mut [u8], u8) = (table, 0);
        while let [byte, bytes_tail @ ..] = bytes {
            // Byte `3 - n % 4` of a word, as blocks are big-endian.
            *byte = if scatter {
                (n & 4) << 4 | half << 5 | (n >> 3) << 2 | (!n & 3)
            } else {
                (n & 0x3c) << 1 | half << 2 | (!n & 3)
            };
            (bytes, n) = (bytes_tail, n.wrapping_add(1));
        }
        (rest, half) = (tail, half.wrapping_add(1));
    }
    out
}

cpu::kernel! { MagmaAvx512 =>
    pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        crypt_with(keys, direction, blocks);
    }
}

/// The registers every round reads.
#[derive(Clone, Copy)]
struct Tables {
    low: __m512i,
    high: __m512i,
    nibble: __m512i,
    /// Each byte's place in its word, above its nibble.
    place: __m512i,
}

#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
fn crypt_with(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
    let keys = keys.map(|key| _mm512_set1_epi32(key.cast_signed()));
    let [low, high] = &SBOX_TABLES;
    let tables = Tables {
        low: load512(low),
        high: load512(high),
        nibble: _mm512_set1_epi8(0x0f),
        place: _mm512_set1_epi32(0x3020_1000),
    };
    let (pairs, rest) = blocks.as_chunks_mut::<PAIR>();
    let (fours, narrow) = pairs.as_chunks_mut::<4>();
    for four in fours {
        crypt_pairs(&keys, &tables, direction, four);
    }
    let (twos, one) = narrow.as_chunks_mut::<2>();
    for two in twos {
        crypt_pairs(&keys, &tables, direction, two);
    }
    for one in one.as_chunks_mut::<1>().0 {
        crypt_pairs(&keys, &tables, direction, one);
    }
    if !rest.is_empty() {
        let mut pair = [[[0; BLOCK_LEN]; PAIR]];
        let [padded] = &mut pair;
        padded
            .iter_mut()
            .zip(rest.iter())
            .for_each(|(d, s)| *d = *s);
        crypt_pairs(&keys, &tables, direction, &mut pair);
        let [padded] = &pair;
        rest.iter_mut().zip(padded).for_each(|(d, s)| *d = *s);
        overwrite(&mut pair, [[[0; BLOCK_LEN]; PAIR]]);
    }
}

/// `K` pairs, their rounds interleaved.
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
#[inline]
fn crypt_pairs<const K: usize>(
    keys: &[__m512i; 8],
    tables: &Tables,
    direction: Direction,
    pairs: &mut [Pair; K],
) {
    let [to_high, to_low] = GATHER.each_ref().map(|i| load_u8x64(i));
    let mut words = [[_mm512_setzero_si512(); 2]; K];
    for (words, pair) in words.iter_mut().zip(pairs.iter()) {
        if let ([first, second], _) = pair.as_chunks::<8>() {
            let (a, b) = (load_blocks64(first), load_blocks64(second));
            *words = [
                _mm512_permutex2var_epi8(a, to_high, b),
                _mm512_permutex2var_epi8(a, to_low, b),
            ];
        }
    }
    for backwards in passes(direction) {
        for key in pass(keys, backwards) {
            for [high, low] in &mut words {
                (*high, *low) = (*low, _mm512_xor_si512(*high, g(*low, *key, tables)));
            }
        }
    }
    // The last round does not swap.
    let [to_first, to_second] = SCATTER.each_ref().map(|i| load_u8x64(i));
    for ([low, high], pair) in words.iter().zip(pairs) {
        if let ([first, second], _) = pair.as_chunks_mut::<8>() {
            *first = store_blocks64(_mm512_permutex2var_epi8(*high, to_first, *low));
            *second = store_blocks64(_mm512_permutex2var_epi8(*high, to_second, *low));
        }
    }
}

/// `g[k]` (RFC 8891 §4.2).
#[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
#[inline]
fn g(x: __m512i, key: __m512i, tables: &Tables) -> __m512i {
    let sum = _mm512_add_epi32(x, key);
    // `a & b | c`: the nibble, with its byte's place.
    let index = |nibbles| _mm512_ternarylogic_epi32::<0xea>(nibbles, tables.nibble, tables.place);
    let low = _mm512_permutexvar_epi8(index(sum), tables.low);
    let high = _mm512_permutexvar_epi8(index(_mm512_srli_epi16::<4>(sum)), tables.high);
    _mm512_rol_epi32::<11>(_mm512_or_si512(low, high))
}
