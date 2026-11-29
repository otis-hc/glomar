//! The portable tier: both `g` calls of a round together, a byte per lane
//! of a `u64`, and `q0` and `q1` looking up their 4-bit S-boxes by scanning
//! all 16 entries.

use super::{Q0, Q1, STAGES, block_words, to_block};
use crate::block::Block;

/// [`STAGES`] as the tables [`scan`] reads.
const STAGE_K4: Layer = Layer::new(STAGES[0]);
const STAGE_K3: Layer = Layer::new(STAGES[1]);
const STAGE_1: Layer = Layer::new(STAGES[2]);
const STAGE_0: Layer = Layer::new(STAGES[3]);
const STAGE_OUT: Layer = Layer::new(STAGES[4]);

/// §4.2's MDS matrix.
const MDS: [[u8; 4]; 4] = [
    [0x01, 0xef, 0x5b, 0x5b],
    [0x5b, 0xef, 0xef, 0x01],
    [0xef, 0x5b, 0x01, 0xef],
    [0xef, 0x01, 0xef, 0x5b],
];

/// The low bit of each byte lane.
const LSB: u64 = 0x0101_0101_0101_0101;
/// The low nibble of each byte lane.
const LOW: u64 = 0x0f0f_0f0f_0f0f_0f0f;
/// The low bit of each nibble.
const NIBBLE_LSB: u64 = 0x1111_1111_1111_1111;

/// §4.3.4's `K0` to `K39`: `A_i = h(2iρ, Me)` and `h((2i + 1)ρ, Mo)`
/// together, `me_mo` holding `Me` and `Mo` in its low and high halves.
pub(super) fn expand(me_mo: &[u64; 4], words: usize) -> [u32; 40] {
    let mut k = [0; 40];
    for (i, pair) in (0u8..).zip(k.as_chunks_mut::<2>().0) {
        let even = u64::from(i.wrapping_mul(2)).wrapping_mul(LSB) & 0xffff_ffff;
        let odd = u64::from(i.wrapping_mul(2).wrapping_add(1)).wrapping_mul(LSB) << 32;
        let (a, b) = h(even | odd, me_mo, words);
        *pair = super::subkeys(a, b);
    }
    k
}

/// §4.1's `F`: `g(R0)` and `g(ROL(R1, 8))` in a PHT, plus the round's
/// keys.
fn f(k: &[u32; 40], s: &[u64; 4], words: usize, r0: u32, r1: u32, round: usize) -> (u32, u32) {
    let x = u64::from(r0) | u64::from(r1.rotate_left(8)) << 32;
    let (t0, t1) = h(x, s, words);
    let i = round.wrapping_mul(2).wrapping_add(8);
    (
        t0.wrapping_add(t1).wrapping_add(super::key(k, i)),
        t0.wrapping_add(t1.wrapping_mul(2))
            .wrapping_add(super::key(k, i.wrapping_add(1))),
    )
}

/// §4: input whitening, 16 rounds, the last swap undone, output
/// whitening.
pub(super) fn encrypt(k: &[u32; 40], s: &[u64; 4], words: usize, block: Block) -> Block {
    let mut r = block_words(&block);
    for (i, word) in r.iter_mut().enumerate() {
        *word ^= super::key(k, i);
    }
    for round in 0..16 {
        let [r0, r1, r2, r3] = r;
        let (f0, f1) = f(k, s, words, r0, r1, round);
        r = [(r2 ^ f0).rotate_right(1), r3.rotate_left(1) ^ f1, r0, r1];
    }
    let [r0, r1, r2, r3] = r;
    to_block([r2, r3, r0, r1], |i| super::key(k, i.wrapping_add(4)))
}

/// [`encrypt`] run backwards.
pub(super) fn decrypt(k: &[u32; 40], s: &[u64; 4], words: usize, block: Block) -> Block {
    let [c0, c1, c2, c3] = block_words(&block);
    let key = |i| super::key(k, i);
    let mut r = [c2 ^ key(6), c3 ^ key(7), c0 ^ key(4), c1 ^ key(5)];
    for round in (0..16).rev() {
        let [r0, r1, r2, r3] = r;
        let (f0, f1) = f(k, s, words, r2, r3, round);
        r = [r2, r3, r0.rotate_left(1) ^ f0, (r1 ^ f1).rotate_right(1)];
    }
    to_block(r, key)
}

/// §4.3.2's `h` on two words at once, the low and high halves of `x`, each
/// with the list in the same half of `l`'s words; returns the two results.
fn h(x: u64, l: &[u64; 4], k: usize) -> (u32, u32) {
    let [l0, l1, l2, l3] = *l;
    let mut y = x;
    if k == 4 {
        y = q(y, &STAGE_K4) ^ l3;
    }
    if k >= 3 {
        y = q(y, &STAGE_K3) ^ l2;
    }
    y = q(y, &STAGE_1) ^ l1;
    y = q(y, &STAGE_0) ^ l0;
    mds(q(y, &STAGE_OUT))
}

/// The `MDS` product of each word of `y` (§4.2), with `Z = sum z_i 2^8i`.
fn mds(y: u64) -> (u32, u32) {
    let products = [y, gf256_mul_lanes(y, 0x5b), gf256_mul_lanes(y, 0xef)];
    let [p01, p5b, pef] = products.map(u64::to_le_bytes);
    let byte = |c: u8, i: usize| {
        let p = match c {
            0x01 => &p01,
            0x5b => &p5b,
            _ => &pef,
        };
        p.get(i).copied().unwrap_or(0)
    };
    let word = |base: usize| {
        let mut z = [0u8; 4];
        for (z, row) in z.iter_mut().zip(&MDS) {
            *z = (0..4)
                .zip(row)
                .fold(0, |acc, (i, &c)| acc ^ byte(c, base.wrapping_add(i)));
        }
        u32::from_le_bytes(z)
    };
    (word(0), word(4))
}

/// Each byte lane times the public constant `c` in GF(2)\[x\]/v(x), `v(x) =
/// x^8 + x^6 + x^5 + x^3 + 1` (§4.2).
fn gf256_mul_lanes(mut a: u64, c: u8) -> u64 {
    let mut product = 0;
    for i in 0..8 {
        if (c >> i) & 1 == 1 {
            product ^= a;
        }
        let carry = (a >> 7) & LSB;
        a = ((a << 1) & !LSB) ^ carry.wrapping_mul(0x69);
    }
    product
}

/// One stage of `q` permutations, as the tables [`scan`] reads: entry `i`
/// holds, in each byte lane, `t0[i]` (or `t2[i]`) in the high nibble and
/// `t1[i]` (or `t3[i]`) in the low one, for that lane's permutation.
struct Layer {
    t01: [u64; 16],
    t23: [u64; 16],
}

impl Layer {
    /// `q1[j]` says whether `q1` (else `q0`) permutes byte `j` of each word.
    const fn new(q1: [bool; 4]) -> Self {
        const fn q(q1: bool) -> &'static [[u8; 16]; 4] {
            if q1 { &Q1 } else { &Q0 }
        }
        let [a, b, c, d] = q1;
        let ((a01, a23), (b01, b23), (c01, c23), (d01, d23)) = (
            nibble_pairs(q(a)),
            nibble_pairs(q(b)),
            nibble_pairs(q(c)),
            nibble_pairs(q(d)),
        );
        Self {
            t01: lanes([&a01, &b01, &c01, &d01]),
            t23: lanes([&a23, &b23, &c23, &d23]),
        }
    }
}

/// `t0[i] << 4 | t1[i]` and `t2[i] << 4 | t3[i]` for each `i`.
const fn nibble_pairs(q: &[[u8; 16]; 4]) -> ([u8; 16], [u8; 16]) {
    let [t0, t1, t2, t3] = q;
    (pair(t0, t1), pair(t2, t3))
}

const fn pair(high: &[u8; 16], low: &[u8; 16]) -> [u8; 16] {
    let mut out = [0; 16];
    let (mut h, mut l, mut o): (&[u8], &[u8], &mut [u8]) = (high, low, &mut out);
    while let ([x, h_rest @ ..], [y, l_rest @ ..], [z, o_rest @ ..]) = (h, l, o) {
        *z = *x << 4 | *y;
        (h, l, o) = (h_rest, l_rest, o_rest);
    }
    out
}

/// Entry `i` holds `bytes[j][i]` in byte lanes `j` and `j + 4`.
const fn lanes(bytes: [&[u8; 16]; 4]) -> [u64; 16] {
    let mut out = [0; 16];
    let [b0, b1, b2, b3] = bytes;
    let mut rows = (b0.as_slice(), b1.as_slice(), b2.as_slice(), b3.as_slice());
    let mut entries: &mut [u64] = &mut out;
    while let (([x0, r0 @ ..], [x1, r1 @ ..], [x2, r2 @ ..], [x3, r3 @ ..]), [entry, rest @ ..]) =
        (rows, entries)
    {
        *entry = u64::from_le_bytes([*x0, *x1, *x2, *x3, *x0, *x1, *x2, *x3]);
        (rows, entries) = ((r0, r1, r2, r3), rest);
    }
    out
}

/// §4.3.5's `q` on each byte lane, `q0` or `q1` as the layer says.
fn q(x: u64, layer: &Layer) -> u64 {
    let (a0, b0) = ((x >> 4) & LOW, x & LOW);
    let (a1, b1) = mix(a0, b0);
    let t = scan(a1 << 4 | b1, &layer.t01);
    let (a2, b2) = ((t >> 4) & LOW, t & LOW);
    let (a3, b3) = mix(a2, b2);
    let t = scan(a3 << 4 | b3, &layer.t23);
    let (a4, b4) = ((t >> 4) & LOW, t & LOW);
    b4 << 4 | a4
}

/// `a ^ b` and `a ^ ROR4(b, 1) ^ 8a mod 16`, nibbles in each lane's low
/// half.
const fn mix(a: u64, b: u64) -> (u64, u64) {
    let ror4 = ((b >> 1) & 0x0707_0707_0707_0707) | ((b << 3) & 0x0808_0808_0808_0808);
    (a ^ b, a ^ ror4 ^ ((a << 3) & 0x0808_0808_0808_0808))
}

/// `table` looked up by each nibble of `v`: entry `i` holds every nibble's
/// output for input `i`. A tree of masked selects over all 16 entries, one
/// level per input bit, lowest first.
fn scan(v: u64, table: &[u64; 16]) -> u64 {
    let (mut entries, mut v) = (*table, v);
    for len in [8, 4, 2, 1] {
        let mask = (v & NIBBLE_LSB).wrapping_mul(0xf);
        v >>= 1;
        for i in 0..len {
            let pairs = entries.as_chunks::<2>().0;
            let [even, odd] = pairs.get(i).copied().unwrap_or_default();
            if let Some(entry) = entries.get_mut(i) {
                *entry = even ^ ((even ^ odd) & mask);
            }
        }
    }
    let [out, ..] = entries;
    out
}
