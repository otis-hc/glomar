//! Twofish (Schneier, Kelsey, Whiting, Wagner, Hall and Ferguson, "Twofish:
//! A 128-Bit Block Cipher", 1998; section numbers are the paper's), for
//! legacy protocols (OpenPGP) only.
//!
//! Constant time without tables: fast Twofish precomputes its key-dependent
//! S-boxes and indexes them by secret bytes. Here `g` computes `h(X, S)`
//! every round, and `q0` and `q1` look up their 4-bit S-boxes by scanning
//! all 16 entries. Both `g` calls of a round run together, a byte per lane
//! of a `u64`.

use crate::block::{Block, BlockCipher};
use crate::platform::zeroize::{Zeroize, overwrite};

/// §4.3.5's 4-bit S-boxes `t0` to `t3` of `q0` and of `q1`.
const Q0: [[u8; 16]; 4] = [
    [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
    [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
    [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
    [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10],
];
const Q1: [[u8; 16]; 4] = [
    [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
    [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
    [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
    [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10],
];

/// §4.3.2's stages of `h`, in the order they apply: the permutation of
/// each of the word's bytes `0..=3`. The first stage runs only for 256-bit
/// keys, the second only for 192- and 256-bit keys.
const STAGE_K4: Layer = Layer::new([&Q1, &Q0, &Q0, &Q1]);
const STAGE_K3: Layer = Layer::new([&Q1, &Q1, &Q0, &Q0]);
const STAGE_1: Layer = Layer::new([&Q0, &Q1, &Q0, &Q1]);
const STAGE_0: Layer = Layer::new([&Q0, &Q0, &Q1, &Q1]);
const STAGE_OUT: Layer = Layer::new([&Q1, &Q0, &Q1, &Q0]);

/// §4.2's MDS matrix and §4.3's RS matrix.
const MDS: [[u8; 4]; 4] = [
    [0x01, 0xef, 0x5b, 0x5b],
    [0x5b, 0xef, 0xef, 0x01],
    [0xef, 0x5b, 0x01, 0xef],
    [0xef, 0x01, 0xef, 0x5b],
];
const RS: [[u8; 8]; 4] = [
    [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
    [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
    [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
    [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

/// The low bit of each byte lane.
const LSB: u64 = 0x0101_0101_0101_0101;
/// The low nibble of each byte lane.
const LOW: u64 = 0x0f0f_0f0f_0f0f_0f0f;
/// The low bit of each nibble.
const NIBBLE_LSB: u64 = 0x1111_1111_1111_1111;

/// An expanded Twofish key. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Twofish {
    /// §4.3.4's `K0` to `K39`.
    k: [u32; 40],
    /// §4.3's `S`, in `h`'s list order (`S_{k-1}` first), each word in both
    /// halves of a `u64`.
    s: [u64; 4],
    /// `k = N / 64`.
    words: usize,
}

impl BlockCipher for Twofish {
    fn new(key: &[u8]) -> Option<Self> {
        let words = match key.len() {
            16 => 2,
            24 => 3,
            32 => 4,
            _ => return None,
        };
        // §4.3: `Me`, `Mo` and `S`.
        let mut m = [0u32; 8];
        for (word, bytes) in m.iter_mut().zip(key.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let mut me_mo = [0u64; 4];
        for (pair, words) in me_mo.iter_mut().zip(m.as_chunks::<2>().0) {
            let [even, odd] = *words;
            *pair = u64::from(even) | u64::from(odd) << 32;
        }
        let mut out = Self {
            k: [0; 40],
            s: [0; 4],
            words,
        };
        let groups = key.as_chunks::<8>().0;
        for (s, group) in out.s.iter_mut().zip(groups.iter().rev()) {
            let word = u64::from(rs(*group));
            *s = word | word << 32;
        }

        // §4.3.4: `A_i = h(2iρ, Me)` and `h((2i + 1)ρ, Mo)` together.
        for (i, pair) in (0u8..).zip(out.k.as_chunks_mut::<2>().0) {
            let even = u64::from(i.wrapping_mul(2)).wrapping_mul(LSB) & 0xffff_ffff;
            let odd = u64::from(i.wrapping_mul(2).wrapping_add(1)).wrapping_mul(LSB) << 32;
            let (a, b) = h(even | odd, &me_mo, words);
            let b = b.rotate_left(8);
            *pair = [
                a.wrapping_add(b),
                a.wrapping_add(b.wrapping_mul(2)).rotate_left(9),
            ];
        }
        overwrite(&mut m, [0; 8]);
        me_mo.zeroize();
        Some(out)
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        for block in blocks {
            *block = self.encrypt(*block);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        for block in blocks {
            *block = self.decrypt(*block);
        }
    }
}

impl Twofish {
    fn key(&self, i: usize) -> u32 {
        self.k.get(i).copied().unwrap_or(0)
    }

    /// §4.1's `F`: `g(R0)` and `g(ROL(R1, 8))` in a PHT, plus the round's
    /// keys.
    fn f(&self, r0: u32, r1: u32, round: usize) -> (u32, u32) {
        let x = u64::from(r0) | u64::from(r1.rotate_left(8)) << 32;
        let (t0, t1) = h(x, &self.s, self.words);
        let k = round.wrapping_mul(2).wrapping_add(8);
        (
            t0.wrapping_add(t1).wrapping_add(self.key(k)),
            t0.wrapping_add(t1.wrapping_mul(2))
                .wrapping_add(self.key(k.wrapping_add(1))),
        )
    }

    /// §4: input whitening, 16 rounds, the last swap undone, output
    /// whitening.
    fn encrypt(&self, block: Block) -> Block {
        let mut r = block_words(&block);
        for (i, word) in r.iter_mut().enumerate() {
            *word ^= self.key(i);
        }
        for round in 0..16 {
            let [r0, r1, r2, r3] = r;
            let (f0, f1) = self.f(r0, r1, round);
            r = [(r2 ^ f0).rotate_right(1), r3.rotate_left(1) ^ f1, r0, r1];
        }
        let [r0, r1, r2, r3] = r;
        to_block([r2, r3, r0, r1], |i| self.key(i.wrapping_add(4)))
    }

    /// [`Self::encrypt`] run backwards.
    fn decrypt(&self, block: Block) -> Block {
        let [c0, c1, c2, c3] = block_words(&block);
        let mut r = [
            c2 ^ self.key(6),
            c3 ^ self.key(7),
            c0 ^ self.key(4),
            c1 ^ self.key(5),
        ];
        for round in (0..16).rev() {
            let [r0, r1, r2, r3] = r;
            let (f0, f1) = self.f(r2, r3, round);
            r = [r2, r3, r0.rotate_left(1) ^ f0, (r1 ^ f1).rotate_right(1)];
        }
        to_block(r, |i| self.key(i))
    }
}

impl Drop for Twofish {
    fn drop(&mut self) {
        overwrite(&mut self.k, [0; 40]);
        self.s.zeroize();
    }
}

/// The block as four little-endian words.
fn block_words(block: &Block) -> [u32; 4] {
    let mut out = [0; 4];
    for (word, bytes) in out.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    out
}

/// Each word xored with `key(i)`, little-endian.
fn to_block(words: [u32; 4], key: impl Fn(usize) -> u32) -> Block {
    let mut out = [0; 16];
    for (i, (bytes, word)) in out.as_chunks_mut::<4>().0.iter_mut().zip(words).enumerate() {
        *bytes = (word ^ key(i)).to_le_bytes();
    }
    out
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

/// §4.3's `RS` product of eight key bytes, in GF(2)\[x\]/w(x), `w(x) = x^8 +
/// x^6 + x^3 + x^2 + 1`, as `S_i = sum s_i,j 2^8j`.
fn rs(m: [u8; 8]) -> u32 {
    let mut s = [0u8; 4];
    for (s, row) in s.iter_mut().zip(&RS) {
        *s = row.iter().zip(m).fold(0, |acc, (&c, m)| {
            let mut product = 0;
            let mut a = m;
            for i in 0..8 {
                if (c >> i) & 1 == 1 {
                    product ^= a;
                }
                a = (a << 1) ^ (0u8.wrapping_sub(a >> 7) & 0x4d);
            }
            acc ^ product
        });
    }
    u32::from_le_bytes(s)
}

/// One stage of `q` permutations, as the tables [`scan`] reads: entry `i`
/// holds, in each byte lane, `t0[i]` (or `t2[i]`) in the high nibble and
/// `t1[i]` (or `t3[i]`) in the low one, for that lane's permutation.
struct Layer {
    t01: [u64; 16],
    t23: [u64; 16],
}

impl Layer {
    /// `qs[j]` permutes byte `j` of each word.
    const fn new(qs: [&[[u8; 16]; 4]; 4]) -> Self {
        let [a, b, c, d] = qs;
        let ((a01, a23), (b01, b23), (c01, c23), (d01, d23)) = (
            nibble_pairs(a),
            nibble_pairs(b),
            nibble_pairs(c),
            nibble_pairs(d),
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

#[cfg(test)]
mod tests;
