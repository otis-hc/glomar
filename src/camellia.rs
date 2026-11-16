//! Camellia (RFC 3713), for legacy protocols (OpenPGP, TLS's
//! `TLS_*_CAMELLIA_*` suites) only.
//!
//! Constant time without tables: the S-boxes are computed rather than looked
//! up. Camellia's specification (NTT and Mitsubishi, §4.5) defines `s1` as
//! `h(g(f(0xc5 ^ x))) ^ 0x6e`, `g` an inversion in GF(2^8) written over
//! GF(2^4); `s2`, `s3` and `s4` rotate `s1`'s output or input. The eight
//! S-boxes of one F-function run together, a byte per lane of a `u64`.

use crate::block::{Block, BlockCipher};
use crate::platform::zeroize::{Zeroize, overwrite};

/// RFC 3713 §2.2's `Sigma1` to `Sigma6`.
const SIGMA: [u64; 6] = [
    0xa09e_667f_3bcc_908b,
    0xb67a_e858_4caa_73b2,
    0xc6ef_372f_e94f_82be,
    0x54ff_53a5_f1d3_6f1c,
    0x10e5_27fa_de68_2d1d,
    0xb056_88c2_b3e6_c1fd,
];

#[derive(Clone, Copy)]
enum Source {
    Kl,
    Kr,
    Ka,
    Kb,
}

#[derive(Clone, Copy)]
enum Half {
    /// `>> 64`.
    High,
    /// `& MASK64`.
    Low,
}

use Half::{High, Low};
use Source::{Ka, Kb, Kl, Kr};

/// RFC 3713 §2.2's 64-bit subkeys for 128-bit keys, each a half of a
/// source rotated left, in the order encryption uses them: `kw1`, `kw2`,
/// `k1`-`k6`, `ke1`, `ke2`, `k7`-`k12`, `ke3`, `ke4`, `k13`-`k18`, `kw3`,
/// `kw4`.
const SUBKEYS_128: [(Source, u32, Half); 26] = [
    (Kl, 0, High),
    (Kl, 0, Low),
    (Ka, 0, High),
    (Ka, 0, Low),
    (Kl, 15, High),
    (Kl, 15, Low),
    (Ka, 15, High),
    (Ka, 15, Low),
    (Ka, 30, High),
    (Ka, 30, Low),
    (Kl, 45, High),
    (Kl, 45, Low),
    (Ka, 45, High),
    (Kl, 60, Low),
    (Ka, 60, High),
    (Ka, 60, Low),
    (Kl, 77, High),
    (Kl, 77, Low),
    (Kl, 94, High),
    (Kl, 94, Low),
    (Ka, 94, High),
    (Ka, 94, Low),
    (Kl, 111, High),
    (Kl, 111, Low),
    (Ka, 111, High),
    (Ka, 111, Low),
];

/// The same for 192- and 256-bit keys: `kw1`, `kw2`, `k1`-`k6`, `ke1`,
/// `ke2`, `k7`-`k12`, `ke3`, `ke4`, `k13`-`k18`, `ke5`, `ke6`, `k19`-`k24`,
/// `kw3`, `kw4`.
const SUBKEYS_256: [(Source, u32, Half); 34] = [
    (Kl, 0, High),
    (Kl, 0, Low),
    (Kb, 0, High),
    (Kb, 0, Low),
    (Kr, 15, High),
    (Kr, 15, Low),
    (Ka, 15, High),
    (Ka, 15, Low),
    (Kr, 30, High),
    (Kr, 30, Low),
    (Kb, 30, High),
    (Kb, 30, Low),
    (Kl, 45, High),
    (Kl, 45, Low),
    (Ka, 45, High),
    (Ka, 45, Low),
    (Kl, 60, High),
    (Kl, 60, Low),
    (Kr, 60, High),
    (Kr, 60, Low),
    (Kb, 60, High),
    (Kb, 60, Low),
    (Kl, 77, High),
    (Kl, 77, Low),
    (Ka, 77, High),
    (Ka, 77, Low),
    (Kr, 94, High),
    (Kr, 94, Low),
    (Ka, 94, High),
    (Ka, 94, Low),
    (Kl, 111, High),
    (Kl, 111, Low),
    (Kb, 111, High),
    (Kb, 111, Low),
];

const MAX_SUBKEYS: usize = SUBKEYS_256.len();

/// An expanded Camellia key: the subkeys in encryption order and in
/// decryption order. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Camellia {
    encrypt: [u64; MAX_SUBKEYS],
    decrypt: [u64; MAX_SUBKEYS],
    len: usize,
}

impl BlockCipher for Camellia {
    fn new(key: &[u8]) -> Option<Self> {
        // §2.2: KL and KR.
        let (mut kl, mut kr) = match key.len() {
            16 => (be128(key), 0),
            24 => {
                let right = u128::from(be64(key.get(16..)?));
                (be128(key), right << 64 | (!right & u128::from(u64::MAX)))
            }
            32 => (be128(key), be128(key.get(16..)?)),
            _ => return None,
        };
        let [s1, s2, s3, s4, s5, s6] = SIGMA;
        let mut ka = feistel_pair(kl ^ kr, s1, s2);
        ka = feistel_pair(ka ^ kl, s3, s4);
        let mut kb = feistel_pair(ka ^ kr, s5, s6);

        let table: &[(Source, u32, Half)] = if key.len() == 16 {
            &SUBKEYS_128
        } else {
            &SUBKEYS_256
        };
        let mut out = Self {
            encrypt: [0; MAX_SUBKEYS],
            decrypt: [0; MAX_SUBKEYS],
            len: table.len(),
        };
        for (k, &(source, rotation, half)) in out.encrypt.iter_mut().zip(table) {
            let source = match source {
                Kl => kl,
                Kr => kr,
                Ka => ka,
                Kb => kb,
            };
            let (high, low) = halves(source.rotate_left(rotation));
            *k = match half {
                High => high,
                Low => low,
            };
        }
        // §2.3.3: decryption runs the subkeys backwards, but each
        // whitening pair keeps its order.
        let used = out.encrypt.get(..out.len).unwrap_or_default();
        for (d, &e) in out.decrypt.iter_mut().zip(used.iter().rev()) {
            *d = e;
        }
        let last = out.len.wrapping_sub(2);
        swap_pair(out.decrypt.get_mut(..2).unwrap_or_default());
        swap_pair(out.decrypt.get_mut(last..out.len).unwrap_or_default());
        overwrite(&mut kl, 0);
        overwrite(&mut kr, 0);
        overwrite(&mut ka, 0);
        overwrite(&mut kb, 0);
        Some(out)
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        let keys = self.encrypt.get(..self.len).unwrap_or_default();
        for block in blocks {
            *block = crypt(keys, *block);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        let keys = self.decrypt.get(..self.len).unwrap_or_default();
        for block in blocks {
            *block = crypt(keys, *block);
        }
    }
}

impl Drop for Camellia {
    fn drop(&mut self) {
        self.encrypt.zeroize();
        self.decrypt.zeroize();
    }
}

const fn swap_pair(pair: &mut [u64]) {
    if let [a, b] = pair {
        core::mem::swap(a, b);
    }
}

/// Two Feistel rounds of the key schedule (§2.2) on `x`.
fn feistel_pair(x: u128, s1: u64, s2: u64) -> u128 {
    let (mut d1, mut d2) = halves(x);
    d2 ^= f_function(d1, s1);
    d1 ^= f_function(d2, s2);
    u128::from(d1) << 64 | u128::from(d2)
}

/// §2.3: whitening, rounds in groups of six with an FL/FLINV layer between
/// groups, and whitening again, the subkeys `k` taken in order. The block
/// comes out as `D2 || D1`.
fn crypt(k: &[u64], block: Block) -> Block {
    let (mut d1, mut d2) = halves(u128::from_be_bytes(block));
    let ([kw1, kw2], rest) = take2(k);
    d1 ^= kw1;
    d2 ^= kw2;
    let (body, [kw3, kw4]) = take2_last(rest);
    // Six round keys and the FL pair after them; the last group has no FL.
    for group in body.chunks(8) {
        let (rounds, fl_keys) = group.split_at(group.len().min(6));
        for &[ka, kb] in rounds.as_chunks::<2>().0 {
            d2 ^= f_function(d1, ka);
            d1 ^= f_function(d2, kb);
        }
        if let [ke1, ke2] = *fl_keys {
            d1 = fl(d1, ke1);
            d2 = fl_inv(d2, ke2);
        }
    }
    d2 ^= kw3;
    d1 ^= kw4;
    (u128::from(d2) << 64 | u128::from(d1)).to_be_bytes()
}

/// §2.4.1, with §2.4.4's S-boxes and §2.4.5's P-function. With `l = t1 ||
/// .. || t4` and `r = t5 || .. || t8`, P's byte equations come out of four
/// word steps as `z'1 || .. || z'4 = r` and `z'5 || .. || z'8 = l`.
fn f_function(input: u64, key: u64) -> u64 {
    let (mut l, mut r) = split32(s_boxes(input ^ key));
    l ^= r.rotate_left(8);
    r ^= l.rotate_left(16);
    l ^= r.rotate_right(8);
    r ^= l.rotate_right(8);
    u64::from(r) << 32 | u64::from(l)
}

/// §2.4.2.
fn fl(input: u64, key: u64) -> u64 {
    let ((mut x1, mut x2), (k1, k2)) = (split32(input), split32(key));
    x2 ^= (x1 & k1).rotate_left(1);
    x1 ^= x2 | k2;
    u64::from(x1) << 32 | u64::from(x2)
}

/// §2.4.3.
fn fl_inv(input: u64, key: u64) -> u64 {
    let ((mut y1, mut y2), (k1, k2)) = (split32(input), split32(key));
    y1 ^= y2 | k2;
    y2 ^= (y1 & k1).rotate_left(1);
    u64::from(y1) << 32 | u64::from(y2)
}

/// The low bit of each byte lane.
const LSB: u64 = 0x0101_0101_0101_0101;
/// The low nibble of each byte lane.
const LOW: u64 = 0x0f0f_0f0f_0f0f_0f0f;
/// Byte lanes `t1` to `t8`, most significant first, take `s1`, `s2`, `s3`,
/// `s4`, `s2`, `s3`, `s4`, `s1`.
const S2_LANES: u64 = 0x00ff_0000_ff00_0000;
const S3_LANES: u64 = 0x0000_ff00_00ff_0000;
const S4_LANES: u64 = 0x0000_00ff_0000_ff00;

/// The eight S-boxes of the F-function at once: `s4` rotates its input
/// left, `s2` its output left and `s3` its output right, by one bit.
fn s_boxes(x: u64) -> u64 {
    let x = blend(x, rotl1(x), S4_LANES);
    let y = s1(x);
    blend(blend(y, rotl1(y), S2_LANES), rotr1(y), S3_LANES)
}

/// `s1` on each byte lane.
fn s1(x: u64) -> u64 {
    h(g(f(x ^ 0xc5c5_c5c5_c5c5_c5c5))) ^ 0x6e6e_6e6e_6e6e_6e6e
}

/// Bit `a_i` of each lane, `a1` the most significant, in the lane's bit 0.
const fn bit(x: u64, i: u32) -> u64 {
    (x >> 8u32.wrapping_sub(i)) & LSB
}

/// The lane bytes `b1 || ... || b8`, from bits in each lane's bit 0.
fn from_bits(b: [u64; 8]) -> u64 {
    b.iter().fold(0, |out, &bit| out << 1 | bit)
}

/// The specification's linear `f`.
fn f(x: u64) -> u64 {
    let a = |i| bit(x, i);
    from_bits([
        a(6) ^ a(2),
        a(7) ^ a(1),
        a(8) ^ a(5) ^ a(3),
        a(8) ^ a(3),
        a(7) ^ a(4),
        a(5) ^ a(2),
        a(8) ^ a(1),
        a(6) ^ a(4),
    ])
}

/// The specification's linear `h`.
fn h(x: u64) -> u64 {
    let a = |i| bit(x, i);
    from_bits([
        a(5) ^ a(6) ^ a(2),
        a(6) ^ a(2),
        a(7) ^ a(4),
        a(8) ^ a(2),
        a(7) ^ a(3),
        a(8) ^ a(1),
        a(5) ^ a(1),
        a(6) ^ a(3),
    ])
}

/// The specification's `g`, inversion (with `1/0 = 0`) in GF(2^8). A lane
/// `a1 || ... || a8` is `x + y α`, `x = a8 + a7 β + a6 β^2 + a5 β^3` and
/// `y` likewise from `a4 .. a1`, in GF(2^4) = GF(2)\[β\]/(β^4 + β + 1). Over
/// GF(2^4), `α^2 = α + q` with `q = β^3 + 1` (derived from the
/// specification's `α^8 + α^6 + α^5 + α^3 + 1 = 0` and `β = α^238`, and
/// checked against every entry of RFC 3713's `SBOX1`), so
/// `(x + y α)^-1 = ((x + y) + y α) / N`, with norm `N = x^2 + xy + q y^2`
/// and `1/N = N^14`. Squaring is linear, so only four products are general
/// ones; the last computes both nibbles of the result at once.
fn g(v: u64) -> u64 {
    const Q: u64 = 0x0909_0909_0909_0909;
    let (x, y) = (v & LOW, (v >> 4) & LOW);
    let norm = gf16_square(x) ^ gf16_mul(x, y) ^ gf16_mul(gf16_square(y), Q);
    let n2 = gf16_square(norm);
    let n4 = gf16_square(n2);
    let n8 = gf16_square(n4);
    let inverse = gf16_mul(gf16_mul(n8, n4), n2);
    gf16_mul(x ^ y | y << 4, inverse)
}

/// Products in GF(2^4) = GF(2)\[β\]/(β^4 + β + 1), shift and add with masks:
/// each nibble of `a` times the low nibble of `b`'s lane.
fn gf16_mul(mut a: u64, b: u64) -> u64 {
    const NIBBLE_LSB: u64 = 0x1111_1111_1111_1111;
    let mut product = 0;
    for i in 0..4 {
        let mask = ((b >> i) & LSB).wrapping_mul(0xff);
        product ^= a & mask;
        // `a β`: β^4 = β + 1.
        let carry = (a >> 3) & NIBBLE_LSB;
        a = ((a << 1) & 0xeeee_eeee_eeee_eeee) ^ carry.wrapping_mul(0x03);
    }
    product
}

/// The low nibble of each lane squared: `(a0 + a1 β + a2 β^2 + a3 β^3)^2 =
/// (a0 + a2) + a2 β + (a1 + a3) β^2 + a3 β^3`.
const fn gf16_square(a: u64) -> u64 {
    let (a0, a1, a2, a3) = (a & LSB, (a >> 1) & LSB, (a >> 2) & LSB, (a >> 3) & LSB);
    (a0 ^ a2) | a2 << 1 | (a1 ^ a3) << 2 | a3 << 3
}

/// Each byte lane rotated left by one bit.
const fn rotl1(x: u64) -> u64 {
    ((x << 1) & !LSB) | ((x >> 7) & LSB)
}

/// Each byte lane rotated right by one bit.
const fn rotr1(x: u64) -> u64 {
    ((x >> 1) & !(LSB << 7)) | ((x << 7) & (LSB << 7))
}

/// `b` in the lanes of `mask`, `a` elsewhere.
const fn blend(a: u64, b: u64, mask: u64) -> u64 {
    (a & !mask) | (b & mask)
}

fn be64(bytes: &[u8]) -> u64 {
    bytes.first_chunk().map_or(0, |b| u64::from_be_bytes(*b))
}

fn be128(bytes: &[u8]) -> u128 {
    bytes.first_chunk().map_or(0, |b| u128::from_be_bytes(*b))
}

/// `(x >> 64, x & MASK64)`.
fn halves(x: u128) -> (u64, u64) {
    let bytes = x.to_be_bytes();
    let (high, low) = bytes.split_at(8);
    (be64(high), be64(low))
}

/// `(x >> 32, x & MASK32)`.
const fn split32(x: u64) -> (u32, u32) {
    let bytes = x.to_be_bytes();
    match bytes.split_first_chunk::<4>() {
        Some((high, low)) => match low.first_chunk::<4>() {
            Some(low) => (u32::from_be_bytes(*high), u32::from_be_bytes(*low)),
            None => (0, 0),
        },
        None => (0, 0),
    }
}

/// The first two subkeys and the rest.
const fn take2(k: &[u64]) -> ([u64; 2], &[u64]) {
    match k.split_first_chunk() {
        Some((&first, rest)) => (first, rest),
        None => ([0; 2], &[]),
    }
}

/// All but the last two subkeys, and those two.
const fn take2_last(k: &[u64]) -> (&[u64], [u64; 2]) {
    match k.split_last_chunk() {
        Some((rest, &last)) => (rest, last),
        None => (&[], [0; 2]),
    }
}

#[cfg(test)]
mod tests;
