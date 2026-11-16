//! IDEA (Lai and Massey, 1991; as in RFC 4880's OpenPGP and the ISO/IEC
//! 18033-3 text), for legacy protocols only.
//!
//! No tables: XOR, addition modulo `2^16` and multiplication modulo
//! `2^16 + 1`, which [`mul`] computes without branches.

use crate::block::BlockCipher64;
use crate::platform::zeroize::overwrite;

const SUBKEYS: usize = 52;

/// An IDEA key: the encryption and decryption subkeys. Wiped on drop (best
/// effort).
#[derive(Clone)]
pub(crate) struct Idea {
    enc: [u16; SUBKEYS],
    dec: [u16; SUBKEYS],
}

impl BlockCipher64 for Idea {
    fn new(key: &[u8]) -> Option<Self> {
        let key: &[u8; 16] = key.try_into().ok()?;
        let enc = encryption_keys(key);
        let dec = decryption_keys(&enc);
        Some(Self { enc, dec })
    }

    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        crypt(&self.enc, block)
    }

    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        crypt(&self.dec, block)
    }
}

impl Drop for Idea {
    fn drop(&mut self) {
        overwrite(&mut self.enc, [0; SUBKEYS]);
        overwrite(&mut self.dec, [0; SUBKEYS]);
    }
}

/// Eight rounds, then the output transformation, which undoes the last
/// round's swap of the middle words.
fn crypt(keys: &[u16; SUBKEYS], block: [u8; 8]) -> [u8; 8] {
    let mut x = [0u16; 4];
    for (word, pair) in x.iter_mut().zip(block.as_chunks::<2>().0) {
        *word = u16::from_be_bytes(*pair);
    }
    let (rounds, last) = keys.as_chunks::<6>();
    let [z1, z2, z3, z4] = <[u16; 4]>::try_from(last).unwrap_or_default();
    for &[k1, k2, k3, k4, k5, k6] in rounds {
        let [x1, x2, x3, x4] = x;
        let (x1, x2, x3, x4) = (
            mul(x1, k1),
            x2.wrapping_add(k2),
            x3.wrapping_add(k3),
            mul(x4, k4),
        );
        let t0 = mul(x1 ^ x3, k5);
        let t1 = mul((x2 ^ x4).wrapping_add(t0), k6);
        let t0 = t0.wrapping_add(t1);
        x = [x1 ^ t1, x3 ^ t1, x2 ^ t0, x4 ^ t0];
    }
    let [x1, x2, x3, x4] = x;
    let y = [
        mul(x1, z1),
        x3.wrapping_add(z2),
        x2.wrapping_add(z3),
        mul(x4, z4),
    ];
    let mut out = [0; 8];
    for (pair, word) in out.as_chunks_mut::<2>().0.iter_mut().zip(y) {
        *pair = word.to_be_bytes();
    }
    out
}

/// `a b mod 2^16 + 1`, where 0 stands for `2^16`.
fn mul(a: u16, b: u16) -> u16 {
    let widen = |x: u16| {
        let x = u64::from(x);
        x | (x.wrapping_sub(1) >> 63) << 16
    };
    let p = widen(a).wrapping_mul(widen(b));
    // `2^16 = -1`, so `hi 2^16 + lo = lo - hi`, in `(-2^16, 2^16)`.
    let r = (p & 0xffff).wrapping_sub(p >> 16);
    let r = r.wrapping_add((r >> 63).wrapping_mul(0x1_0001));
    let [low, high, ..] = r.to_le_bytes();
    u16::from_le_bytes([low, high])
}

/// `x^-1 mod 2^16 + 1`, as `x^(2^16 - 1)` (Fermat).
fn inverse(x: u16) -> u16 {
    (0..15).fold(x, |acc, _| mul(mul(acc, acc), x))
}

/// The key, then the key rotated left by 25 bits, and so on, cut into
/// 16-bit subkeys.
fn encryption_keys(key: &[u8; 16]) -> [u16; SUBKEYS] {
    let mut k = u128::from_be_bytes(*key);
    let mut z = [0; SUBKEYS];
    for chunk in z.chunks_mut(8) {
        let words = k.to_be_bytes();
        for (zi, pair) in chunk.iter_mut().zip(words.as_chunks::<2>().0) {
            *zi = u16::from_be_bytes(*pair);
        }
        k = k.rotate_left(25);
    }
    overwrite(&mut k, 0);
    z
}

/// Decryption round `i` takes encryption round `10 - i`'s keys: `Z1` and
/// `Z4` inverted, `Z2` and `Z3` negated (and swapped but for the first and
/// last), and round `9 - i`'s `Z5` and `Z6`.
fn decryption_keys(enc: &[u16; SUBKEYS]) -> [u16; SUBKEYS] {
    let mut dec = [0; SUBKEYS];
    let key = |round: usize, j: usize| {
        enc.get(round.wrapping_sub(1).wrapping_mul(6).wrapping_add(j))
            .copied()
            .unwrap_or(0)
    };
    for (i, out) in (1usize..).zip(dec.chunks_mut(6)) {
        let e = 10usize.wrapping_sub(i);
        let (z2, z3) = if i == 1 || i == 9 { (1, 2) } else { (2, 1) };
        let mut keys = [
            inverse(key(e, 0)),
            0u16.wrapping_sub(key(e, z2)),
            0u16.wrapping_sub(key(e, z3)),
            inverse(key(e, 3)),
            key(e.wrapping_sub(1), 4),
            key(e.wrapping_sub(1), 5),
        ];
        for (o, k) in out.iter_mut().zip(&keys) {
            *o = *k;
        }
        overwrite(&mut keys, [0; 6]);
    }
    dec
}

#[cfg(test)]
mod tests;
