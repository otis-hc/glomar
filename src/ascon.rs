//! Ascon (NIST SP 800-232): the `Ascon-p` permutation, Ascon-AEAD128 and
//! Ascon-Hash256. Only 64-bit XOR, AND, NOT and rotations: constant time by
//! construction.
//!
//! Words load and store little-endian (Appendix A), so the byte string
//! `00 01 .. 07` is `S0 = 0x0706050403020100` and the padding bit after `n`
//! bytes is `1 << 8n`.

pub(crate) mod aead;
pub(crate) mod hash;

/// §2.1's state `S0 || S1 || S2 || S3 || S4`.
type State = [u64; 5];

/// Table 5's `const_0` to `const_15`.
const CONST: [u64; 16] = [
    0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
];

/// §3's `Ascon-p[ROUNDS]`: round `i` adds `const_{16 - ROUNDS + i}` (3).
fn permute<const ROUNDS: usize>(s: &mut State) {
    for &c in CONST.iter().skip(const { 16 - ROUNDS }) {
        round(s, c);
    }
}

/// `p_L ∘ p_S ∘ p_C`. The S-box is Figure 3's circuit.
const fn round(s: &mut State, c: u64) {
    let [mut x0, mut x1, mut x2, mut x3, mut x4] = *s;
    // §3.2.
    x2 ^= c;
    // §3.3.
    x0 ^= x4;
    x4 ^= x3;
    x2 ^= x1;
    let (t0, t1, t2, t3, t4) = (!x0 & x1, !x1 & x2, !x2 & x3, !x3 & x4, !x4 & x0);
    x0 ^= t1;
    x1 ^= t2;
    x2 ^= t3;
    x3 ^= t4;
    x4 ^= t0;
    x1 ^= x0;
    x0 ^= x4;
    x3 ^= x2;
    x2 = !x2;
    // §3.4, (8) to (12).
    *s = [
        x0 ^ x0.rotate_right(19) ^ x0.rotate_right(28),
        x1 ^ x1.rotate_right(61) ^ x1.rotate_right(39),
        x2 ^ x2.rotate_right(1) ^ x2.rotate_right(6),
        x3 ^ x3.rotate_right(10) ^ x3.rotate_right(17),
        x4 ^ x4.rotate_right(7) ^ x4.rotate_right(41),
    ];
}

const fn load(bytes: [u8; 8]) -> u64 {
    u64::from_le_bytes(bytes)
}

/// Algorithm 2's `pad(X, 8N)` of `bytes`, shorter than `N`: `0x01`, then
/// zeros.
fn padded<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    crate::platform::array::copy(&mut out, bytes);
    if let Some(byte) = out.get_mut(bytes.len()) {
        *byte = 0x01;
    }
    out
}

#[cfg(test)]
mod tests;
