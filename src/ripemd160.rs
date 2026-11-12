//! RIPEMD-160 (Dobbertin, Bosselaers and Preneel, FSE 1996; ISO/IEC
//! 10118-3), transcribed from the authors' pseudocode, for legacy protocols
//! only. Unbroken, but its 80-bit collision resistance is below today's
//! minimum. Only add, rotate and logic ops: constant time by construction.

use crate::platform::buffer::BlockBuffer;
use crate::platform::unroll;
use crate::platform::zeroize::overwrite;

const IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// `K(j)` and `K'(j)`, one per 16 steps.
const K: [u32; 5] = [
    0x0000_0000,
    0x5a82_7999,
    0x6ed9_eba1,
    0x8f1b_bcdc,
    0xa953_fd4e,
];
const K_PRIME: [u32; 5] = [
    0x50a2_8be6,
    0x5c4d_d124,
    0x6d70_3ef3,
    0x7a6d_76e9,
    0x0000_0000,
];

/// `r(j)` and `r'(j)`: the message word of each step.
const R: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, //
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, //
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, //
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, //
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const R_PRIME: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, //
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, //
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, //
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, //
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

/// `s(j)` and `s'(j)`: the rotation of each step.
const S: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, //
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, //
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, //
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, //
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const S_PRIME: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, //
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, //
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, //
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, //
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

/// The RIPEMD-160 engine. Wiped on drop (best effort): the state of a keyed
/// hash is secret.
#[derive(Clone)]
pub(crate) struct Ripemd160 {
    state: [u32; 5],
    /// Fills the padding after `state`, so that a copy carries no stale
    /// bytes (see `digest::State`).
    _fill: u32,
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Ripemd160 {
    pub(crate) const fn new() -> Self {
        Self {
            state: IV,
            _fill: 0,
            buffer: BlockBuffer::new(),
            total: 0,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total = self
            .total
            .wrapping_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let state = &mut self.state;
        self.buffer.update(data, |block| compress(state, block));
    }

    pub(crate) fn finish(mut self) -> [u8; 20] {
        // MD4's padding: a little-endian bit length.
        let (mut tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_le_bytes());
        for block in tail.get(..blocks).unwrap_or_default() {
            compress(&mut self.state, block);
        }
        overwrite(&mut tail, [[0; 64]; 2]);

        let mut out = [0; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_le_bytes();
        }
        out
    }
}

impl Drop for Ripemd160 {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 5]);
    }
}

/// `f(j, x, y, z)` for `j` in round `round = j / 16`.
const fn f(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

/// One step of either line: `v` holds `[A, B, C, D, E]`.
#[allow(clippy::many_single_char_names, reason = "the pseudocode's names")]
const fn step(v: [u32; 5], f: u32, word: u32, k: u32, s: u32) -> [u32; 5] {
    let [a, b, c, d, e] = v;
    let t = a
        .wrapping_add(f)
        .wrapping_add(word)
        .wrapping_add(k)
        .rotate_left(s)
        .wrapping_add(e);
    [e, t, b, c.rotate_left(10), d]
}

/// The pseudocode's loop body for one block: the left and right lines side
/// by side, then their combination into `h`.
#[allow(clippy::many_single_char_names, reason = "the pseudocode's names")]
fn compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let (mut left, mut right) = (*h, *h);
    unroll!(round in [0, 1, 2, 3, 4] {
        unroll!(step_in_round in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            let j = round.wrapping_mul(16).wrapping_add(step_in_round);
            let word = |r: &[usize; 80]| {
                let i = r.get(j).copied().unwrap_or(0);
                x.get(i).copied().unwrap_or(0)
            };
            let k = K.get(round).copied().unwrap_or(0);
            let k_prime = K_PRIME.get(round).copied().unwrap_or(0);
            let s = S.get(j).copied().unwrap_or(0);
            let s_prime = S_PRIME.get(j).copied().unwrap_or(0);
            let [_, b, c, d, _] = left;
            left = step(left, f(round, b, c, d), word(&R), k, s);
            // `f(79 - j, ...)`: the right line takes the rounds in reverse.
            let [_, b, c, d, _] = right;
            let f_prime = f(4usize.wrapping_sub(round), b, c, d);
            right = step(right, f_prime, word(&R_PRIME), k_prime, s_prime);
        });
    });
    let [a, b, c, d, e] = left;
    let [a2, b2, c2, d2, e2] = right;
    let [h0, h1, h2, h3, h4] = *h;
    *h = [
        h1.wrapping_add(c).wrapping_add(d2),
        h2.wrapping_add(d).wrapping_add(e2),
        h3.wrapping_add(e).wrapping_add(a2),
        h4.wrapping_add(a).wrapping_add(b2),
        h0.wrapping_add(b).wrapping_add(c2),
    ];
    overwrite(&mut x, [0; 16]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::hex;

    fn ripemd160(msg: &[u8]) -> [u8; 20] {
        let mut h = Ripemd160::new();
        h.update(msg);
        h.finish()
    }

    /// The authors' test vectors (homes.esat.kuleuven.be/~bosselae/ripemd160).
    #[test]
    fn authors_vectors() {
        let digits = "1234567890".repeat(8);
        let million = "a".repeat(1_000_000);
        let mut cases = std::vec![
            ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
            ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
            ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
            ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
            ),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "b0e20b6e3116640286ed3a87a5713079b21f5189",
            ),
            (&digits, "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
        ];
        if !cfg!(miri) {
            cases.push((&million, "52783243c1697bdbe16d37f97f68f08325dc1528"));
        }
        for (msg, expected) in cases {
            assert_eq!(ripemd160(msg.as_bytes()).to_vec(), hex(expected));
        }
    }

    /// Random messages in two random pieces hash as in one.
    #[test]
    fn incremental_matches_one_shot() {
        for _ in 0..32 {
            let msg: std::vec::Vec<u8> = (0..rand::random_range(0..300))
                .map(|_| rand::random())
                .collect();
            let cut = rand::random_range(0..=msg.len());
            let mut h = Ripemd160::new();
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            assert_eq!(h.finish(), ripemd160(&msg));
        }
    }
}
