//! MD5, transcribed from RFC 1321 §3.4, for legacy protocols only: its
//! collision resistance is broken (Wang and Yu, EUROCRYPT 2005; chosen
//! prefixes, Stevens et al., 2007). Only add, rotate and logic ops: constant
//! time by construction.

use crate::platform::buffer::BlockBuffer;
use crate::platform::unroll;
use crate::platform::zeroize::overwrite;

/// RFC 1321 §3.3.
const IV: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// RFC 1321 §3.4's `T[i]`, `floor(2^32 * abs(sin(i + 1)))`.
const T: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// The rotations of each round's four steps.
const S: [[u32; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// The MD5 engine. Wiped on drop (best effort): the state of a keyed hash
/// is secret.
#[derive(Clone)]
pub(crate) struct Md5 {
    state: [u32; 4],
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Md5 {
    pub(crate) const fn new() -> Self {
        Self {
            state: IV,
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

    pub(crate) fn finish(mut self) -> [u8; 16] {
        // §3.1 and §3.2: as SHA-1's, but the bit length is little-endian.
        let (mut tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_le_bytes());
        for block in tail.get(..blocks).unwrap_or_default() {
            compress(&mut self.state, block);
        }
        overwrite(&mut tail, [[0; 64]; 2]);

        let mut out = [0; 16];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_le_bytes();
        }
        out
    }
}

impl Drop for Md5 {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 4]);
    }
}

/// RFC 1321 §3.4. `v` holds `[a, b, c, d]`, rotated one place per step so
/// that `v[0]` is always the word being updated.
#[allow(clippy::many_single_char_names, reason = "RFC 1321's names")]
fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut x = [0u32; 16];
    for (word, bytes) in x.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut v = *state;
    unroll!(round in [0, 1, 2, 3] {
        unroll!(j in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            let i = round.wrapping_mul(16).wrapping_add(j);
            let [a, b, c, d] = v;
            let (f, k) = match round {
                0 => ((b & c) | (!b & d), i),
                1 => ((b & d) | (c & !d), i.wrapping_mul(5).wrapping_add(1)),
                2 => (b ^ c ^ d, i.wrapping_mul(3).wrapping_add(5)),
                _ => (c ^ (b | !d), i.wrapping_mul(7)),
            };
            let word = x.get(k & 15).copied().unwrap_or(0);
            let t = T.get(i).copied().unwrap_or(0);
            let s = S
                .get(round)
                .and_then(|s| s.get(j & 3))
                .copied()
                .unwrap_or(0);
            let sum = a.wrapping_add(f).wrapping_add(word).wrapping_add(t);
            v = [d, b.wrapping_add(sum.rotate_left(s)), b, c];
        });
    });
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
    overwrite(&mut x, [0; 16]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::hex;

    fn md5(msg: &[u8]) -> [u8; 16] {
        let mut h = Md5::new();
        h.update(msg);
        h.finish()
    }

    /// RFC 1321 §A.5's test suite.
    #[test]
    fn rfc1321_suite() {
        for (msg, expected) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(md5(msg.as_bytes()).to_vec(), hex(expected), "{msg:?}");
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
            let mut h = Md5::new();
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            assert_eq!(h.finish(), md5(&msg));
        }
    }
}
