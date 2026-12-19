//! SM3 (GB/T 32905-2016, ISO/IEC 10118-3:2018), the Chinese national hash:
//! a 256-bit Merkle-Damgård hash with SHA-256's padding. Only add, rotate
//! and logic ops: constant time by construction.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;

use crate::platform::buffer::BlockBuffer;
use crate::platform::cpu::Sm3Tier;
use crate::platform::unroll;
use crate::platform::zeroize::overwrite;

const IV: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

/// `T_j` for rounds 0 to 15, and 16 to 63 (§4.2).
const T_EARLY: u32 = 0x79cc_4519;
const T_LATE: u32 = 0x7a87_9d8a;

#[derive(Clone)]
pub(crate) struct Sm3 {
    state: [u32; 8],
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Sm3 {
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
        let (state, tier) = (&mut self.state, Sm3Tier::get());
        self.buffer
            .update_runs(data, |blocks| compress_with(tier, state, blocks));
    }

    pub(crate) fn finish(mut self) -> [u8; 32] {
        // §5.1: SHA-256's padding, with a 64-bit big-endian bit length.
        let (mut tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_be_bytes());
        let tail_blocks = tail.get(..blocks).unwrap_or_default();
        compress_with(Sm3Tier::get(), &mut self.state, tail_blocks);
        overwrite(&mut tail, [[0; 64]; 2]);

        let mut out = [0; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

impl Drop for Sm3 {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 8]);
    }
}

fn compress_with(tier: Sm3Tier, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    match tier {
        Sm3Tier::SoftSm3(_) => compress(state, blocks),
        #[cfg(target_feature = "sse2")]
        Sm3Tier::Sm3Bmi2(t) => compress_bmi2(t, state, blocks),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        Sm3Tier::ArmSm3(t) => aarch64::compress(t, state, blocks),
    }
}

#[cfg(target_feature = "sse2")]
crate::platform::cpu::kernel! { Sm3Bmi2 =>
    fn compress_bmi2(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        compress_rorx(state, blocks);
    }
}

/// `T_j <<< j` (§5.3.3).
const T: [u32; 64] = {
    let mut t = [0; 64];
    let mut rest: &mut [u32] = &mut t;
    let mut j = 0;
    while let [tj, tail @ ..] = rest {
        *tj = if j < 16 { T_EARLY } else { T_LATE }.rotate_left(j);
        (rest, j) = (tail, j.wrapping_add(1));
    }
    t
};

const fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

const fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

/// `W_n` of the expansion (§5.3.2) into `w`, the last sixteen words, in
/// place of `W_{n-16}`.
#[inline]
fn expand(w: &mut [u32; 16], n: usize) {
    let at = |back: usize| w.get(n.wrapping_sub(back) & 15).copied().unwrap_or(0);
    let next = p1(at(16) ^ at(9) ^ at(3).rotate_left(15)) ^ at(13).rotate_left(7) ^ at(6);
    if let Some(word) = w.get_mut(n & 15) {
        *word = next;
    }
}

/// The compression function `CF` (§5.3) on each block. The rounds are
/// unrolled and the expansion runs four words ahead of them in a window of
/// sixteen, `W_{j+4}` before round `j` for `W'_j = W_j ^ W_{j+4}`.
///
/// A macro so that each tier gets its own copy, compiled with its
/// features: the body is too large for LLVM to inline into a kernel.
macro_rules! compress {
    ($(#[$attr:meta])* $name:ident) => {
        $(#[$attr])*
        fn $name(v: &mut [u32; 8], blocks: &[[u8; 64]]) {
            let mut w = [0u32; 16];
            for block in blocks {
                for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
                    *word = u32::from_be_bytes(*bytes);
                }
                let mut s = *v;
                unroll!(group in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
                    unroll!(i in [0, 1, 2, 3] {
                        let j = group.wrapping_mul(4).wrapping_add(i);
                        if j >= 12 {
                            expand(&mut w, j.wrapping_add(4));
                        }
                        let at = |k: usize| w.get(k & 15).copied().unwrap_or(0);
                        let (wj, wj4) = (at(j), at(j.wrapping_add(4)));
                        s = round(s, j < 16, T.get(j).copied().unwrap_or(0), wj, wj ^ wj4);
                    });
                });
                for (vi, si) in v.iter_mut().zip(s) {
                    *vi ^= si;
                }
            }
            overwrite(&mut w, [0; 16]);
        }
    };
}

compress!(compress);
#[cfg(target_feature = "sse2")]
compress!(
    #[target_feature(enable = "bmi1,bmi2")]
    compress_rorx
);

/// Round `j` with `t = T_j <<< j`; `early` for `j < 16`. Sums are ordered
/// so that the last add takes the value the previous round finished last.
#[inline]
#[allow(clippy::many_single_char_names, reason = "the standard's names")]
const fn round(s: [u32; 8], early: bool, t: u32, wj: u32, wj_prime: u32) -> [u32; 8] {
    let [a, b, c, d, e, f, g, h] = s;
    let a12 = a.rotate_left(12);
    let ss1 = a12.wrapping_add(e.wrapping_add(t)).rotate_left(7);
    let ss2 = ss1 ^ a12;
    let (ff, gg) = if early {
        (a ^ b ^ c, e ^ f ^ g)
    } else {
        ((a & (b | c)) | (b & c), ((f ^ g) & e) ^ g)
    };
    let tt1 = d.wrapping_add(wj_prime).wrapping_add(ff).wrapping_add(ss2);
    let tt2 = h.wrapping_add(wj).wrapping_add(gg).wrapping_add(ss1);
    [
        tt1,
        a,
        b.rotate_left(9),
        c,
        p0(tt2),
        e,
        f.rotate_left(19),
        g,
    ]
}

#[cfg(test)]
mod tests;
