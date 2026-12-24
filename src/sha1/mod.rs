//! SHA-1, transcribed from FIPS 180-4 §6.1, for legacy protocols only: it is
//! broken for collision resistance (`SHAttered`, 2017). Only add, rotate and
//! logic ops: constant time by construction. Uses SHA-NI or the Armv8 SHA-1
//! instructions where available; x86 without them schedules with AVX2 or
//! SSSE3.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(target_feature = "sse2")]
mod avx2;
pub(crate) mod dc;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod ssse3;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::platform::buffer::BlockBuffer;
use crate::platform::cpu::Sha1Tier;
use crate::platform::zeroize::overwrite;

/// FIPS 180-4 §5.3.1.
pub(crate) const IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// FIPS 180-4 §4.2.1, one per 20 rounds.
const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

/// The SHA-1 engine. Wiped on drop (best effort): the state of a keyed hash
/// is secret.
#[derive(Clone)]
pub(crate) struct Sha1 {
    state: [u32; 5],
    /// Fills the padding after `state`, so that a copy carries no stale
    /// bytes (see `digest::State`).
    _fill: u32,
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Sha1 {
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
        let (state, tier) = (&mut self.state, Sha1Tier::get());
        self.buffer
            .update_runs(data, |blocks| compress_with(tier, state, blocks));
    }

    pub(crate) fn finish(mut self) -> [u8; 20] {
        // §5.1.1, as for SHA-256.
        let (mut tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_be_bytes());
        let tail_blocks = tail.get(..blocks).unwrap_or_default();
        compress_with(Sha1Tier::get(), &mut self.state, tail_blocks);
        overwrite(&mut tail, [[0; 64]; 2]);

        let mut out = [0; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 5]);
    }
}

/// The compression function over `blocks`, for a caller that pads the
/// message itself (`tls_cbc`'s constant-time MAC).
pub(crate) fn compress_blocks(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    compress_with(Sha1Tier::get(), state, blocks);
}

/// FIPS 180-4 §6.1.2.
fn compress_with(tier: Sha1Tier, state: &mut [u32; 5], blocks: &[[u8; 64]]) {
    match tier {
        Sha1Tier::SoftSha1(_) => blocks.iter().for_each(|block| compress(state, block)),
        #[cfg(target_feature = "sse2")]
        Sha1Tier::Sha1Ni(t) => x86::sha1(t, state, blocks),
        #[cfg(target_feature = "sse2")]
        Sha1Tier::Sha1Avx2(t) => avx2::sha1(t, state, blocks),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        Sha1Tier::Sha1Ssse3(t) => ssse3::sha1(t, state, blocks),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        Sha1Tier::ArmSha1(t) => aarch64::sha1(t, state, blocks),
    }
}

/// `w` is the schedule window: once round `t` has used `W_t` in
/// `w[t % 16]`, it becomes `W_{t+16}`.
fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let mut v = *state;
    macro_rules! step {
        ($t:expr; $($x:literal),+) => {
            if $t >= 16 {
                w[$t & 15] = (w[($t + 13) & 15] ^ w[($t + 8) & 15] ^ w[($t + 2) & 15] ^ w[$t & 15])
                    .rotate_left(1);
            }
            round!(v, $t, k($t).wrapping_add(w[$t & 15]); $($x),+);
        };
    }
    rounds80!(step);
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

/// Round `$t` on the working variables `$v[$a]`..`$v[$e]`, adding `$x`
/// (`W_t + K_t`). The new `a` lands in `$v[$e]` and `ROTL^30(b)` in `$v[$b]`,
/// so callers rotate the indices instead of moving values.
macro_rules! round {
    ($v:ident, $t:expr, $x:expr; $a:literal, $b:literal, $c:literal, $d:literal, $e:literal) => {
        let b = $v[$b];
        $v[$b] = b.rotate_left(30);
        $v[$e] = $v[$e]
            .wrapping_add($x)
            .wrapping_add(f($t, b, $v[$c], $v[$d]))
            .wrapping_add($v[$a].rotate_left(5));
    };
}
use round;

/// `$step!(args.., t; a, b, c, d, e)` for rounds `t` in `0..80`, with the
/// working-variable indices for [`round`] rotated one place per round; with
/// `rev`, from round 79 down.
macro_rules! rounds80 {
    (rev $step:ident $(, $arg:tt)*) => {
        rounds80!(@rev $step [$($arg),*] 75 70 65 60 55 50 45 40 35 30 25 20 15 10 5 0);
    };
    ($step:ident $(, $arg:tt)*) => {
        rounds80!(@ $step [$($arg),*] 0 5 10 15 20 25 30 35 40 45 50 55 60 65 70 75);
    };
    (@ $step:ident $args:tt $($t:literal)+) => {$(
        rounds80!(@5 $step $args $t);
    )+};
    (@5 $step:ident [$($arg:tt),*] $t:literal) => {
        $step!($($arg,)* $t; 0, 1, 2, 3, 4);
        $step!($($arg,)* $t + 1; 4, 0, 1, 2, 3);
        $step!($($arg,)* $t + 2; 3, 4, 0, 1, 2);
        $step!($($arg,)* $t + 3; 2, 3, 4, 0, 1);
        $step!($($arg,)* $t + 4; 1, 2, 3, 4, 0);
    };
    (@rev $step:ident $args:tt $($t:literal)+) => {$(
        rounds80!(@5rev $step $args $t);
    )+};
    (@5rev $step:ident [$($arg:tt),*] $t:literal) => {
        $step!($($arg,)* $t + 4; 1, 2, 3, 4, 0);
        $step!($($arg,)* $t + 3; 2, 3, 4, 0, 1);
        $step!($($arg,)* $t + 2; 3, 4, 0, 1, 2);
        $step!($($arg,)* $t + 1; 4, 0, 1, 2, 3);
        $step!($($arg,)* $t; 0, 1, 2, 3, 4);
    };
}
use rounds80;

/// `K_t`. Callers pass a constant `t`.
const fn k(t: usize) -> u32 {
    match t {
        0..20 => K[0],
        20..40 => K[1],
        40..60 => K[2],
        _ => K[3],
    }
}

/// `f_t` of FIPS 180-4 §4.1.1. Callers pass a constant `t`.
const fn f(t: usize, b: u32, c: u32, d: u32) -> u32 {
    match t {
        0..20 => ch(b, c, d),
        40..60 => maj(b, c, d),
        _ => parity(b, c, d),
    }
}

/// `(x & y) ^ (!x & z)`; the two halves are disjoint, so this adds them.
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y).wrapping_add(!x & z)
}

const fn parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

/// `(x & y) ^ (x & z) ^ (y & z)`, as `(x & y) + (z & (x ^ y))`: disjoint.
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y).wrapping_add(z & (x ^ y))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::hex;

    fn sha1(msg: &[u8]) -> [u8; 20] {
        let mut h = Sha1::new();
        h.update(msg);
        h.finish()
    }

    /// FIPS 180-4's examples (NIST CSRC `SHA1.pdf`, `SHA1_2.pdf`) and the
    /// million-`a` message of FIPS 180-2 Appendix A.3.
    #[test]
    fn fips_examples() {
        assert_eq!(
            sha1(b"abc").to_vec(),
            hex("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
        assert_eq!(
            sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_vec(),
            hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1")
        );
        assert_eq!(
            sha1(&std::vec![b'a'; 1_000_000]).to_vec(),
            hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
        );
    }

    /// Every tier this build and CPU can run, against the portable
    /// compression, on three random blocks.
    #[test]
    fn tiers_agree() {
        let blocks: std::vec::Vec<[u8; 64]> = (0..3).map(|_| rand::random()).collect();
        let mut software = IV;
        for block in &blocks {
            compress(&mut software, block);
        }
        for tier in Sha1Tier::available() {
            let mut state = IV;
            compress_with(tier, &mut state, &blocks);
            assert_eq!(state, software);
        }
    }

    /// Agrees with `ring` on random messages fed in two random pieces.
    #[test]
    fn matches_ring_incrementally() {
        for _ in 0..64 {
            let msg: std::vec::Vec<u8> = (0..rand::random_range(0..300))
                .map(|_| rand::random())
                .collect();
            let cut = rand::random_range(0..=msg.len());
            let mut h = Sha1::new();
            h.update(&msg[..cut]);
            h.update(&msg[cut..]);
            let theirs = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &msg);
            assert_eq!(h.finish().as_slice(), theirs.as_ref());
        }
    }
}
