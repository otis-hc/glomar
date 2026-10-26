//! SHA-1, transcribed from FIPS 180-4 §6.1, for legacy protocols only: it is
//! broken for collision resistance (`SHAttered`, 2017). Only add, rotate and
//! logic ops: constant time by construction. Uses SHA-NI or the Armv8 SHA-1
//! instructions where available.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(all(target_arch = "aarch64", miri))]
mod aarch64_miri;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), miri))]
mod x86_miri;

use crate::platform::buffer::BlockBuffer;
use crate::platform::cpu::Sha1Tier;
use crate::platform::zeroize::overwrite;

/// FIPS 180-4 §5.3.1.
const IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// FIPS 180-4 §4.2.1, one per 20 rounds.
const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

const ZEROS: [u8; 64] = [0; 64];

/// The SHA-1 engine. Wiped on drop (best effort): the state of a keyed hash
/// is secret.
#[derive(Clone)]
pub(crate) struct Sha1 {
    state: [u32; 5],
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Sha1 {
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
        let (state, tier) = (&mut self.state, Sha1Tier::get());
        self.buffer.update_runs(data, |blocks| match tier {
            Sha1Tier::SoftSha1(_) => blocks.iter().for_each(|block| compress(state, block)),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sha1Tier::Sha1Ni(t) => x86::sha1(t, state, blocks),
            #[cfg(target_arch = "aarch64")]
            Sha1Tier::ArmSha1(t) => aarch64::sha1(t, state, blocks),
        });
    }

    pub(crate) fn finish(mut self) -> [u8; 20] {
        let bit_len = self.total.wrapping_mul(8);
        // §5.1.1, as for SHA-256.
        let after = self.buffer.len().wrapping_add(1);
        let zeros = if after <= 56 { 56usize } else { 120 }.wrapping_sub(after);
        self.update(&[0x80]);
        self.update(ZEROS.get(..zeros).unwrap_or_default());
        self.update(&bit_len.to_be_bytes());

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

/// FIPS 180-4 §6.1.2. `v` holds `[a, b, c, d, e]`; the schedule is a 16-word
/// window in which `w[0]` is `W_t`.
fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let mut v = *state;
    // The round function by quarter, matched rather than taken from an
    // array of function pointers, which asm-audit cannot follow.
    for (quarter, &k) in K.iter().enumerate() {
        for _ in 0..20 {
            let f = match quarter {
                0 => ch(v[1], v[2], v[3]),
                2 => maj(v[1], v[2], v[3]),
                _ => parity(v[1], v[2], v[3]),
            };
            let t = v[0]
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(v[4])
                .wrapping_add(k)
                .wrapping_add(w[0]);
            v = [t, v[0], v[1].rotate_left(30), v[2], v[3]];

            // W_{t+16} = ROTL^1(W_{t+13} ^ W_{t+8} ^ W_{t+2} ^ W_t)
            let next = (w[13] ^ w[8] ^ w[2] ^ w[0]).rotate_left(1);
            w = core::array::from_fn(|i| w.get(i.wrapping_add(1)).copied().unwrap_or(next));
        }
    }
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

const fn parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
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
        if !cfg!(miri) {
            assert_eq!(
                sha1(&std::vec![b'a'; 1_000_000]).to_vec(),
                hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
            );
        }
    }

    /// SHA-NI or the Arm SHA-1 instructions, where the CPU (or Miri's
    /// target features) has them, against the portable compression.
    #[test]
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    fn tiers_agree() {
        let blocks: std::vec::Vec<[u8; 64]> = (0..3).map(|_| rand::random()).collect();
        let mut software = IV;
        for block in &blocks {
            compress(&mut software, block);
        }
        let mut hardware = std::vec::Vec::new();
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if let Some(token) = crate::platform::cpu::Sha1Ni::get() {
            let mut state = IV;
            x86::sha1(token, &mut state, &blocks);
            hardware.push(state);
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(token) = crate::platform::cpu::ArmSha1::get() {
            let mut state = IV;
            aarch64::sha1(token, &mut state, &blocks);
            hardware.push(state);
        }
        assert!(hardware.iter().all(|state| *state == software));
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
