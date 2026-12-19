//! Twofish (Schneier, Kelsey, Whiting, Wagner, Hall and Ferguson, "Twofish:
//! A 128-Bit Block Cipher", 1998; section numbers are the paper's), for
//! legacy protocols (OpenPGP) only.
//!
//! Constant time without tables: fast Twofish precomputes its key-dependent
//! S-boxes and indexes them by secret bytes. Here `g` computes `h(X, S)`
//! every round, and `q0` and `q1` look up their 4-bit S-boxes `t0` to `t3`
//! by a scan of all 16 entries ([`soft`]) or by byte shuffles (`vector`).

mod soft;
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
mod vector;

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::block::{Block, BlockCipher};
use crate::platform::cpu::TwofishTier;
use crate::platform::ct::opaque;
use crate::platform::zeroize::{Zeroize, overwrite};
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
use vector::Nibbles;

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

/// §4.3.2's stages of `h`, in the order they apply: whether `q1` (else
/// `q0`) permutes each of the word's bytes `0..=3`. The first stage runs
/// only for 256-bit keys, the second only for 192- and 256-bit keys.
const STAGES: [[bool; 4]; 5] = [
    [true, false, false, true],
    [true, true, false, false],
    [false, true, false, true],
    [false, false, true, true],
    [true, false, true, false],
];

/// §4.3's RS matrix.
const RS: [[u8; 8]; 4] = [
    [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
    [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
    [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
    [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

/// An expanded Twofish key. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Twofish {
    tier: TwofishTier,
    /// §4.3.4's `K0` to `K39`.
    k: [u32; 40],
    /// §4.3's `S`, in `h`'s list order (`S_{k-1}` first), each word in both
    /// halves of a `u64`.
    s: [u64; 4],
    /// `S` as the vector tiers apply it.
    #[cfg(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    ))]
    nibbles: Nibbles,
    /// `k = N / 64`.
    words: usize,
}

impl BlockCipher for Twofish {
    fn new(key: &[u8]) -> Option<Self> {
        Self::with_tier(TwofishTier::get(), key)
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(blocks, false);
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(blocks, true);
    }
}

impl Twofish {
    fn with_tier(tier: TwofishTier, key: &[u8]) -> Option<Self> {
        // §4.3: `Me`, `Mo` and `S`, from the key's 8-byte groups. Fixed-size
        // arrays: AVX2 turns a loop over the key's length into VPMASKMOVQ.
        let (groups, []) = key.as_chunks::<8>() else {
            return None;
        };
        let words = groups.len();
        let mut groups = match *groups {
            [a, b] => [a, b, [0; 8], [0; 8]],
            [a, b, c] => [a, b, c, [0; 8]],
            [a, b, c, d] => [a, b, c, d],
            _ => return None,
        };
        let mut me_mo = groups.map(u64::from_le_bytes);
        // Each word through a barrier: AVX-512 builds otherwise reverse them
        // with VPERMPS, which is not in Intel's DOIT list.
        let [r0, r1, r2, r3] = groups.map(|group| opaque(u64::from(rs(group))));
        overwrite(&mut groups, [[0; 8]; 4]);
        let s = match words {
            2 => [r1, r0, 0, 0],
            3 => [r2, r1, r0, 0],
            _ => [r3, r2, r1, r0],
        }
        .map(|word| word | word << 32);
        let k = match tier {
            TwofishTier::SoftTwofish(_) => soft::expand(&me_mo, words),
            #[cfg(target_feature = "sse2")]
            TwofishTier::TwofishAvx2(t) => x86::expand_avx2(t, &Nibbles::new(&me_mo, words), words),
            #[cfg(target_feature = "sse2")]
            TwofishTier::TwofishSsse3(t) => {
                x86::expand_ssse3(t, &Nibbles::new(&me_mo, words), words)
            }
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            TwofishTier::TwofishNeon(t) => {
                aarch64::expand_neon(t, &Nibbles::new(&me_mo, words), words)
            }
        };
        me_mo.zeroize();
        Some(Self {
            tier,
            k,
            #[cfg(any(
                target_feature = "sse2",
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    target_feature = "neon"
                )
            ))]
            nibbles: Nibbles::new(&s, words),
            s,
            words,
        })
    }

    fn crypt(&self, blocks: &mut [Block], decrypt: bool) {
        if blocks.is_empty() {
            return;
        }
        let tier = self.tier;
        match tier {
            // A direct call per direction: a function pointer is an indirect
            // call once LLVM stops inlining it.
            TwofishTier::SoftTwofish(_) if decrypt => {
                for block in blocks {
                    *block = soft::decrypt(&self.k, &self.s, self.words, *block);
                }
            }
            TwofishTier::SoftTwofish(_) => {
                for block in blocks {
                    *block = soft::encrypt(&self.k, &self.s, self.words, *block);
                }
            }
            #[cfg(target_feature = "sse2")]
            TwofishTier::TwofishAvx2(t) => x86::crypt_avx2(t, self, blocks, decrypt),
            #[cfg(target_feature = "sse2")]
            TwofishTier::TwofishSsse3(t) => x86::crypt_ssse3(t, self, blocks, decrypt),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            TwofishTier::TwofishNeon(t) => aarch64::crypt_neon(t, self, blocks, decrypt),
        }
    }
}

impl Drop for Twofish {
    fn drop(&mut self) {
        overwrite(&mut self.k, [0; 40]);
        self.s.zeroize();
    }
}

/// `K_i`.
fn key(k: &[u32; 40], i: usize) -> u32 {
    k.get(i).copied().unwrap_or(0)
}

/// §4.3.4's `K_{2i}` and `K_{2i+1}` from `A_i` and `ROL(B_i, 8)`'s
/// argument `b`.
const fn subkeys(a: u32, b: u32) -> [u32; 2] {
    let b = b.rotate_left(8);
    [
        a.wrapping_add(b),
        a.wrapping_add(b.wrapping_mul(2)).rotate_left(9),
    ]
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

/// §4.3's `RS` product of eight key bytes, in GF(2)\[x\]/w(x), `w(x) = x^8 +
/// x^6 + x^3 + x^2 + 1`, as `S_i = sum s_i,j 2^8j`. The bytes multiply as
/// lanes of a `u64`: LLVM compiled a per-byte sign mask to MOVMSKPD and CMOV.
/// Each row's product passes a barrier: AVX-512 builds otherwise run the
/// four rows as lanes, assembled with VINSERTF32X4, which is not in Intel's
/// DOIT list.
fn rs(m: [u8; 8]) -> u32 {
    const LSB: u64 = u64::from_le_bytes([1; 8]);
    let mut s = [0u8; 4];
    for (s, row) in s.iter_mut().zip(&RS) {
        let c = u64::from_le_bytes(*row);
        let mut a = u64::from_le_bytes(m);
        let mut product = 0;
        for i in 0..8 {
            product ^= a & ((c >> i) & LSB).wrapping_mul(0xff);
            let carry = (a >> 7) & LSB;
            a = ((a << 1) & !LSB) ^ carry.wrapping_mul(0x4d);
        }
        *s = opaque(product)
            .to_le_bytes()
            .iter()
            .fold(0, |acc, byte| acc ^ byte);
    }
    u32::from_le_bytes(s)
}

#[cfg(test)]
mod tests;
