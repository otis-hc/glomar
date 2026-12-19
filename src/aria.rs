//! ARIA (RFC 5794, KS X 1213-1), Korea's national block cipher: 128-bit
//! blocks, 128-, 192- or 256-bit keys, 12, 14 or 16 rounds of a
//! substitution-permutation network.
//!
//! Its S-boxes are AES's S-box (`SB1`), its inverse (`SB3`), an affine map
//! after it (`SB2`) and that map's inverse (`SB4`), so every tier computes
//! them through AES's S-box with no table: GF2P8AFFINEINVQB (x86 GFNI),
//! AESENCLAST and AESDECLAST (x86) or AESE and AESD (`AArch64`) with nibble
//! lookups, or the bitsliced AES circuit between affine maps chosen per byte
//! position (software). The diffusion layer is word XORs and byte renaming
//! ([`diffuse`]). The matrices are derived in the tests.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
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
#[cfg(target_feature = "sse2")]
mod x86;

use crate::block::affine::Matrix;
#[cfg(any(test, target_feature = "sse2"))]
use crate::block::affine::{AES_L, mul, product};
use crate::block::{BLOCK_LEN, Block, BlockCipher};
use crate::platform::cpu::AriaTier;
use crate::platform::ct::opaque;
use crate::platform::zeroize::{Zeroize, overwrite};

const MAX_ROUNDS: usize = 16;
type RoundKeys = [Block; MAX_ROUNDS + 1];

/// `C1`, `C2`, `C3` (§2.2): the fractional part of `1 / π`.
const C: [u128; 3] = [
    0x517c_c1b7_2722_0a94_fe13_abe8_fa9a_6ee0,
    0x6db1_4acc_9e21_c820_ff28_b1d5_ef5d_e2b0,
    0xdb92_371d_2126_e970_0324_9775_04e8_c90e,
];

/// `SB2 = POST2 · S_AES ^ POST2_C`.
const POST2: Matrix = [0x83, 0x12, 0xf3, 0x96, 0x32, 0x1a, 0xa0, 0xe7];
const POST2_C: u8 = 0x88;
/// `SB4 = S_AES^-1(PRE4 · x ^ PRE4_C)`, for AESDECLAST.
#[cfg_attr(
    not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )),
    allow(dead_code, reason = "vector tiers only")
)]
const PRE4: Matrix = [0x8d, 0xde, 0x58, 0x22, 0xdc, 0x12, 0xcb, 0x52];
#[cfg_attr(
    not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )),
    allow(dead_code, reason = "vector tiers only")
)]
const PRE4_C: u8 = 0x04;
/// `G(v) = L^-1(v ^ 0x63)`, AES's affine map undone: `S_AES^-1 = G · S_AES
/// · G` and `SB4 = G · S_AES(SOFT_PRE4 · x ^ SOFT_PRE4_C) ^ G_C`, so the
/// software tier needs only the forward circuit.
const G: Matrix = [0xa4, 0x49, 0x92, 0x25, 0x4a, 0x94, 0x29, 0x52];
const G_C: u8 = 0x05;
const SOFT_PRE4: Matrix = [0x18, 0x64, 0x50, 0xc7, 0x37, 0xd6, 0xbd, 0xc9];
const SOFT_PRE4_C: u8 = 0x2c;

/// GFNI's forms of the S-boxes, with `inv` AES's field inversion: `SB1 =
/// AES_L · inv ^ 0x63` and `SB2` affine maps after it (one
/// GF2P8AFFINEINVQB); `SB3 = inv(G · x ^ G_C)` and `SB4` affine maps
/// before it (GF2P8AFFINEQB, then the inversion alone).
#[cfg(any(test, target_feature = "sse2"))]
const GFNI_SB1: (Matrix, u8) = (AES_L, 0x63);
#[cfg(any(test, target_feature = "sse2"))]
const GFNI_SB2: (Matrix, u8) = (product(POST2, AES_L), mul(POST2, 0x63) ^ POST2_C);
#[cfg(any(test, target_feature = "sse2"))]
const GFNI_SB3: (Matrix, u8) = (G, G_C);
#[cfg(any(test, target_feature = "sse2"))]
const GFNI_SB4: (Matrix, u8) = (product(G, PRE4), mul(G, PRE4_C) ^ G_C);

/// An expanded key: `rounds + 1` round keys each way (§2.2). On the
/// software tier each is kept as [`soft::lanes`].
#[derive(Clone)]
pub(crate) struct Aria {
    tier: AriaTier,
    rounds: usize,
    encrypt: RoundKeys,
    decrypt: RoundKeys,
}

impl Aria {
    fn with_tier(tier: AriaTier, key: &[u8]) -> Option<Self> {
        let [c1, c2, c3] = C;
        let (rounds, [ck1, ck2, ck3]) = match key.len() {
            16 => (12, [c1, c2, c3]),
            24 => (14, [c2, c3, c1]),
            32 => (16, [c3, c1, c2]),
            _ => return None,
        };
        let (kl, kr) = key.split_first_chunk::<BLOCK_LEN>()?;
        let mut right = [0; BLOCK_LEN];
        right.iter_mut().zip(kr).for_each(|(d, s)| *d = *s);
        let mut w = [0u128; 4];
        let [w0, w1, w2, w3] = &mut w;
        *w0 = u128::from_be_bytes(*kl);
        *w1 = round(*w0 ^ ck1, true) ^ u128::from_be_bytes(right);
        *w2 = round(*w1 ^ ck2, false) ^ *w0;
        *w3 = round(*w2 ^ ck3, true) ^ *w1;
        overwrite(&mut right, [0; BLOCK_LEN]);

        // ek_{4q+r+1} = W_r ^ (W_{r+1 mod 4} >>> n_q), §2.2 written as right
        // rotations: <<< 61 is >>> 67, <<< 31 is >>> 97, <<< 19 is >>> 109.
        let mut encrypt = [[0; BLOCK_LEN]; MAX_ROUNDS + 1];
        let [w0, w1, w2, w3] = w;
        let (quads, [last]) = encrypt.as_chunks_mut::<4>() else {
            return None;
        };
        for (quad, n) in quads.iter_mut().zip([19, 31, 67, 97]) {
            for ((ek, wr), wn) in quad.iter_mut().zip([w0, w1, w2, w3]).zip([w1, w2, w3, w0]) {
                *ek = (wr ^ wn.rotate_right(n)).to_be_bytes();
            }
        }
        *last = (w0 ^ w1.rotate_right(109)).to_be_bytes();
        overwrite(&mut w, [0; 4]);

        // dk_1 = ek_{n+1}, dk_i = A(ek_{n+2-i}), dk_{n+1} = ek_1.
        let mut decrypt = [[0; BLOCK_LEN]; MAX_ROUNDS + 1];
        let (ek_first, ek_rest) = encrypt.get(..=rounds)?.split_first()?;
        let (ek_last, ek_middle) = ek_rest.split_last()?;
        let (dk_first, dk_rest) = decrypt.get_mut(..=rounds)?.split_first_mut()?;
        let (dk_last, dk_middle) = dk_rest.split_last_mut()?;
        (*dk_first, *dk_last) = (*ek_last, *ek_first);
        for (dk, ek) in dk_middle.iter_mut().zip(ek_middle.iter().rev()) {
            *dk = diffuse_block(*ek);
        }
        if matches!(tier, AriaTier::SoftAria(_)) {
            for rk in encrypt.iter_mut().chain(decrypt.iter_mut()) {
                *rk = soft::lanes(*rk);
            }
        }
        Some(Self {
            tier,
            rounds,
            encrypt,
            decrypt,
        })
    }

    fn crypt(&self, round_keys: &RoundKeys, blocks: &mut [Block]) {
        let Some(keys) = round_keys.get(..=self.rounds) else {
            return;
        };
        if blocks.is_empty() {
            return;
        }
        let tier = self.tier;
        match tier {
            AriaTier::SoftAria(_) => soft::crypt(keys, blocks),
            #[cfg(target_feature = "sse2")]
            AriaTier::AriaGfni512(t) => x86::crypt_gfni512(t, keys, blocks),
            #[cfg(target_feature = "sse2")]
            AriaTier::AriaGfni256(t) => x86::crypt_gfni256(t, keys, blocks),
            #[cfg(target_feature = "sse2")]
            AriaTier::AriaVaesAvx2(t) => x86::crypt_vaes_avx2(t, keys, blocks),
            #[cfg(target_feature = "sse2")]
            AriaTier::AriaAesNiAvx2(t) => x86::crypt_aesni_avx2(t, keys, blocks),
            #[cfg(target_feature = "sse2")]
            AriaTier::AriaAesNi(t) => x86::crypt_aesni(t, keys, blocks),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            AriaTier::ArmAesAria(t) => aarch64::crypt_aes(t, keys, blocks),
        }
    }
}

impl BlockCipher for Aria {
    fn new(key: &[u8]) -> Option<Self> {
        Self::with_tier(AriaTier::get(), key)
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(&self.encrypt, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(&self.decrypt, blocks);
    }
}

impl Drop for Aria {
    fn drop(&mut self) {
        self.encrypt.zeroize();
        self.decrypt.zeroize();
    }
}

/// `FO` (odd) or `FE` (even) of the key schedule on `x`, its constant
/// already added: `A(SL(x))`.
fn round(x: u128, odd: bool) -> u128 {
    let mut block = x.to_be_bytes();
    soft::substitute(&mut block, odd);
    let out = u128::from_be_bytes(diffuse_block(block));
    overwrite(&mut block, [0; BLOCK_LEN]);
    out
}

/// `A` (§2.4.3) on one block of the key schedule, on big-endian words as
/// OpenSSL computes it: `M1` (each byte the XOR of the other three in its
/// word) as three byte rotations; `DW`, six word XORs; `DB`, byte swaps and
/// a rotation of words 1 to 3; `DW` again. Each stage's words pass a
/// barrier: LLVM otherwise vectorises them into VALIGND (AVX-512), which
/// Intel's DOIT list lacks.
fn diffuse_block(block: Block) -> Block {
    let mut t = [0u32; 4];
    for (t, bytes) in t.iter_mut().zip(block.as_chunks::<4>().0) {
        *t = u32::from_be_bytes(*bytes);
    }
    let hide = |t: [u32; 4]| t.map(opaque32);
    let dw = |[mut t0, mut t1, mut t2, mut t3]: [u32; 4]| {
        t1 ^= t2;
        t2 ^= t3;
        t0 ^= t1;
        t3 ^= t1;
        t2 ^= t0;
        t1 ^= t2;
        [t0, t1, t2, t3]
    };
    let m1 = hide(t.map(|w| w.rotate_left(8) ^ w.rotate_left(16) ^ w.rotate_left(24)));
    let [t0, t1, t2, t3] = hide(dw(m1));
    let db = [
        t0,
        (t1.rotate_left(8) & 0xff00_ff00) | (t1.rotate_right(8) & 0x00ff_00ff),
        t2.rotate_left(16),
        t3.swap_bytes(),
    ];
    let mut out = [0; BLOCK_LEN];
    for (bytes, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(dw(hide(db))) {
        *bytes = w.to_be_bytes();
    }
    out
}

fn opaque32(w: u32) -> u32 {
    let [_, _, _, _, b0, b1, b2, b3] = opaque(u64::from(w)).to_be_bytes();
    u32::from_be_bytes([b0, b1, b2, b3])
}

#[cfg(test)]
pub(crate) mod tests;
