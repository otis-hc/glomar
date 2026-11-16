//! SM4 (GB/T 32907-2016, ISO/IEC 18033-3:2010/Amd 1:2021), the Chinese
//! national block cipher: 128-bit blocks and keys, 32 rounds of an
//! unbalanced Feistel network.
//!
//! The S-box is inversion in `GF(2^8) = GF(2)[x]/(x^8 + x^7 + x^6 + x^5 +
//! x^4 + x^2 + 1)` between two affine maps, and that field is isomorphic to
//! AES's (FIPS 197 §4.2), so every tier computes it through AES's inversion
//! with no table: `S(x) = POST_INV · inv(PRE · x ^ PRE_C) ^ POST_INV_C`
//! (GFNI), or, folding in AES's own affine map, `S(x) = POST_AES ·
//! S_AES(PRE · x ^ PRE_C) ^ POST_AES_C` (AES-NI and the bitsliced AES
//! circuit). The matrices are derived in the tests.

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::block::{BLOCK_LEN, Block, BlockCipher};
use crate::platform::cpu::Sm4Tier;
use crate::platform::ct::opaque;
use crate::platform::zeroize::overwrite;

/// `FK` (§7.3).
const FK: [u32; 4] = [0xa3b1_bac6, 0x56aa_3350, 0x677d_9197, 0xb270_22dc];

/// `CK_i`, whose byte `j` is `7 (4i + j) mod 256` (§7.3).
const CK: [u32; 32] = {
    let mut ck = [0; 32];
    let mut rest: &mut [u32] = &mut ck;
    let mut byte = 0u8;
    while let [word, tail @ ..] = rest {
        let bytes = [
            byte,
            byte.wrapping_add(7),
            byte.wrapping_add(14),
            byte.wrapping_add(21),
        ];
        *word = u32::from_be_bytes(bytes);
        byte = byte.wrapping_add(28);
        rest = tail;
    }
    ck
};

/// Rows of an 8x8 matrix over GF(2): bit `j` of row `i` maps input bit `j`
/// to output bit `i`.
type Matrix = [u8; 8];

/// Into AES's field.
const PRE: Matrix = [0x4c, 0x28, 0x7d, 0xb9, 0x1a, 0x22, 0x50, 0x5d];
const PRE_C: u8 = 0x3e;
/// Out of AES's field, after its inversion (GFNI).
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64")),
    allow(dead_code, reason = "x86 only")
)]
const POST_INV: Matrix = [0xf3, 0xab, 0x34, 0xa9, 0x74, 0xa6, 0xb5, 0x89];
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64")),
    allow(dead_code, reason = "x86 only")
)]
const POST_INV_C: u8 = 0xd3;
/// Out of AES's field, after its S-box: `POST_INV` undoing AES's affine map.
const POST_AES: Matrix = [0x48, 0x0e, 0x4c, 0x47, 0x65, 0x1d, 0xba, 0xd3];
const POST_AES_C: u8 = 0x6c;

/// `m · x`.
const fn mul(m: Matrix, x: u8) -> u8 {
    let mut out = 0;
    let mut bit = 1u8;
    let mut rows: &[u8] = &m;
    while let [row, rest @ ..] = rows {
        if (*row & x).count_ones() & 1 == 1 {
            out |= bit;
        }
        bit = bit.rotate_left(1);
        rows = rest;
    }
    out
}

/// `m · x ^ c` for each nibble `x`, low (with `c`) and high: the
/// byte-lookup (PSHUFB, TBL) tables of the affine map.
const fn nibble_tables(m: Matrix, c: u8) -> [[u8; 16]; 2] {
    let (mut low, mut high) = ([0; 16], [0; 16]);
    let (mut lows, mut highs): (&mut [u8], &mut [u8]) = (&mut low, &mut high);
    let mut x = 0u8;
    while let ([l, l_rest @ ..], [h, h_rest @ ..]) = (lows, highs) {
        *l = mul(m, x) ^ c;
        *h = mul(m, x.rotate_left(4));
        (lows, highs, x) = (l_rest, h_rest, x.wrapping_add(1));
    }
    [low, high]
}

#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code, reason = "vector tiers only")
)]
const PRE_TABLES: [[u8; 16]; 2] = nibble_tables(PRE, PRE_C);
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code, reason = "vector tiers only")
)]
const POST_TABLES: [[u8; 16]; 2] = nibble_tables(POST_AES, POST_AES_C);

/// Byte permutations of a 128-bit register (PSHUFB, TBL): `out[i] =
/// in[mask[i]]`. The rotations are of each big-endian 32-bit word, in a
/// little-endian lane.
const IDENTITY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const ROTL8: [u8; 16] = [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14];
const ROTL16: [u8; 16] = [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13];
const ROTL24: [u8; 16] = [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12];
/// AES's `InvShiftRows`, which undoes the `ShiftRows` of AESENCLAST and
/// AESE.
const INV_SHIFT_ROWS: [u8; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];

/// The rotations of `L` after `first`: by 0, 8, 16 and 24 bits.
const fn rotations(first: [u8; 16]) -> [[u8; 16]; 4] {
    [
        compose(first, IDENTITY),
        compose(first, ROTL8),
        compose(first, ROTL16),
        compose(first, ROTL24),
    ]
}

/// The permutation `then` after `first`.
const fn compose(first: [u8; 16], then: [u8; 16]) -> [u8; 16] {
    let mut out = [0; 16];
    let (mut outs, mut thens): (&mut [u8], &[u8]) = (&mut out, &then);
    while let ([o, o_rest @ ..], [t, t_rest @ ..]) = (outs, thens) {
        let (mut firsts, mut j): (&[u8], u8) = (&first, 0);
        while let [f, f_rest @ ..] = firsts {
            if j == *t {
                *o = *f;
            }
            (firsts, j) = (f_rest, j.wrapping_add(1));
        }
        (outs, thens) = (o_rest, t_rest);
    }
    out
}

/// The rotations of `L` on an AES S-box output, in `ShiftRows` order.
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code, reason = "vector tiers only")
)]
const L_ROTATIONS_ISR: [[u8; 16]; 4] = rotations(INV_SHIFT_ROWS);

/// `m` as GF2P8AFFINEQB takes it: the row of output bit `i` in byte `7 - i`
/// of the little-endian qword.
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64")),
    allow(dead_code, reason = "x86 only")
)]
const fn gfni_matrix(m: Matrix) -> u64 {
    u64::from_be_bytes(m)
}

/// An expanded key: the round keys in encryption and decryption order.
#[derive(Clone)]
pub(crate) struct Sm4 {
    tier: Sm4Tier,
    encrypt: [u32; 32],
    decrypt: [u32; 32],
}

impl Sm4 {
    fn with_tier(tier: Sm4Tier, key: &[u8; BLOCK_LEN]) -> Self {
        let encrypt = match tier {
            Sm4Tier::SoftSm4(_) => expand(key, soft::tau),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4Gfni512(t) => x86::expand_gfni(t, key),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4Gfni256(t) => x86::expand_gfni(t, key),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4VaesAvx2(t) => x86::expand_aesni(t, key),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4AesNiAvx2(t) => x86::expand_aesni(t, key),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4AesNi(t) => x86::expand_aesni(t, key),
            #[cfg(target_arch = "aarch64")]
            Sm4Tier::ArmSm4(t) => aarch64::expand_sm4(t, key),
            #[cfg(target_arch = "aarch64")]
            Sm4Tier::ArmAesSm4(t) => aarch64::expand_aes(t, key),
        };
        // Word by word through a barrier, as LLVM's vector reverse is VPERMPS,
        // which is not in Intel's DOIT list.
        let mut decrypt = [0; 32];
        for (d, &e) in decrypt.iter_mut().zip(encrypt.iter().rev()) {
            let [b0, b1, b2, b3, ..] = opaque(u64::from(e)).to_le_bytes();
            *d = u32::from_le_bytes([b0, b1, b2, b3]);
        }
        Self {
            tier,
            encrypt,
            decrypt,
        }
    }

    fn crypt(&self, round_keys: &[u32; 32], blocks: &mut [Block]) {
        if blocks.is_empty() {
            return;
        }
        let tier = self.tier;
        match tier {
            Sm4Tier::SoftSm4(_) => soft::crypt(round_keys, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4Gfni512(t) => x86::crypt_gfni512(t, round_keys, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4Gfni256(t) => x86::crypt_gfni256(t, round_keys, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4VaesAvx2(t) => x86::crypt_vaes_avx2(t, round_keys, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4AesNiAvx2(t) => x86::crypt_aesni_avx2(t, round_keys, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Sm4Tier::Sm4AesNi(t) => x86::crypt_aesni(t, round_keys, blocks),
            #[cfg(target_arch = "aarch64")]
            Sm4Tier::ArmSm4(t) => aarch64::crypt_sm4(t, round_keys, blocks),
            #[cfg(target_arch = "aarch64")]
            Sm4Tier::ArmAesSm4(t) => aarch64::crypt_aes(t, round_keys, blocks),
        }
    }
}

impl BlockCipher for Sm4 {
    fn new(key: &[u8]) -> Option<Self> {
        let key = key
            .first_chunk::<BLOCK_LEN>()
            .filter(|_| key.len() == BLOCK_LEN)?;
        Some(Self::with_tier(Sm4Tier::get(), key))
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(&self.encrypt, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(&self.decrypt, blocks);
    }
}

impl Drop for Sm4 {
    fn drop(&mut self) {
        overwrite(&mut self.encrypt, [0; 32]);
        overwrite(&mut self.decrypt, [0; 32]);
    }
}

/// The key schedule (§7.3) with `tau`, the S-box on each byte of a word.
#[inline]
fn expand(key: &[u8; BLOCK_LEN], tau: impl Fn(u32) -> u32) -> [u32; 32] {
    let mut k = [0u32; 4];
    for ((k, bytes), fk) in k.iter_mut().zip(key.as_chunks::<4>().0).zip(FK) {
        *k = u32::from_be_bytes(*bytes) ^ fk;
    }
    let mut round_keys = [0; 32];
    for (rk, ck) in round_keys.iter_mut().zip(CK) {
        let [k0, k1, k2, k3] = k;
        let b = tau(k1 ^ k2 ^ k3 ^ ck);
        *rk = k0 ^ b ^ b.rotate_left(13) ^ b.rotate_left(23);
        k = [k1, k2, k3, *rk];
    }
    overwrite(&mut k, [0; 4]);
    round_keys
}

#[cfg(test)]
mod tests;
