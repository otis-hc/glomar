//! SEED (RFC 4269, TTAS.KO-12.0004/R1, ISO/IEC 18033-3), Korea's 1998 block cipher:
//! 128-bit blocks and keys, 16 rounds of a Feistel network whose function
//! `G` is two S-boxes and a byte mix.
//!
//! Both S-boxes are affine maps of a power of the inverse in
//! `GF(2^8) = GF(2)[x]/(x^8 + x^6 + x^5 + x + 1)`: `x^247 = (x^-1)^8` and
//! `x^251 = (x^-1)^4`, linear after the inversion. That field is isomorphic
//! to AES's, so every tier computes them through AES's S-box with no table:
//! `S_k(x) = POST_k · S_AES(PRE · x) ^ POST_k_C`, GFNI's affine maps around
//! its inversion (x86), AESENCLAST (x86) or AESE (`AArch64`) between nibble
//! lookups, or the bitsliced AES circuit (software). The matrices are
//! derived in the tests.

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
use crate::platform::cpu::SeedTier;
use crate::platform::ct::opaque;
use crate::platform::zeroize::overwrite;

/// `KC_1` to `KC_16` (§2.3).
const KC: [u32; 16] = [
    0x9e37_79b9,
    0x3c6e_f373,
    0x78dd_e6e6,
    0xf1bb_cdcc,
    0xe377_9b99,
    0xc6ef_3733,
    0x8dde_6e67,
    0x1bbc_dccf,
    0x3779_b99e,
    0x6ef3_733c,
    0xdde6_e678,
    0xbbcd_ccf1,
    0x779b_99e3,
    0xef37_33c6,
    0xde6e_678d,
    0xbcdc_cf1b,
];

/// Into AES's field.
const PRE: Matrix = [0x0b, 0xcc, 0xb0, 0x2e, 0x16, 0x18, 0x3c, 0x70];
/// Out of it after AES's S-box, for `S0` (bytes 0 and 2 of `G`'s word) and
/// `S1` (bytes 1 and 3).
const POST0: Matrix = [0x74, 0xd4, 0x53, 0xf5, 0x5d, 0x6b, 0x71, 0xca];
const POST0_C: u8 = 0xe7;
const POST1: Matrix = [0x0a, 0xf2, 0x5d, 0x7b, 0xc8, 0x78, 0x4e, 0x08];
const POST1_C: u8 = 0x2b;
/// GFNI's forms of `POST_k · S_AES`: `S_k(x) = GFNI_Sk.0 · inv(PRE · x) ^
/// GFNI_Sk.1`, with `inv` AES's field inversion.
#[cfg(any(test, target_feature = "sse2"))]
const GFNI_S0: (Matrix, u8) = (product(POST0, AES_L), mul(POST0, 0x63) ^ POST0_C);
#[cfg(any(test, target_feature = "sse2"))]
const GFNI_S1: (Matrix, u8) = (product(POST1, AES_L), mul(POST1, 0x63) ^ POST1_C);

/// `G`'s byte mix (§2.2): `Z_i = XOR_k (Y_k & m_{(i + k) mod 4})` is
/// `XOR_r ((Y <<< 8r) & MIX[r])`, byte `i` of `MIX[r]` being
/// `m_{(2i - r) mod 4}`, with `m = [0xfc, 0xf3, 0xcf, 0x3f]`.
const MIX: [u32; 4] = [0xcffc_cffc, 0xf33f_f33f, 0xfccf_fccf, 0x3ff3_3ff3];

/// An expanded key: `K_i0, K_i1` for each round, in encryption and
/// decryption order.
#[derive(Clone)]
pub(crate) struct Seed {
    tier: SeedTier,
    encrypt: [u32; 32],
    decrypt: [u32; 32],
}

impl Seed {
    fn with_tier(tier: SeedTier, key: &[u8; BLOCK_LEN]) -> Self {
        let encrypt = expand(key);
        // Pair by pair through a barrier, as LLVM's vector reverse is
        // VPERMPS, which is not in Intel's DOIT list.
        let mut decrypt = [0; 32];
        let (dst, _) = decrypt.as_chunks_mut::<2>();
        for (d, e) in dst.iter_mut().zip(encrypt.as_chunks::<2>().0.iter().rev()) {
            let [k0, k1] = *e;
            let [b0, b1, b2, b3, b4, b5, b6, b7] = opaque(join(k0, k1)).to_be_bytes();
            *d = [
                u32::from_be_bytes([b0, b1, b2, b3]),
                u32::from_be_bytes([b4, b5, b6, b7]),
            ];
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
            SeedTier::SoftSeed(_) => soft::crypt(round_keys, blocks),
            #[cfg(target_feature = "sse2")]
            SeedTier::SeedGfni512(t) => x86::crypt_gfni512(t, round_keys, blocks),
            #[cfg(target_feature = "sse2")]
            SeedTier::SeedGfni256(t) => x86::crypt_gfni256(t, round_keys, blocks),
            #[cfg(target_feature = "sse2")]
            SeedTier::SeedVaesAvx2(t) => x86::crypt_vaes_avx2(t, round_keys, blocks),
            #[cfg(target_feature = "sse2")]
            SeedTier::SeedAesNiAvx2(t) => x86::crypt_aesni_avx2(t, round_keys, blocks),
            #[cfg(target_feature = "sse2")]
            SeedTier::SeedAesNi(t) => x86::crypt_aesni(t, round_keys, blocks),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            SeedTier::ArmAesSeed(t) => aarch64::crypt_aes(t, round_keys, blocks),
        }
    }
}

impl BlockCipher for Seed {
    fn new(key: &[u8]) -> Option<Self> {
        let key = key
            .first_chunk::<BLOCK_LEN>()
            .filter(|_| key.len() == BLOCK_LEN)?;
        Some(Self::with_tier(SeedTier::get(), key))
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(&self.encrypt, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(&self.decrypt, blocks);
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        overwrite(&mut self.encrypt, [0; 32]);
        overwrite(&mut self.decrypt, [0; 32]);
    }
}

/// The key schedule (§2.3). `G`'s inputs depend only on the key, so all 32
/// go through `G` at once.
fn expand(key: &[u8; BLOCK_LEN]) -> [u32; 32] {
    let mut k = [0u32; 4];
    for (k, bytes) in k.iter_mut().zip(key.as_chunks::<4>().0) {
        *k = u32::from_be_bytes(*bytes);
    }
    let mut round_keys = [0u32; 32];
    let (rounds, _) = round_keys.as_chunks_mut::<2>();
    let (round_pairs, _) = rounds.as_chunks_mut::<2>();
    // Every word passes a barrier: AVX-512 builds otherwise vectorise the
    // unrolled loop into VALIGND and VPERMI2PS, which Intel's DOIT list lacks.
    let hide = |[a, b]: [u32; 2]| <[u32; 2]>::from(split(opaque(join(a, b))));
    for ([odd, even], [kc_odd, kc_even]) in round_pairs.iter_mut().zip(KC.as_chunks::<2>().0) {
        let [k0, k1, k2, k3] = &mut k;
        *odd = hide(subkey_inputs([*k0, *k1, *k2, *k3], *kc_odd));
        // Key0 || Key1 = (Key0 || Key1) >>> 8
        (*k0, *k1) = split(opaque(join(*k0, *k1)).rotate_right(8));
        *even = hide(subkey_inputs([*k0, *k1, *k2, *k3], *kc_even));
        // Key2 || Key3 = (Key2 || Key3) <<< 8
        (*k2, *k3) = split(opaque(join(*k2, *k3)).rotate_left(8));
    }
    overwrite(&mut k, [0; 4]);
    let (halves, _) = round_keys.as_chunks_mut::<16>();
    for half in halves {
        soft::g16(half);
    }
    round_keys
}

/// `Key0 + Key2 - KC_i` and `Key1 - Key3 + KC_i`.
const fn subkey_inputs([k0, k1, k2, k3]: [u32; 4], kc: u32) -> [u32; 2] {
    [
        k0.wrapping_add(k2).wrapping_sub(kc),
        k1.wrapping_sub(k3).wrapping_add(kc),
    ]
}

fn join(high: u32, low: u32) -> u64 {
    u64::from(high) << 32 | u64::from(low)
}

const fn split(x: u64) -> (u32, u32) {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = x.to_be_bytes();
    (
        u32::from_be_bytes([b0, b1, b2, b3]),
        u32::from_be_bytes([b4, b5, b6, b7]),
    )
}

/// `G`'s mix on one word, after its S-boxes.
const fn mix(y: u32) -> u32 {
    let [m0, m1, m2, m3] = MIX;
    (y & m0) ^ (y.rotate_left(8) & m1) ^ (y.rotate_left(16) & m2) ^ (y.rotate_left(24) & m3)
}

#[cfg(test)]
pub(crate) mod tests;
