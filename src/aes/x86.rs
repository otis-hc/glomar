//! AES-NI and VAES: AESENC, AESENCLAST, AESDEC, AESDECLAST, AESIMC,
//! AESKEYGENASSIST and their VEX/EVEX forms, as the Intel Intrinsics Guide
//! (Cryptography) and the Intel SDM Vol. 2 define them.
//!
//! Decryption uses the Equivalent Inverse Cipher (FIPS 197 §5.3.5), whose
//! round keys AESIMC derives once per key.

use super::{Block, MAX_ROUNDS};
use crate::cpu;
use crate::simd::arch::{
    __m128i, __m256i, __m512i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128,
    _mm_aesenclast_si128, _mm_aesimc_si128, _mm_aeskeygenassist_si128, _mm_cvtsi128_si32,
    _mm_set_epi32, _mm_setzero_si128, _mm_xor_si128, _mm256_aesdec_epi128,
    _mm256_aesdeclast_epi128, _mm256_aesenc_epi128, _mm256_aesenclast_epi128,
    _mm256_broadcastsi128_si256, _mm256_setzero_si256, _mm256_xor_si256, _mm512_aesdec_epi128,
    _mm512_aesdeclast_epi128, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
    _mm512_broadcast_i32x4, _mm512_setzero_si512, _mm512_xor_si512,
};
use crate::simd::{load128, load256, load512, store128, store256, store512};
use crate::zeroize::overwrite;

/// Proof that AES-NI is usable: every tier of this module implies it.
#[derive(Clone, Copy)]
pub(super) struct Aesni(());

impl From<&cpu::AesNi> for Aesni {
    fn from(_: &cpu::AesNi) -> Self {
        Self(())
    }
}

impl From<&cpu::Vaes256> for Aesni {
    fn from(_: &cpu::Vaes256) -> Self {
        Self(())
    }
}

impl From<&cpu::Vaes512> for Aesni {
    fn from(_: &cpu::Vaes512) -> Self {
        Self(())
    }
}

/// Proof that a wide tier is usable, made from its token.
macro_rules! proof {
    ($name:ident, $token:ty) => {
        #[derive(Clone, Copy)]
        pub(super) struct $name(());

        impl From<&$token> for $name {
            fn from(_: &$token) -> Self {
                Self(())
            }
        }
    };
}

proof!(Vaes256, cpu::Vaes256);
proof!(Vaes512, cpu::Vaes512);

/// The encryption round keys; decryption derives its own per call.
#[derive(Clone)]
pub(super) struct RoundKeys([Block; MAX_ROUNDS + 1]);

impl RoundKeys {
    pub(super) const fn new(_: Aesni, enc: [Block; MAX_ROUNDS + 1]) -> Self {
        Self(enc)
    }
}

impl Drop for RoundKeys {
    fn drop(&mut self) {
        overwrite(&mut self.0, [[0; 16]; MAX_ROUNDS + 1]);
    }
}

pub(super) fn sub_word(_: Aesni, word: u32) -> u32 {
    #[allow(unsafe_code, reason = "calls an AES-NI function")]
    // SAFETY: `Aesni` proves AES-NI is available.
    unsafe {
        sub_word_ni(word)
    }
}

pub(super) fn encrypt(_: Aesni, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-NI function")]
    // SAFETY: `Aesni` proves AES-NI is available.
    unsafe {
        encrypt128(&keys.0, rounds, blocks);
    }
}

pub(super) fn decrypt(_: Aesni, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-NI function")]
    // SAFETY: `Aesni` proves AES-NI is available.
    unsafe {
        decrypt_ni(&keys.0, rounds, blocks);
    }
}

pub(super) fn encrypt_vaes256(_: Vaes256, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX2 and VAES are available.
    unsafe {
        encrypt_v256(&keys.0, rounds, blocks);
    }
}

pub(super) fn decrypt_vaes256(_: Vaes256, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX2 and VAES are available.
    unsafe {
        decrypt_v256(&keys.0, rounds, blocks);
    }
}

pub(super) fn encrypt_vaes512(_: Vaes512, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX-512 F/BW and VAES are available.
    unsafe {
        encrypt_v512(&keys.0, rounds, blocks);
    }
}

pub(super) fn decrypt_vaes512(_: Vaes512, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX-512 F/BW and VAES are available.
    unsafe {
        decrypt_v512(&keys.0, rounds, blocks);
    }
}

#[target_feature(enable = "aes")]
fn decrypt_ni(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    let mut dec = inverse_keys(enc, rounds);
    decrypt128(&dec, rounds, blocks);
    overwrite(&mut dec, [[0; 16]; MAX_ROUNDS + 1]);
}

#[target_feature(enable = "aes,avx2,vaes")]
fn encrypt_v256(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    encrypt128(enc, rounds, encrypt256(enc, rounds, blocks));
}

#[target_feature(enable = "aes,avx2,vaes")]
fn decrypt_v256(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    let mut dec = inverse_keys(enc, rounds);
    decrypt128(&dec, rounds, decrypt256(&dec, rounds, blocks));
    overwrite(&mut dec, [[0; 16]; MAX_ROUNDS + 1]);
}

#[target_feature(enable = "aes,avx512f,avx512bw,vaes")]
fn encrypt_v512(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    encrypt128(enc, rounds, encrypt512(enc, rounds, blocks));
}

#[target_feature(enable = "aes,avx512f,avx512bw,vaes")]
fn decrypt_v512(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    let mut dec = inverse_keys(enc, rounds);
    decrypt128(&dec, rounds, decrypt512(&dec, rounds, blocks));
    overwrite(&mut dec, [[0; 16]; MAX_ROUNDS + 1]);
}

/// `AESKEYGENASSIST` with `imm8 = 0` sets `DEST[31:0] = SubWord(SRC[63:32])`.
#[target_feature(enable = "aes")]
fn sub_word_ni(word: u32) -> u32 {
    let x = _mm_set_epi32(0, 0, word.cast_signed(), 0);
    _mm_cvtsi128_si32(_mm_aeskeygenassist_si128::<0>(x)).cast_unsigned()
}

/// `dw[0] = w[Nr]`, `dw[i] = InvMixColumns(w[Nr - i])`, `dw[Nr] = w[0]`.
#[target_feature(enable = "aes")]
fn inverse_keys(enc: &[Block; MAX_ROUNDS + 1], rounds: usize) -> [Block; MAX_ROUNDS + 1] {
    let mut dec = [[0; 16]; MAX_ROUNDS + 1];
    let used = enc.get(..=rounds).unwrap_or_default();
    for (i, (d, e)) in dec.iter_mut().zip(used.iter().rev()).enumerate() {
        *d = if i == 0 || i == rounds {
            *e
        } else {
            store128(_mm_aesimc_si128(load128(e)))
        };
    }
    dec
}

const fn identity(v: __m128i) -> __m128i {
    v
}

#[target_feature(enable = "sse2")]
fn load1(blocks: &[Block; 1]) -> __m128i {
    let [block] = blocks;
    load128(block)
}

#[target_feature(enable = "sse2")]
fn store1(v: __m128i) -> [Block; 1] {
    [store128(v)]
}

/// Defines a function that runs whole groups of `$lanes` blocks through the
/// cipher, eight registers at a time while it can, and returns the blocks
/// left over (fewer than `$lanes`).
macro_rules! bulk {
    (
        $(#[$doc:meta])* $name:ident, $features:literal, $vec:ty, $lanes:literal,
        $load:ident, $store:ident, $zero:ident, $broadcast:ident, $xor:ident, $round:ident, $last:ident
    ) => {
        $(#[$doc])*
        #[target_feature(enable = $features)]
        fn $name<'a>(keys: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &'a mut [Block]) -> &'a mut [Block] {
            let keys = keys.map(|key| $broadcast(load128(&key)));
            let [first, ..] = keys;
            let middle = keys.get(1..rounds).unwrap_or_default();
            let last = keys.get(rounds).copied().unwrap_or(first);
            let cipher = |state: &mut [$vec]| {
                for s in state.iter_mut() {
                    *s = $xor(*s, first);
                }
                for &key in middle {
                    for s in state.iter_mut() {
                        *s = $round(*s, key);
                    }
                }
                for s in state.iter_mut() {
                    *s = $last(*s, last);
                }
            };

            let (groups, rest) = blocks.as_chunks_mut::<$lanes>();
            let mut eights = groups.chunks_exact_mut(8);
            for eight in &mut eights {
                let mut state = [$zero(); 8];
                state.iter_mut().zip(eight.iter()).for_each(|(s, g)| *s = $load(g));
                cipher(&mut state);
                eight.iter_mut().zip(state).for_each(|(g, s)| *g = $store(s));
            }
            for group in eights.into_remainder() {
                let mut state = [$load(group)];
                cipher(&mut state);
                let [s] = state;
                *group = $store(s);
            }
            rest
        }
    };
}

bulk!(
    encrypt128,
    "aes",
    __m128i,
    1,
    load1,
    store1,
    _mm_setzero_si128,
    identity,
    _mm_xor_si128,
    _mm_aesenc_si128,
    _mm_aesenclast_si128
);
bulk!(
    decrypt128,
    "aes",
    __m128i,
    1,
    load1,
    store1,
    _mm_setzero_si128,
    identity,
    _mm_xor_si128,
    _mm_aesdec_si128,
    _mm_aesdeclast_si128
);
bulk!(
    encrypt256,
    "aes,avx2,vaes",
    __m256i,
    2,
    load256,
    store256,
    _mm256_setzero_si256,
    _mm256_broadcastsi128_si256,
    _mm256_xor_si256,
    _mm256_aesenc_epi128,
    _mm256_aesenclast_epi128
);
bulk!(
    decrypt256,
    "aes,avx2,vaes",
    __m256i,
    2,
    load256,
    store256,
    _mm256_setzero_si256,
    _mm256_broadcastsi128_si256,
    _mm256_xor_si256,
    _mm256_aesdec_epi128,
    _mm256_aesdeclast_epi128
);
bulk!(
    encrypt512,
    "aes,avx512f,avx512bw,vaes",
    __m512i,
    4,
    load512,
    store512,
    _mm512_setzero_si512,
    _mm512_broadcast_i32x4,
    _mm512_xor_si512,
    _mm512_aesenc_epi128,
    _mm512_aesenclast_epi128
);
bulk!(
    decrypt512,
    "aes,avx512f,avx512bw,vaes",
    __m512i,
    4,
    load512,
    store512,
    _mm512_setzero_si512,
    _mm512_broadcast_i32x4,
    _mm512_xor_si512,
    _mm512_aesdec_epi128,
    _mm512_aesdeclast_epi128
);
