//! AES-NI and VAES: AESENC, AESENCLAST, AESDEC, AESDECLAST, AESIMC,
//! AESKEYGENASSIST and their VEX/EVEX forms, as the Intel Intrinsics Guide
//! (Cryptography) and the Intel SDM Vol. 2 define them.
//!
//! Decryption uses the Equivalent Inverse Cipher (FIPS 197 §5.3.5), whose
//! round keys AESIMC derives once per key.

mod kernels;

use super::{Block, MAX_ROUNDS};
use crate::block::{Counter, Direction};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128,
    _mm_aesenclast_si128, _mm_aesimc_si128, _mm_aeskeygenassist_si128, _mm_cvtsi128_si32,
    _mm_set_epi32, _mm_setzero_si128, _mm_xor_si128, _mm256_aesdec_epi128,
    _mm256_aesdeclast_epi128, _mm256_aesenc_epi128, _mm256_aesenclast_epi128,
    _mm256_broadcastsi128_si256, _mm256_setzero_si256, _mm256_xor_si256, _mm512_aesdec_epi128,
    _mm512_aesdeclast_epi128, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
    _mm512_broadcast_i32x4, _mm512_setzero_si512, _mm512_xor_si512,
};
use crate::platform::simd::{load128, load256, load512, store128, store256, store512};
use crate::platform::zeroize::overwrite;

/// Proof that AES-NI and SSSE3 are usable: every tier of this module
/// implies them.
#[derive(Clone, Copy)]
pub(super) struct Aesni(());

/// Proof that VAES on 256-bit registers (with AVX2) is usable.
#[derive(Clone, Copy)]
pub(super) struct Vaes256(());

/// Proof that VAES on 512-bit registers (with AVX-512 F/BW) is usable.
#[derive(Clone, Copy)]
pub(super) struct Vaes512(());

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

impl From<&cpu::Vaes256> for Vaes256 {
    fn from(_: &cpu::Vaes256) -> Self {
        Self(())
    }
}

/// AVX-512 F implies AVX2.
impl From<&cpu::Vaes512> for Vaes256 {
    fn from(_: &cpu::Vaes512) -> Self {
        Self(())
    }
}

impl From<&cpu::Vaes512> for Vaes512 {
    fn from(_: &cpu::Vaes512) -> Self {
        Self(())
    }
}

/// The cipher's round keys and the Equivalent Inverse Cipher's.
#[derive(Clone)]
pub(super) struct RoundKeys {
    enc: [Block; MAX_ROUNDS + 1],
    dec: [Block; MAX_ROUNDS + 1],
}

impl RoundKeys {
    pub(super) fn new(_: Aesni, enc: [Block; MAX_ROUNDS + 1], rounds: usize) -> Self {
        #[allow(unsafe_code, reason = "calls an AES-NI function")]
        // SAFETY: `Aesni` proves AES-NI is available.
        let dec = unsafe { inverse_keys(&enc, rounds) };
        Self { enc, dec }
    }
}

impl Drop for RoundKeys {
    fn drop(&mut self) {
        overwrite(&mut self.enc, [[0; 16]; MAX_ROUNDS + 1]);
        overwrite(&mut self.dec, [[0; 16]; MAX_ROUNDS + 1]);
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
        encrypt128(&keys.enc, rounds, blocks);
    }
}

pub(super) fn decrypt(_: Aesni, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-NI function")]
    // SAFETY: `Aesni` proves AES-NI is available.
    unsafe {
        decrypt128(&keys.dec, rounds, blocks);
    }
}

pub(super) fn encrypt_vaes256(_: Vaes256, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX2 and VAES are available.
    unsafe {
        encrypt_v256(&keys.enc, rounds, blocks);
    }
}

pub(super) fn decrypt_vaes256(_: Vaes256, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX2 and VAES are available.
    unsafe {
        decrypt_v256(&keys.dec, rounds, blocks);
    }
}

pub(super) fn encrypt_vaes512(_: Vaes512, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX-512 F/BW and VAES are available.
    unsafe {
        encrypt_v512(&keys.enc, rounds, blocks);
    }
}

pub(super) fn decrypt_vaes512(_: Vaes512, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls a VAES function")]
    // SAFETY: the token proves AES-NI, AVX-512 F/BW and VAES are available.
    unsafe {
        decrypt_v512(&keys.dec, rounds, blocks);
    }
}

/// CTR over the whole registers of `blocks`; see [`kernels`].
pub(super) fn ctr(
    width: Width,
    keys: &RoundKeys,
    rounds: usize,
    counter: &Block,
    kind: Counter,
    blocks: &mut [Block],
) -> usize {
    let keys = &keys.enc;
    match width {
        Width::W128(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI or VAES function")]
            // SAFETY: `Aesni` proves AES-NI and SSSE3.
            unsafe {
                kernels::ctr128(keys, rounds, counter, kind, blocks)
            }
        }
        Width::W256(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI or VAES function")]
            // SAFETY: `Vaes256` proves AES-NI, AVX2 and VAES.
            unsafe {
                kernels::ctr256(keys, rounds, counter, kind, blocks)
            }
        }
        Width::W512(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI or VAES function")]
            // SAFETY: `Vaes512` proves AES-NI, AVX-512 F/BW and VAES.
            unsafe {
                kernels::ctr512(keys, rounds, counter, kind, blocks)
            }
        }
    }
}

/// XEX over the whole registers of `blocks`; see [`kernels`].
pub(super) fn xex(
    width: Width,
    keys: &RoundKeys,
    rounds: usize,
    direction: Direction,
    tweak: u128,
    blocks: &mut [Block],
) -> (usize, u128) {
    let keys = match direction {
        Direction::Encrypt => &keys.enc,
        Direction::Decrypt => &keys.dec,
    };
    match width {
        Width::W128(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI or VAES function")]
            // SAFETY: `Aesni` proves AES-NI and SSSE3.
            unsafe {
                kernels::xex128(keys, rounds, direction, tweak, blocks)
            }
        }
        Width::W256(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI or VAES function")]
            // SAFETY: `Vaes256` proves AES-NI, AVX2 and VAES.
            unsafe {
                kernels::xex256(keys, rounds, direction, tweak, blocks)
            }
        }
        Width::W512(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI or VAES function")]
            // SAFETY: `Vaes512` proves AES-NI, AVX-512 F/BW and VAES.
            unsafe {
                kernels::xex512(keys, rounds, direction, tweak, blocks)
            }
        }
    }
}

/// GCM's GCTR and GHASH over the whole groups of `blocks`, at the narrower
/// of the cipher's and the multiplier's widths; see [`kernels`].
pub(super) fn gctr_ghash(
    width: Width,
    keys: &RoundKeys,
    rounds: usize,
    (ghash, acc): (crate::polyval::Wide<'_>, u128),
    counter: &Block,
    blocks: &mut [Block],
    direction: Direction,
) -> (usize, u128) {
    use crate::polyval::Wide;
    let keys = &keys.enc;
    let first8 = |p: &[u128]| *p.first_chunk::<8>().unwrap_or(&[0; 8]);
    match (width, ghash) {
        (Width::W512(_), Wide::W512(p, _)) => {
            #[allow(unsafe_code, reason = "calls a VAES and VPCLMULQDQ function")]
            // SAFETY: `Vaes512` and `Vpclmul512` prove AES-NI, AVX-512 F/BW,
            // VAES and VPCLMULQDQ.
            unsafe {
                kernels::gcm512(keys, rounds, p, acc, counter, blocks, direction)
            }
        }
        (Width::W256(_) | Width::W512(_), Wide::W256(p, _)) => {
            #[allow(unsafe_code, reason = "calls a VAES and VPCLMULQDQ function")]
            // SAFETY: both widths prove AES-NI, AVX2 and VAES; `Vpclmul256`
            // proves VPCLMULQDQ.
            unsafe {
                kernels::gcm256(keys, rounds, p, acc, counter, blocks, direction)
            }
        }
        (Width::W256(_), Wide::W512(p, _)) => {
            let p = *p.first_chunk::<16>().unwrap_or(&[0; 16]);
            #[allow(unsafe_code, reason = "calls a VAES and VPCLMULQDQ function")]
            // SAFETY: `Vaes256` proves AES-NI, AVX2 and VAES; `Vpclmul512`
            // proves VPCLMULQDQ.
            unsafe {
                kernels::gcm256(keys, rounds, &p, acc, counter, blocks, direction)
            }
        }
        (_, Wide::W128(p, _)) => {
            #[allow(unsafe_code, reason = "calls an AES-NI and PCLMULQDQ function")]
            // SAFETY: every width proves AES-NI and SSSE3; `Pclmul` proves
            // PCLMULQDQ.
            unsafe {
                kernels::gcm128(keys, rounds, p, acc, counter, blocks, direction)
            }
        }
        (Width::W128(_), Wide::W256(p, _)) => {
            let p = first8(p);
            #[allow(unsafe_code, reason = "calls an AES-NI and PCLMULQDQ function")]
            // SAFETY: `Aesni` proves AES-NI and SSSE3; `Vpclmul256` proves
            // PCLMULQDQ.
            unsafe {
                kernels::gcm128(keys, rounds, &p, acc, counter, blocks, direction)
            }
        }
        (Width::W128(_), Wide::W512(p, _)) => {
            let p = first8(p);
            #[allow(unsafe_code, reason = "calls an AES-NI and PCLMULQDQ function")]
            // SAFETY: `Aesni` proves AES-NI and SSSE3; `Vpclmul512` proves
            // PCLMULQDQ.
            unsafe {
                kernels::gcm128(keys, rounds, &p, acc, counter, blocks, direction)
            }
        }
    }
}

/// The register width of a hardware tier, with the proof that it is usable.
#[derive(Clone, Copy)]
pub(super) enum Width {
    W128(Aesni),
    W256(Vaes256),
    W512(Vaes512),
}

#[target_feature(enable = "aes,avx2,vaes")]
fn encrypt_v256(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    encrypt128(enc, rounds, encrypt256(enc, rounds, blocks));
}

#[target_feature(enable = "aes,avx2,vaes")]
fn decrypt_v256(dec: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    decrypt128(dec, rounds, decrypt256(dec, rounds, blocks));
}

#[target_feature(enable = "aes,avx512f,avx512bw,vaes")]
fn encrypt_v512(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    encrypt128(enc, rounds, encrypt512(enc, rounds, blocks));
}

#[target_feature(enable = "aes,avx512f,avx512bw,vaes")]
fn decrypt_v512(dec: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    decrypt128(dec, rounds, decrypt512(dec, rounds, blocks));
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
            let mut keys = keys.map(|key| $broadcast(load128(&key)));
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
            overwrite(&mut keys, [$zero(); MAX_ROUNDS + 1]);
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
