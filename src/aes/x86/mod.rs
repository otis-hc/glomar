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
    _mm_aesenclast_si128, _mm_aesimc_si128, _mm_cvtsi128_si32, _mm_set_epi8, _mm_set1_epi32,
    _mm_setzero_si128, _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_slli_si128, _mm_xor_si128,
    _mm256_aesdec_epi128, _mm256_aesdeclast_epi128, _mm256_aesenc_epi128, _mm256_aesenclast_epi128,
    _mm256_broadcastsi128_si256, _mm256_setzero_si256, _mm256_xor_si256, _mm512_aesdec_epi128,
    _mm512_aesdeclast_epi128, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
    _mm512_broadcast_i32x4, _mm512_setzero_si512, _mm512_xor_si512,
};
use crate::platform::simd::{load128, load256, load512, store128, store256, store512};
use crate::platform::zeroize::Zeroize;

/// Proof that AES-NI and SSSE3 are usable: every tier of this module
/// implies them.
#[derive(Clone, Copy)]
pub(super) struct Aesni(());

/// Proof that AES-NI, SSSE3 and AVX are usable.
#[derive(Clone, Copy)]
pub(super) struct AesniAvx(());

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

impl From<&cpu::AesNiAvx> for Aesni {
    fn from(_: &cpu::AesNiAvx) -> Self {
        Self(())
    }
}

impl From<&cpu::AesNiAvx> for AesniAvx {
    fn from(_: &cpu::AesNiAvx) -> Self {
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

/// The cipher's round keys and the Equivalent Inverse Cipher's. Aligned so
/// that the kernels' round-key loads never split a cache line.
#[derive(Clone)]
#[repr(align(16))]
pub(super) struct RoundKeys {
    enc: [Block; MAX_ROUNDS + 1],
    dec: [Block; MAX_ROUNDS + 1],
}

impl RoundKeys {
    pub(super) const ZERO: Self = Self {
        enc: [[0; 16]; MAX_ROUNDS + 1],
        dec: [[0; 16]; MAX_ROUNDS + 1],
    };

    /// Expands `key` into these zero keys, with the decryption round keys
    /// only if `decrypts`.
    pub(super) fn expand(&mut self, _: Aesni, key: &[u8], rounds: usize, decrypts: bool) {
        #[allow(unsafe_code, reason = "calls an AES-NI function")]
        // SAFETY: `Aesni` proves AES-NI and SSSE3 are available.
        unsafe {
            expand_ni(key, &mut self.enc);
        }
        if decrypts {
            #[allow(unsafe_code, reason = "calls an AES-NI function")]
            // SAFETY: `Aesni` proves AES-NI is available.
            unsafe {
                inverse_keys(&self.enc, rounds, &mut self.dec);
            }
        }
    }
}

/// `memset` and a barrier: a volatile store of an array this size is a
/// `memcpy` call from a zeroed copy.
impl Drop for RoundKeys {
    fn drop(&mut self) {
        self.enc.as_flattened_mut().zeroize();
        self.dec.as_flattened_mut().zeroize();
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

pub(super) fn encrypt_avx(_: AesniAvx, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-NI and AVX function")]
    // SAFETY: `AesniAvx` proves AES-NI and AVX are available.
    unsafe {
        encrypt128v(&keys.enc, rounds, blocks);
    }
}

pub(super) fn decrypt_avx(_: AesniAvx, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-NI and AVX function")]
    // SAFETY: `AesniAvx` proves AES-NI and AVX are available.
    unsafe {
        decrypt128v(&keys.dec, rounds, blocks);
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

/// One block in registers: through [`encrypt`] it goes to memory and back,
/// and a block just built from narrower stores stalls that load (no store
/// forwarding).
pub(super) fn block(
    width: Width,
    keys: &RoundKeys,
    rounds: usize,
    direction: Direction,
    block: Block,
) -> Block {
    let keys = match direction {
        Direction::Encrypt => &keys.enc,
        Direction::Decrypt => &keys.dec,
    };
    match width {
        Width::W128(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI function")]
            // SAFETY: `Aesni` proves AES-NI.
            unsafe {
                one128(keys, rounds, direction, block)
            }
        }
        Width::W128Avx(_) | Width::W256(_) | Width::W512(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI and AVX function")]
            // SAFETY: each of these tiers proves AES-NI and AVX (AVX2 and
            // AVX-512 F imply it).
            unsafe {
                one128v(keys, rounds, direction, block)
            }
        }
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
        Width::W128Avx(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI and AVX function")]
            // SAFETY: `AesniAvx` proves AES-NI, SSSE3 and AVX.
            unsafe {
                kernels::ctr128v(keys, rounds, counter, kind, blocks)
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
        Width::W128Avx(_) => {
            #[allow(unsafe_code, reason = "calls an AES-NI and AVX function")]
            // SAFETY: `AesniAvx` proves AES-NI, SSSE3 and AVX.
            unsafe {
                kernels::xex128v(keys, rounds, direction, tweak, blocks)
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
        (Width::W128Avx(_), ghash) => {
            let p = match ghash {
                Wide::W128(p, _) => p,
                Wide::W256(p, _) => p.first_chunk().unwrap_or(&[0; 8]),
                Wide::W512(p, _) => p.first_chunk().unwrap_or(&[0; 8]),
            };
            #[allow(unsafe_code, reason = "calls an AES-NI, AVX and PCLMULQDQ function")]
            // SAFETY: `AesniAvx` proves AES-NI, SSSE3 and AVX; every `Wide`
            // proves PCLMULQDQ.
            unsafe {
                kernels::gcm128v(keys, rounds, p, acc, counter, blocks, direction)
            }
        }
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
    W128Avx(AesniAvx),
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

/// `KeyExpansion` (FIPS 197 §5.2) four words at a time for AES-128 and
/// AES-256, as OpenSSL's AES-NI key setup does; AES-192 word by word.
/// Each step XORs a group's prefix sums `w0, w0^w1, ...` (two shifts) with
/// the running word in every column, from one `AESENCLAST` on equal
/// columns (see [`sub_word_ni`]) with `Rcon` as its round key.
#[target_feature(enable = "aes,ssse3")]
fn expand_ni(key: &[u8], out: &mut [Block; MAX_ROUNDS + 1]) {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let prefix = |k: __m128i| {
        let k = _mm_xor_si128(k, _mm_slli_si128::<4>(k));
        _mm_xor_si128(k, _mm_slli_si128::<8>(k))
    };
    // `RotWord(w3)` in every column.
    let rot_word = _mm_set_epi8(
        12, 15, 14, 13, 12, 15, 14, 13, 12, 15, 14, 13, 12, 15, 14, 13,
    );
    let next = |previous: __m128i, last: __m128i, rcon: u8| {
        let running = _mm_aesenclast_si128(
            _mm_shuffle_epi8(last, rot_word),
            _mm_set1_epi32(i32::from(rcon)),
        );
        _mm_xor_si128(prefix(previous), running)
    };

    match key.len() {
        16 => {
            let mut k = load128(key.first_chunk().unwrap_or(&[0; 16]));
            let (first, rest) = out.split_at_mut(1);
            first.fill(store128(k));
            for (slot, &rcon) in rest.iter_mut().zip(&RCON) {
                k = next(k, k, rcon);
                *slot = store128(k);
            }
        }
        32 => {
            let (a, b) = key.split_at(16);
            let mut k0 = load128(a.first_chunk().unwrap_or(&[0; 16]));
            let mut k1 = load128(b.first_chunk().unwrap_or(&[0; 16]));
            let (head, mut rest) = out.split_at_mut(2);
            head.copy_from_slice(&[store128(k0), store128(k1)]);
            // Two round keys at a time, the last alone; not `chunks_mut(2)`,
            // whose length stays a `div` at opt-level z.
            for &rcon in &RCON {
                k0 = next(k0, k1, rcon);
                // The halfway `SubWord(w3)`, with no rotation or `Rcon`.
                let running =
                    _mm_aesenclast_si128(_mm_shuffle_epi32::<0xff>(k0), _mm_setzero_si128());
                k1 = _mm_xor_si128(prefix(k1), running);
                for (slot, k) in rest.iter_mut().zip([k0, k1]) {
                    *slot = store128(k);
                }
                rest = core::mem::take(&mut rest).get_mut(2..).unwrap_or_default();
            }
        }
        _ => *out = super::expand(key, |word| sub_word_ni(word)),
    }
}

/// `AESENCLAST` with a zero round key on `word` in every column: `ShiftRows`
/// moves equal columns onto each other, leaving `SubBytes`. Shorter latency
/// than `AESKEYGENASSIST` on Intel cores.
#[target_feature(enable = "aes")]
fn sub_word_ni(word: u32) -> u32 {
    let x = _mm_set1_epi32(word.cast_signed());
    _mm_cvtsi128_si32(_mm_aesenclast_si128(x, _mm_setzero_si128())).cast_unsigned()
}

/// `dw[0] = w[Nr]`, `dw[i] = InvMixColumns(w[Nr - i])`, `dw[Nr] = w[0]`.
#[target_feature(enable = "aes")]
fn inverse_keys(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, dec: &mut [Block; MAX_ROUNDS + 1]) {
    let ([first], [last]) = (&enc[..1], enc.get(rounds..=rounds).unwrap_or_default()) else {
        return;
    };
    let inner = enc.get(1..rounds).unwrap_or_default();
    let (head, rest) = dec.split_at_mut(1);
    head.fill(*last);
    for (d, e) in rest.iter_mut().zip(inner.iter().rev()) {
        *d = store128(_mm_aesimc_si128(load128(e)));
    }
    if let Some(d) = dec.get_mut(rounds) {
        *d = *first;
    }
}

const fn identity(v: __m128i) -> __m128i {
    v
}

/// Runs the first `n` registers of `state` through `cipher` side by side:
/// one register alone, else four at a time, which costs no more than one
/// AESENC latency per round. Each call has a fixed width so the state stays
/// in registers; were two widths to reach one call (LLVM merges the calls
/// that end a `match`'s arms), the loops would run over memory.
#[inline]
fn batch<V>(state: &mut [V; 8], n: usize, cipher: &impl Fn(&mut [V])) {
    let (low, high) = state.split_at_mut(4);
    if n == 1 {
        cipher(low.get_mut(..1).unwrap_or_default());
        return;
    }
    if n > 0 {
        cipher(low);
    }
    if n > 4 {
        cipher(high);
    }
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

/// Defines a function for [`block`]: one block through every round, by the
/// decryption round keys when decrypting.
macro_rules! one {
    ($name:ident, $features:literal) => {
        #[target_feature(enable = $features)]
        fn $name(
            keys: &[Block; MAX_ROUNDS + 1],
            rounds: usize,
            direction: Direction,
            block: Block,
        ) -> Block {
            let [first, ..] = keys;
            let middle = keys.get(1..rounds).unwrap_or_default();
            let last = load128(keys.get(rounds).unwrap_or(first));
            let mut s = _mm_xor_si128(load128(&block), load128(first));
            match direction {
                Direction::Encrypt => {
                    for key in middle {
                        s = _mm_aesenc_si128(s, load128(key));
                    }
                    store128(_mm_aesenclast_si128(s, last))
                }
                Direction::Decrypt => {
                    for key in middle {
                        s = _mm_aesdec_si128(s, load128(key));
                    }
                    store128(_mm_aesdeclast_si128(s, last))
                }
            }
        }
    };
}

one!(one128, "aes");
one!(one128v, "aes,avx");

/// Defines a function that runs whole groups of `$lanes` blocks through the
/// cipher, eight registers at a time, then the rest as one [`batch`], and
/// returns the blocks left over (fewer than `$lanes`).
macro_rules! bulk {
    (
        $(#[$doc:meta])* $name:ident, $features:literal, $vec:ty, $lanes:literal,
        $load:ident, $store:ident, $zero:ident, $broadcast:ident, $xor:ident, $round:ident, $last:ident
    ) => {
        $(#[$doc])*
        #[target_feature(enable = $features)]
        fn $name<'a>(keys: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &'a mut [Block]) -> &'a mut [Block] {
            let [first, ..] = keys;
            let middle = keys.get(1..rounds).unwrap_or_default();
            let last = $broadcast(load128(keys.get(rounds).unwrap_or(first)));
            let first = $broadcast(load128(first));
            let cipher = |state: &mut [$vec]| {
                for s in state.iter_mut() {
                    *s = $xor(*s, first);
                }
                for key in middle {
                    let key = $broadcast(load128(key));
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
            // Lane by lane over all eight, so that the state stays in
            // registers: a loop of the remainder's length spills it.
            let remainder = eights.into_remainder();
            let mut state = [$zero(); 8];
            for (i, s) in state.iter_mut().enumerate() {
                if let Some(g) = remainder.get(i) {
                    *s = $load(g);
                }
            }
            batch(&mut state, remainder.len(), &cipher);
            for (i, s) in state.iter().enumerate() {
                if let Some(g) = remainder.get_mut(i) {
                    *g = $store(*s);
                }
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
    encrypt128v,
    "aes,avx",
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
    decrypt128v,
    "aes,avx",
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
