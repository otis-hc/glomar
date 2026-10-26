//! Fused AES kernels for AES-NI and VAES:
//!
//! - CTR with its counters in registers (`Counter` kinds by vector adds on
//!   byte-reversed blocks), instead of built in memory a block at a time;
//! - XTS's XEX with its tweaks in registers, `T α^LANES` per register;
//! - GCM's GCTR stitched with GHASH: one pass over the data, GHASH reduced
//!   once per group (Gueron and Kounavis, "Intel Carry-Less Multiplication
//!   Instruction and its Usage for Computing the GCM Mode", rev. 2.02).
//!
//! Each runs groups of eight registers of `LANES` blocks (CTR and XEX then
//! single registers) and returns how many blocks it did; the caller finishes
//! the rest with the portable loop.

use super::{Block, MAX_ROUNDS, load1, store1};
use crate::block::{Counter, Direction, double};
use crate::platform::simd::arch::{
    __m128i, __m256i, __m512i, _mm_add_epi32, _mm_add_epi64, _mm_aesdec_si128,
    _mm_aesdeclast_si128, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_and_si128, _mm_andnot_si128,
    _mm_clmulepi64_si128, _mm_or_si128, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi64,
    _mm_slli_si128, _mm_srli_epi64, _mm_srli_si128, _mm_xor_si128, _mm256_add_epi32,
    _mm256_add_epi64, _mm256_aesdec_epi128, _mm256_aesdeclast_epi128, _mm256_aesenc_epi128,
    _mm256_aesenclast_epi128, _mm256_and_si256, _mm256_andnot_si256, _mm256_broadcastsi128_si256,
    _mm256_bslli_epi128, _mm256_bsrli_epi128, _mm256_clmulepi64_epi128, _mm256_or_si256,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi64, _mm256_srli_epi64,
    _mm256_xor_si256, _mm256_zextsi128_si256, _mm512_add_epi32, _mm512_add_epi64,
    _mm512_aesdec_epi128, _mm512_aesdeclast_epi128, _mm512_aesenc_epi128, _mm512_aesenclast_epi128,
    _mm512_and_si512, _mm512_andnot_si512, _mm512_broadcast_i32x4, _mm512_bslli_epi128,
    _mm512_bsrli_epi128, _mm512_clmulepi64_epi128, _mm512_or_si512, _mm512_setzero_si512,
    _mm512_shuffle_epi8, _mm512_slli_epi64, _mm512_srli_epi64, _mm512_xor_si512,
    _mm512_zextsi128_si512,
};
use crate::platform::simd::{load128, load256, load512, store256, store512};
use crate::platform::zeroize::overwrite;
use crate::polyval::x86::{
    fold256, fold512, from_vector, identity, reduce, reverse_mask, to_vector,
};

/// Lane `j` holds `j` in its low 32 bits.
fn lane_offsets<const W: usize>() -> [Block; W] {
    let mut out = [[0; 16]; W];
    for (j, block) in (0u32..).zip(out.iter_mut()) {
        block[..4].copy_from_slice(&j.to_le_bytes());
    }
    out
}

/// Every lane holds `W` in its low 32 bits.
fn lane_step<const W: usize>() -> [Block; W] {
    let mut block = [0; 16];
    block[..4].copy_from_slice(&u32::try_from(W).unwrap_or(0).to_le_bytes());
    [block; W]
}

/// `[t, t α, ..., t α^(W-1)]`, little-endian.
fn tweak_lanes<const W: usize>(mut t: u128) -> [Block; W] {
    let mut out = [[0; 16]; W];
    for block in &mut out {
        *block = t.to_le_bytes();
        t = double(t);
    }
    out
}

/// Defines the CTR, XEX and GCM kernels for registers of `$lanes` blocks.
macro_rules! kernels {
    (
        lanes: $lanes:literal, group: $group:literal, vec: $vec:ty,
        aes: $aes:literal, gcm: $gcm_features:literal, fns: ($ctr:ident, $xex:ident, $gcm:ident),
        load: $load:ident, store: $store:ident, zero: $zero:ident, broadcast: $bc:ident,
        zext: $zext:ident, fold: $fold:ident, xor: $xor:ident, and: $and:ident, or: $or:ident,
        andnot: $andnot:ident, add32: $add32:ident, add64: $add64:ident, slli: $slli:ident,
        srli: $srli:ident, bslli: $bslli:ident, bsrli: $bsrli:ident, shuffle: $shuffle:ident,
        enc: $enc:ident, enclast: $enclast:ident, dec: $dec:ident, declast: $declast:ident,
        clmul: $clmul:ident $(,)?
    ) => {
        /// CTR over the whole registers of `blocks`, the first under
        /// `counter`; the number of blocks done. Counters are kept as
        /// integers: Be32 and Be128 blocks byte-reversed, so each count is
        /// in the low dword or qword, Le32 as they are.
        #[target_feature(enable = $aes)]
        pub(super) fn $ctr(
            keys: &[Block; MAX_ROUNDS + 1],
            rounds: usize,
            counter: &Block,
            kind: Counter,
            blocks: &mut [Block],
        ) -> usize {
            let mut keys = keys.map(|key| $bc(load128(&key)));
            let [first, ..] = keys;
            let middle = keys.get(1..rounds).unwrap_or_default();
            let last = keys.get(rounds).copied().unwrap_or(first);
            let encrypt = |state: &mut [$vec]| {
                for s in state.iter_mut() {
                    *s = $xor(*s, first);
                }
                for &key in middle {
                    for s in state.iter_mut() {
                        *s = $enc(*s, key);
                    }
                }
                for s in state.iter_mut() {
                    *s = $enclast(*s, last);
                }
            };
            let reverse = $bc(reverse_mask());
            let swap = |v: $vec| {
                if kind == Counter::Le32 {
                    v
                } else {
                    $shuffle(v, reverse)
                }
            };
            // A 128-bit add of `k` (in the low qword) is a 64-bit add and
            // the carry `(x & k | (x | k) & !sum) >> 63` into the high qword.
            let add = |x: $vec, k: $vec| {
                if kind == Counter::Be128 {
                    let sum = $add64(x, k);
                    let carry = $srli::<63>($or($and(x, k), $andnot(sum, $or(x, k))));
                    $add64(sum, $bslli::<8>(carry))
                } else {
                    $add32(x, k)
                }
            };
            let step = $load(&lane_step::<$lanes>());
            let mut next = add(
                $bc(swap_128(load128(counter), kind)),
                $load(&lane_offsets::<$lanes>()),
            );

            let (groups, rest) = blocks.as_chunks_mut::<$group>();
            for group in groups.iter_mut() {
                let mut state = [$zero(); 8];
                for s in &mut state {
                    *s = swap(next);
                    next = add(next, step);
                }
                encrypt(&mut state);
                for (s, chunk) in state.iter().zip(group.as_chunks_mut::<$lanes>().0) {
                    *chunk = $store($xor($load(chunk), *s));
                }
            }
            let (singles, _) = rest.as_chunks_mut::<$lanes>();
            for chunk in singles.iter_mut() {
                let mut state = [swap(next)];
                next = add(next, step);
                encrypt(&mut state);
                let [s] = state;
                *chunk = $store($xor($load(chunk), s));
            }
            overwrite(&mut keys, [$zero(); MAX_ROUNDS + 1]);
            groups
                .len()
                .wrapping_mul($group)
                .wrapping_add(singles.len().wrapping_mul($lanes))
        }

        /// XEX over the whole registers of `blocks`, the first under
        /// `tweak`; the number of blocks done and the next tweak. `keys` are
        /// the decryption round keys when decrypting.
        #[target_feature(enable = $aes)]
        pub(super) fn $xex(
            keys: &[Block; MAX_ROUNDS + 1],
            rounds: usize,
            direction: Direction,
            tweak: u128,
            blocks: &mut [Block],
        ) -> (usize, u128) {
            let mut keys = keys.map(|key| $bc(load128(&key)));
            let [first, ..] = keys;
            let middle = keys.get(1..rounds).unwrap_or_default();
            let last = keys.get(rounds).copied().unwrap_or(first);
            let cipher = |state: &mut [$vec]| {
                for s in state.iter_mut() {
                    *s = $xor(*s, first);
                }
                match direction {
                    Direction::Encrypt => {
                        for &key in middle {
                            for s in state.iter_mut() {
                                *s = $enc(*s, key);
                            }
                        }
                        for s in state.iter_mut() {
                            *s = $enclast(*s, last);
                        }
                    }
                    Direction::Decrypt => {
                        for &key in middle {
                            for s in state.iter_mut() {
                                *s = $dec(*s, key);
                            }
                        }
                        for s in state.iter_mut() {
                            *s = $declast(*s, last);
                        }
                    }
                }
            };
            // `t α^k` per 128-bit lane, k = $lanes: shift both qwords left
            // by k, carry the low one's top bits into the high one, and fold
            // the high one's top bits `c` back in as `c (x^7 + x^2 + x + 1)`.
            let advance = |t: $vec| {
                let spill = $srli::<{ 64 - $lanes }>(t);
                let c = $bsrli::<8>(spill);
                let fold = $xor($xor(c, $slli::<1>(c)), $xor($slli::<2>(c), $slli::<7>(c)));
                $xor($xor($slli::<$lanes>(t), $bslli::<8>(spill)), fold)
            };
            let mut t = $load(&tweak_lanes::<$lanes>(tweak));

            let (groups, rest) = blocks.as_chunks_mut::<$group>();
            for group in groups.iter_mut() {
                let mut tweaks = [$zero(); 8];
                let mut state = [$zero(); 8];
                for ((s, tw), chunk) in state
                    .iter_mut()
                    .zip(tweaks.iter_mut())
                    .zip(group.as_chunks::<$lanes>().0)
                {
                    *tw = t;
                    t = advance(t);
                    *s = $xor($load(chunk), *tw);
                }
                cipher(&mut state);
                for ((s, tw), chunk) in state
                    .iter()
                    .zip(tweaks.iter())
                    .zip(group.as_chunks_mut::<$lanes>().0)
                {
                    *chunk = $store($xor(*s, *tw));
                }
            }
            let (singles, _) = rest.as_chunks_mut::<$lanes>();
            for chunk in singles.iter_mut() {
                let tw = t;
                t = advance(t);
                let mut state = [$xor($load(chunk), tw)];
                cipher(&mut state);
                let [s] = state;
                *chunk = $store($xor(s, tw));
            }
            overwrite(&mut keys, [$zero(); MAX_ROUNDS + 1]);
            let [next, ..] = $store(t);
            let done = groups
                .len()
                .wrapping_mul($group)
                .wrapping_add(singles.len().wrapping_mul($lanes));
            (done, u128::from_le_bytes(next))
        }

        /// GCM's GCTR with GHASH of the ciphertext, over the whole groups
        /// of `blocks`, the first under `counter` (`inc32`). `powers` are
        /// `H^1..=H^$group` of the GHASH key in the POLYVAL domain (see
        /// [`crate::polyval`]) and `acc` its running value; returns the
        /// number of blocks done and the new `acc`. Encrypting, each
        /// group's ciphertext is hashed while the next one is encrypted.
        #[target_feature(enable = $gcm_features)]
        pub(super) fn $gcm(
            keys: &[Block; MAX_ROUNDS + 1],
            rounds: usize,
            powers: &[u128; $group],
            acc: u128,
            counter: &Block,
            blocks: &mut [Block],
            direction: Direction,
        ) -> (usize, u128) {
            let mut keys = keys.map(|key| $bc(load128(&key)));
            let [first, ..] = keys;
            let middle = keys.get(1..rounds).unwrap_or_default();
            let last = keys.get(rounds).copied().unwrap_or(first);
            let encrypt = |state: &mut [$vec]| {
                for s in state.iter_mut() {
                    *s = $xor(*s, first);
                }
                for &key in middle {
                    for s in state.iter_mut() {
                        *s = $enc(*s, key);
                    }
                }
                for s in state.iter_mut() {
                    *s = $enclast(*s, last);
                }
            };
            let reverse = $bc(reverse_mask());

            // Block j of each group is multiplied by H^($group - j).
            let mut table = [[0; 16]; $group];
            for (t, p) in table.iter_mut().zip(powers.iter().rev()) {
                *t = p.to_le_bytes();
            }
            let mut hash_keys = [$zero(); 8];
            for (k, t) in hash_keys.iter_mut().zip(table.as_chunks::<$lanes>().0) {
                *k = $load(t);
            }
            overwrite(&mut table, [[0; 16]; $group]);
            let absorb = |ciphertext: &[$vec; 8], acc: __m128i| {
                let (mut lo, mut mid, mut hi) = ($zero(), $zero(), $zero());
                let mut carry = $zext(acc);
                for (&c, &key) in ciphertext.iter().zip(&hash_keys) {
                    let x = $xor($shuffle(c, reverse), carry);
                    carry = $zero();
                    lo = $xor(lo, $clmul::<0x00>(x, key));
                    hi = $xor(hi, $clmul::<0x11>(x, key));
                    mid = $xor(mid, $xor($clmul::<0x01>(x, key), $clmul::<0x10>(x, key)));
                }
                let (lo, mid, hi) = ($fold(lo), $fold(mid), $fold(hi));
                reduce(
                    _mm_xor_si128(lo, _mm_slli_si128::<8>(mid)),
                    _mm_xor_si128(hi, _mm_srli_si128::<8>(mid)),
                )
            };

            let step = $load(&lane_step::<$lanes>());
            let mut next = $add32(
                $bc(swap_128(load128(counter), Counter::Be32)),
                $load(&lane_offsets::<$lanes>()),
            );
            let mut acc = to_vector(acc);
            let mut pending = None;
            let (groups, _) = blocks.as_chunks_mut::<$group>();
            for group in groups.iter_mut() {
                let mut state = [$zero(); 8];
                for s in &mut state {
                    *s = $shuffle(next, reverse);
                    next = $add32(next, step);
                }
                let mut input = [$zero(); 8];
                for (i, chunk) in input.iter_mut().zip(group.as_chunks::<$lanes>().0) {
                    *i = $load(chunk);
                }
                match direction {
                    Direction::Encrypt => {
                        if let Some(previous) = &pending {
                            acc = absorb(previous, acc);
                        }
                    }
                    Direction::Decrypt => acc = absorb(&input, acc),
                }
                encrypt(&mut state);
                let mut output = [$zero(); 8];
                for ((o, s), i) in output.iter_mut().zip(state).zip(input) {
                    *o = $xor(s, i);
                }
                for (o, chunk) in output.iter().zip(group.as_chunks_mut::<$lanes>().0) {
                    *chunk = $store(*o);
                }
                if direction == Direction::Encrypt {
                    pending = Some(output);
                }
            }
            if let Some(previous) = &pending {
                acc = absorb(previous, acc);
            }
            overwrite(&mut hash_keys, [$zero(); 8]);
            overwrite(&mut keys, [$zero(); MAX_ROUNDS + 1]);
            (groups.len().wrapping_mul($group), from_vector(acc))
        }
    };
}

/// A counter block as an integer: byte-reversed unless `Le32`.
#[target_feature(enable = "ssse3")]
fn swap_128(block: __m128i, kind: Counter) -> __m128i {
    if kind == Counter::Le32 {
        block
    } else {
        _mm_shuffle_epi8(block, reverse_mask())
    }
}

kernels!(
    lanes: 1, group: 8, vec: __m128i,
    aes: "aes,ssse3", gcm: "aes,ssse3,pclmulqdq", fns: (ctr128, xex128, gcm128),
    load: load1, store: store1, zero: _mm_setzero_si128, broadcast: identity,
    zext: identity, fold: identity, xor: _mm_xor_si128, and: _mm_and_si128, or: _mm_or_si128,
    andnot: _mm_andnot_si128, add32: _mm_add_epi32, add64: _mm_add_epi64, slli: _mm_slli_epi64,
    srli: _mm_srli_epi64, bslli: _mm_slli_si128, bsrli: _mm_srli_si128, shuffle: _mm_shuffle_epi8,
    enc: _mm_aesenc_si128, enclast: _mm_aesenclast_si128, dec: _mm_aesdec_si128,
    declast: _mm_aesdeclast_si128, clmul: _mm_clmulepi64_si128,
);
kernels!(
    lanes: 2, group: 16, vec: __m256i,
    aes: "aes,avx2,vaes", gcm: "aes,avx2,vaes,vpclmulqdq", fns: (ctr256, xex256, gcm256),
    load: load256, store: store256, zero: _mm256_setzero_si256,
    broadcast: _mm256_broadcastsi128_si256, zext: _mm256_zextsi128_si256, fold: fold256,
    xor: _mm256_xor_si256, and: _mm256_and_si256, or: _mm256_or_si256,
    andnot: _mm256_andnot_si256, add32: _mm256_add_epi32, add64: _mm256_add_epi64,
    slli: _mm256_slli_epi64, srli: _mm256_srli_epi64, bslli: _mm256_bslli_epi128,
    bsrli: _mm256_bsrli_epi128, shuffle: _mm256_shuffle_epi8, enc: _mm256_aesenc_epi128,
    enclast: _mm256_aesenclast_epi128, dec: _mm256_aesdec_epi128,
    declast: _mm256_aesdeclast_epi128, clmul: _mm256_clmulepi64_epi128,
);
kernels!(
    lanes: 4, group: 32, vec: __m512i,
    aes: "aes,avx512f,avx512bw,vaes", gcm: "aes,avx512f,avx512bw,vaes,vpclmulqdq",
    fns: (ctr512, xex512, gcm512),
    load: load512, store: store512, zero: _mm512_setzero_si512,
    broadcast: _mm512_broadcast_i32x4, zext: _mm512_zextsi128_si512, fold: fold512,
    xor: _mm512_xor_si512, and: _mm512_and_si512, or: _mm512_or_si512,
    andnot: _mm512_andnot_si512, add32: _mm512_add_epi32, add64: _mm512_add_epi64,
    slli: _mm512_slli_epi64, srli: _mm512_srli_epi64, bslli: _mm512_bslli_epi128,
    bsrli: _mm512_bsrli_epi128, shuffle: _mm512_shuffle_epi8, enc: _mm512_aesenc_epi128,
    enclast: _mm512_aesenclast_epi128, dec: _mm512_aesdec_epi128,
    declast: _mm512_aesdeclast_epi128, clmul: _mm512_clmulepi64_epi128,
);
