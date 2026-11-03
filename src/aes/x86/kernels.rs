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

use super::{Block, MAX_ROUNDS, batch, load1, store1};
use crate::block::{Counter, Direction, double};
use crate::platform::cpu;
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
    for (j, block) in (0..=u32::MAX).zip(out.iter_mut()) {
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
        tiers: ($aes_tier:ident, $clmul_tier:ident), gcm: $gcm_features:literal,
        fns: ($ctr:ident, $xex:ident, $gcm:ident, $ghash:ident),
        load: $load:ident, store: $store:ident, zero: $zero:ident, broadcast: $bc:ident,
        zext: $zext:ident, fold: $fold:ident, xor: $xor:ident, and: $and:ident, or: $or:ident,
        andnot: $andnot:ident, add32: $add32:ident, add64: $add64:ident, slli: $slli:ident,
        srli: $srli:ident, bslli: $bslli:ident, bsrli: $bsrli:ident, shuffle: $shuffle:ident,
        enc: $enc:ident, enclast: $enclast:ident, dec: $dec:ident, declast: $declast:ident,
        clmul: $clmul:ident $(,)?
    ) => {
        cpu::kernel! { $aes_tier =>
            /// CTR over the whole registers of `blocks`, the first under
            /// `counter`; the number of blocks done. Counters are kept as
            /// integers: Be32 and Be128 blocks byte-reversed, so each count is
            /// in the low dword or qword, Le32 as they are.
            pub(super) fn $ctr(
                keys: &[Block; MAX_ROUNDS + 1],
                rounds: usize,
                counter: &Block,
                kind: Counter,
                blocks: &mut [Block],
            ) -> usize {
                if blocks.len() < $lanes {
                    return 0;
                }
                let [first, ..] = keys;
                let middle = keys.get(1..rounds).unwrap_or_default();
                let last = $bc(load128(keys.get(rounds).unwrap_or(first)));
                let first = $bc(load128(first));
                let encrypt = |state: &mut [$vec]| {
                    for s in state.iter_mut() {
                        *s = $xor(*s, first);
                    }
                    for key in middle {
                        let key = $bc(load128(key));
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
                let mut state = [$zero(); 8];
                for s in &mut state {
                    *s = swap(next);
                    next = add(next, step);
                }
                batch(&mut state, singles.len(), &encrypt);
                // Lane by lane over all eight, so that the state stays in
                // registers (see `bulk!`).
                for (i, s) in (0..state.len()).zip(&state) {
                    if let Some(chunk) = singles.get_mut(i) {
                        *chunk = $store($xor($load(chunk), *s));
                    }
                }
                groups
                    .len()
                    .wrapping_mul($group)
                    .wrapping_add(singles.len().wrapping_mul($lanes))
            }
        }

        cpu::kernel! { $aes_tier =>
            /// XEX over the whole registers of `blocks`, the first under
            /// `tweak`; the number of blocks done and the next tweak. `keys` are
            /// the decryption round keys when decrypting.
            pub(super) fn $xex(
                keys: &[Block; MAX_ROUNDS + 1],
                rounds: usize,
                direction: Direction,
                tweak: u128,
                blocks: &mut [Block],
            ) -> (usize, u128) {
                let [first, ..] = keys;
                let middle = keys.get(1..rounds).unwrap_or_default();
                let last = $bc(load128(keys.get(rounds).unwrap_or(first)));
                let first = $bc(load128(first));
                let cipher = |state: &mut [$vec]| {
                    for s in state.iter_mut() {
                        *s = $xor(*s, first);
                    }
                    match direction {
                        Direction::Encrypt => {
                            for key in middle {
                                let key = $bc(load128(key));
                                for s in state.iter_mut() {
                                    *s = $enc(*s, key);
                                }
                            }
                            for s in state.iter_mut() {
                                *s = $enclast(*s, last);
                            }
                        }
                        Direction::Decrypt => {
                            for key in middle {
                                let key = $bc(load128(key));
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
                let mut tweaks = [$zero(); 8];
                let mut state = [$zero(); 8];
                // Lane by lane over all eight (see `bulk!`).
                for (i, (s, tw)) in (0..state.len()).zip(state.iter_mut().zip(tweaks.iter_mut())) {
                    if let Some(chunk) = singles.get(i) {
                        *tw = t;
                        t = advance(t);
                        *s = $xor($load(chunk), *tw);
                    }
                }
                batch(&mut state, singles.len(), &cipher);
                for (i, (s, tw)) in (0..state.len()).zip(state.iter().zip(tweaks.iter())) {
                    if let Some(chunk) = singles.get_mut(i) {
                        *chunk = $store($xor(*s, *tw));
                    }
                }
                let [next, ..] = $store(t);
                let done = groups
                    .len()
                    .wrapping_mul($group)
                    .wrapping_add(singles.len().wrapping_mul($lanes));
                (done, u128::from_le_bytes(next))
            }
        }

        cpu::kernel! { $aes_tier + $clmul_tier =>
            /// GCM's GCTR with GHASH of the ciphertext, over the whole registers
            /// of `blocks`, the first under `counter` (`inc32`). `hash` is
            /// `H^1..=H^$group` of the GHASH key in the POLYVAL domain (see
            /// [`crate::polyval`]) and its running value; returns the number
            /// of blocks done and the new running value.
            pub(super) fn $gcm(
                keys: &[Block; MAX_ROUNDS + 1],
                rounds: usize,
                hash: (&[u128; $group], u128),
                counter: &Block,
                blocks: &mut [Block],
                direction: Direction,
            ) -> (usize, u128) {
                let (powers, acc) = hash;
                let (groups, rest) = blocks.as_chunks_mut::<$group>();
                let (singles, _) = rest.as_chunks_mut::<$lanes>();
                if groups.is_empty() && singles.is_empty() {
                    return (0, acc);
                }
                let mut hash_keys = $ghash::keys(powers);
                let mut counter = *counter;
                let mut acc_v = to_vector(acc);
                if !groups.is_empty() {
                    let Some(a) =
                        $ghash::bulk(keys, rounds, &hash_keys, acc_v, &counter, groups, direction)
                    else {
                        overwrite(&mut hash_keys, [$zero(); 8]);
                        return (0, acc);
                    };
                    acc_v = a;
                    let done = groups.len().wrapping_mul($group);
                    Counter::Be32.advance(&mut counter, u64::try_from(done).unwrap_or(0));
                }
                acc_v = $ghash::tail(
                    keys, rounds, &hash_keys, acc_v, &counter, singles, direction,
                );
                overwrite(&mut hash_keys, [$zero(); 8]);
                let done = groups
                    .len()
                    .wrapping_mul($group)
                    .wrapping_add(singles.len().wrapping_mul($lanes));
                (done, from_vector(acc_v))
            }
        }

        /// GHASH for the GCM kernel: block `j` of `k` registers' worth
        /// times `H^(k - j)`, summed unreduced, then reduced once.
        mod $ghash {
            use super::*;

            /// Block j of a group is multiplied by H^($group - j).
            #[target_feature(enable = $gcm_features)]
            pub(super) fn keys(powers: &[u128; $group]) -> [$vec; 8] {
                let mut keys = [$zero(); 8];
                let mut descending = powers.iter().rev();
                for k in &mut keys {
                    let mut lanes = [[0; 16]; $lanes];
                    for (lane, p) in lanes.iter_mut().zip(descending.by_ref()) {
                        *lane = p.to_le_bytes();
                    }
                    *k = $load(&lanes);
                    // A single lane never leaves a register.
                    if $lanes > 1 {
                        overwrite(&mut lanes, [[0; 16]; $lanes]);
                    }
                }
                keys
            }

            /// Adds `(chunk ^ carry) key` to the unreduced `[lo, mid, hi]`.
            #[target_feature(enable = $gcm_features)]
            pub(super) fn multiply(
                chunk: &[Block; $lanes],
                key: $vec,
                reverse: $vec,
                carry: $vec,
                [lo, mid, hi]: [$vec; 3],
            ) -> [$vec; 3] {
                let x = $xor($shuffle($load(chunk), reverse), carry);
                [
                    $xor(lo, $clmul::<0x00>(x, key)),
                    $xor(mid, $xor($clmul::<0x01>(x, key), $clmul::<0x10>(x, key))),
                    $xor(hi, $clmul::<0x11>(x, key)),
                ]
            }

            #[target_feature(enable = $gcm_features)]
            pub(super) fn reduce_sums([lo, mid, hi]: [$vec; 3]) -> __m128i {
                let (lo, mid, hi) = ($fold(lo), $fold(mid), $fold(hi));
                reduce(
                    _mm_xor_si128(lo, _mm_slli_si128::<8>(mid)),
                    _mm_xor_si128(hi, _mm_srli_si128::<8>(mid)),
                )
            }

            /// `chunks` (at most eight) by the last `chunks.len()` of `keys`.
            #[target_feature(enable = $gcm_features)]
            pub(super) fn absorb(
                chunks: &[[Block; $lanes]],
                keys: &[$vec; 8],
                reverse: $vec,
                acc: __m128i,
            ) -> __m128i {
                let skip = keys.len().saturating_sub(chunks.len());
                let mut sums = [$zero(); 3];
                let mut carry = $zext(acc);
                for (chunk, &key) in chunks.iter().zip(keys.get(skip..).unwrap_or_default()) {
                    sums = multiply(chunk, key, reverse, carry, sums);
                    carry = $zero();
                }
                reduce_sums(sums)
            }

            /// The counters from `counter`, as integers (see [`super::swap_128`]).
            #[target_feature(enable = $gcm_features)]
            fn counters(counter: &Block) -> $vec {
                $add32(
                    $bc(swap_128(load128(counter), Counter::Be32)),
                    $load(&lane_offsets::<$lanes>()),
                )
            }

            /// Whole groups: each group's GHASH runs one register per AES
            /// round of another group's, so that both stay in the
            /// out-of-order window: the previous group's ciphertext when
            /// encrypting, the group's own when decrypting. `None` if the
            /// key has fewer than eight middle rounds (no AES key size).
            ///
            /// Its own function, round keys copied to the stack: LLVM
            /// allocates the loop's registers better that way.
            #[inline(never)]
            #[target_feature(enable = $gcm_features)]
            pub(super) fn bulk(
                keys: &[Block; MAX_ROUNDS + 1],
                rounds: usize,
                hash_keys: &[$vec; 8],
                mut acc: __m128i,
                counter: &Block,
                groups: &mut [[Block; $group]],
                direction: Direction,
            ) -> Option<__m128i> {
                let mut keys = keys.map(|key| $bc(load128(&key)));
                let [first, ..] = keys;
                let middle = keys.get(1..rounds).unwrap_or_default();
                let last = keys.get(rounds).copied().unwrap_or(first);
                let Some((paired, unpaired)) = middle.split_first_chunk::<8>() else {
                    overwrite(&mut keys, [$zero(); MAX_ROUNDS + 1]);
                    return None;
                };
                let reverse = $bc(reverse_mask());
                let stitched = |state: &mut [$vec; 8], hashed: &[[Block; $lanes]], acc: __m128i| {
                    let mut sums = [$zero(); 3];
                    let mut carry = $zext(acc);
                    for ((&key, chunk), &hash_key) in paired.iter().zip(hashed).zip(hash_keys) {
                        for s in state.iter_mut() {
                            *s = $enc(*s, key);
                        }
                        sums = multiply(chunk, hash_key, reverse, carry, sums);
                        carry = $zero();
                    }
                    for &key in unpaired {
                        for s in state.iter_mut() {
                            *s = $enc(*s, key);
                        }
                    }
                    reduce_sums(sums)
                };

                let step = $load(&lane_step::<$lanes>());
                let mut next = counters(counter);
                for i in 0..groups.len() {
                    let mut state = [$zero(); 8];
                    for s in &mut state {
                        *s = $xor($shuffle(next, reverse), first);
                        next = $add32(next, step);
                    }
                    let hashed = match direction {
                        Direction::Encrypt => i.checked_sub(1),
                        Direction::Decrypt => Some(i),
                    };
                    match hashed.and_then(|j| groups.get(j)) {
                        Some(group) => acc = stitched(&mut state, group.as_chunks().0, acc),
                        None => {
                            for &key in middle {
                                for s in &mut state {
                                    *s = $enc(*s, key);
                                }
                            }
                        }
                    }
                    let group = groups.get_mut(i).map(|g| g.as_chunks_mut::<$lanes>().0);
                    for (s, chunk) in state.iter().zip(group.unwrap_or_default()) {
                        *chunk = $store($xor($load(chunk), $enclast(*s, last)));
                    }
                }
                if direction == Direction::Encrypt {
                    if let Some(group) = groups.last() {
                        acc = absorb(group.as_chunks().0, hash_keys, reverse, acc);
                    }
                }
                overwrite(&mut keys, [$zero(); MAX_ROUNDS + 1]);
                Some(acc)
            }

            /// Fewer registers than a group: CTR as one [`batch`], and GHASH
            /// by the top powers after (encrypting) or before (decrypting)
            /// it. Round keys are read in place: no copy to set up for a
            /// short input.
            #[target_feature(enable = $gcm_features)]
            pub(super) fn tail(
                keys: &[Block; MAX_ROUNDS + 1],
                rounds: usize,
                hash_keys: &[$vec; 8],
                mut acc: __m128i,
                counter: &Block,
                singles: &mut [[Block; $lanes]],
                direction: Direction,
            ) -> __m128i {
                if singles.is_empty() {
                    return acc;
                }
                let reverse = $bc(reverse_mask());
                if direction == Direction::Decrypt {
                    acc = absorb(singles, hash_keys, reverse, acc);
                }
                let [first, ..] = keys;
                let middle = keys.get(1..rounds).unwrap_or_default();
                let last = $bc(load128(keys.get(rounds).unwrap_or(first)));
                let first = $bc(load128(first));
                let step = $load(&lane_step::<$lanes>());
                let mut next = counters(counter);
                let mut state = [$zero(); 8];
                for s in &mut state {
                    *s = $xor($shuffle(next, reverse), first);
                    next = $add32(next, step);
                }
                let encrypt = |state: &mut [$vec]| {
                    for key in middle {
                        let key = $bc(load128(key));
                        for s in state.iter_mut() {
                            *s = $enc(*s, key);
                        }
                    }
                    for s in state.iter_mut() {
                        *s = $enclast(*s, last);
                    }
                };
                batch(&mut state, singles.len(), &encrypt);
                for (i, s) in (0..state.len()).zip(&state) {
                    if let Some(chunk) = singles.get_mut(i) {
                        *chunk = $store($xor($load(chunk), *s));
                    }
                }
                if direction == Direction::Encrypt {
                    acc = absorb(singles, hash_keys, reverse, acc);
                }
                acc
            }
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
    tiers: (AesNi, Clmul), gcm: "aes,ssse3,pclmulqdq", fns: (ctr128, xex128, gcm128, ghash128),
    load: load1, store: store1, zero: _mm_setzero_si128, broadcast: identity,
    zext: identity, fold: identity, xor: _mm_xor_si128, and: _mm_and_si128, or: _mm_or_si128,
    andnot: _mm_andnot_si128, add32: _mm_add_epi32, add64: _mm_add_epi64, slli: _mm_slli_epi64,
    srli: _mm_srli_epi64, bslli: _mm_slli_si128, bsrli: _mm_srli_si128, shuffle: _mm_shuffle_epi8,
    enc: _mm_aesenc_si128, enclast: _mm_aesenclast_si128, dec: _mm_aesdec_si128,
    declast: _mm_aesdeclast_si128, clmul: _mm_clmulepi64_si128,
);
kernels!(
    lanes: 1, group: 8, vec: __m128i,
    tiers: (AesNiAvx, Clmul), gcm: "aes,ssse3,avx,pclmulqdq",
    fns: (ctr128v, xex128v, gcm128v, ghash128v),
    load: load1, store: store1, zero: _mm_setzero_si128, broadcast: identity,
    zext: identity, fold: identity, xor: _mm_xor_si128, and: _mm_and_si128, or: _mm_or_si128,
    andnot: _mm_andnot_si128, add32: _mm_add_epi32, add64: _mm_add_epi64, slli: _mm_slli_epi64,
    srli: _mm_srli_epi64, bslli: _mm_slli_si128, bsrli: _mm_srli_si128, shuffle: _mm_shuffle_epi8,
    enc: _mm_aesenc_si128, enclast: _mm_aesenclast_si128, dec: _mm_aesdec_si128,
    declast: _mm_aesdeclast_si128, clmul: _mm_clmulepi64_si128,
);
kernels!(
    lanes: 2, group: 16, vec: __m256i,
    tiers: (Vaes256, Vpclmul256), gcm: "aes,avx2,vaes,vpclmulqdq", fns: (ctr256, xex256, gcm256, ghash256),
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
    tiers: (Vaes512, Vpclmul512), gcm: "aes,avx512f,avx512bw,vaes,vpclmulqdq",
    fns: (ctr512, xex512, gcm512, ghash512),
    load: load512, store: store512, zero: _mm512_setzero_si512,
    broadcast: _mm512_broadcast_i32x4, zext: _mm512_zextsi128_si512, fold: fold512,
    xor: _mm512_xor_si512, and: _mm512_and_si512, or: _mm512_or_si512,
    andnot: _mm512_andnot_si512, add32: _mm512_add_epi32, add64: _mm512_add_epi64,
    slli: _mm512_slli_epi64, srli: _mm512_srli_epi64, bslli: _mm512_bslli_epi128,
    bsrli: _mm512_bsrli_epi128, shuffle: _mm512_shuffle_epi8, enc: _mm512_aesenc_epi128,
    enclast: _mm512_aesenclast_epi128, dec: _mm512_aesdec_epi128,
    declast: _mm512_aesdeclast_epi128, clmul: _mm512_clmulepi64_epi128,
);
