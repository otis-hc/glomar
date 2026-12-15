//! [`super::lanes`]' compressions in vector registers (Intel Intrinsics
//! Guide), a word of every lane per register: eight SHA-256 or four SHA-512
//! lanes in AVX2's, four or two in SSE2's. Neither has a vector rotate, so
//! `ROTR^n` is a shift each way, `XOR`ed. The blocks are byte-swapped
//! (VPSHUFB, or shuffles and shifts on SSE2) and transposed into words.

use super::lanes::{LANES, State};
use super::{K256, K512, rounds16};
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { Sha2LanesAvx2 =>
    pub(super) fn sha256_avx2(state: &mut State<u32>, blocks: &[[u8; 64]; LANES]) {
        avx2::sha256(state, blocks);
    }
}

cpu::kernel! { Sha2LanesAvx2 =>
    pub(super) fn sha512_avx2(state: &mut State<u64>, blocks: &[[u8; 128]; LANES]) {
        avx2::sha512(state, blocks);
    }
}

// SSE2 is baseline on x86-64: inlined, its frame would stack under the
// caller's.
cpu::kernel! { Sha2LanesSse2 =>
    #[inline(never)]
    pub(super) fn sha256_sse2(state: &mut State<u32>, blocks: &[[u8; 64]; LANES]) {
        sse2::sha256(state, blocks);
    }
}

cpu::kernel! { Sha2LanesSse2 =>
    #[inline(never)]
    pub(super) fn sha512_sse2(state: &mut State<u64>, blocks: &[[u8; 128]; LANES]) {
        sse2::sha512(state, blocks);
    }
}

/// One round of FIPS 180-4 §6.2.2 / §6.4.2 step 3 across the lanes, as
/// `super::round`: the new `a` lands in `$v[$h]`, the new `e` in `$v[$d]`.
macro_rules! round {
    ($add:ident, $big0:ident, $big1:ident, $v:ident, $wk:expr;
     $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $f:literal, $g:literal, $h:literal) => {{
        let ch = xor(and($v[$e], $v[$f]), andnot($v[$e], $v[$g]));
        let t1 = $add($add($v[$h], $big1($v[$e])), $add(ch, $wk));
        $v[$d] = $add($v[$d], t1);
        let maj = xor($v[$b], and(xor($v[$a], $v[$b]), xor($v[$b], $v[$c])));
        $v[$h] = $add(t1, $add($big0($v[$a]), maj));
    }};
}

/// Round `$i` of a chunk of sixteen, then `W_{t+16}` into `$w[$i]` while
/// `$more`.
macro_rules! step {
    ($add:ident, $set:ident, $sigma:ident, $v:ident, $w:ident, $k:ident, $more:ident, $i:literal;
     $($x:literal),+) => {
        round!($add, big0, big1, $v, $add($w[$i], $set($k[$i])); $($x),+);
        if $more {
            $w[$i] = $add(
                $add($sigma::small1($w[($i + 14) & 15]), $w[($i + 9) & 15]),
                $add($sigma::small0($w[($i + 1) & 15]), $w[$i]),
            );
        }
    };
}

/// The rotations, Σ and σ, and both compressions, on whatever vector `V`
/// and operations the module defines.
macro_rules! compressions {
    ($feature:literal) => {
        #[target_feature(enable = $feature)]
        fn rotr32<const R: i32, const L: i32>(x: V) -> V {
            xor(srl32::<R>(x), sll32::<L>(x))
        }

        #[target_feature(enable = $feature)]
        fn rotr64<const R: i32, const L: i32>(x: V) -> V {
            xor(srl64::<R>(x), sll64::<L>(x))
        }

        mod s256 {
            use super::{V, rotr32, srl32, xor};

            #[target_feature(enable = $feature)]
            pub(super) fn big0(x: V) -> V {
                xor(
                    xor(rotr32::<2, 30>(x), rotr32::<13, 19>(x)),
                    rotr32::<22, 10>(x),
                )
            }
            #[target_feature(enable = $feature)]
            pub(super) fn big1(x: V) -> V {
                xor(
                    xor(rotr32::<6, 26>(x), rotr32::<11, 21>(x)),
                    rotr32::<25, 7>(x),
                )
            }
            #[target_feature(enable = $feature)]
            pub(super) fn small0(x: V) -> V {
                xor(xor(rotr32::<7, 25>(x), rotr32::<18, 14>(x)), srl32::<3>(x))
            }
            #[target_feature(enable = $feature)]
            pub(super) fn small1(x: V) -> V {
                xor(
                    xor(rotr32::<17, 15>(x), rotr32::<19, 13>(x)),
                    srl32::<10>(x),
                )
            }
        }

        mod s512 {
            use super::{V, rotr64, srl64, xor};

            #[target_feature(enable = $feature)]
            pub(super) fn big0(x: V) -> V {
                xor(
                    xor(rotr64::<28, 36>(x), rotr64::<34, 30>(x)),
                    rotr64::<39, 25>(x),
                )
            }
            #[target_feature(enable = $feature)]
            pub(super) fn big1(x: V) -> V {
                xor(
                    xor(rotr64::<14, 50>(x), rotr64::<18, 46>(x)),
                    rotr64::<41, 23>(x),
                )
            }
            #[target_feature(enable = $feature)]
            pub(super) fn small0(x: V) -> V {
                xor(xor(rotr64::<1, 63>(x), rotr64::<8, 56>(x)), srl64::<7>(x))
            }
            #[target_feature(enable = $feature)]
            pub(super) fn small1(x: V) -> V {
                xor(xor(rotr64::<19, 45>(x), rotr64::<61, 3>(x)), srl64::<6>(x))
            }
        }

        /// One block per lane: `w`, the message words, becomes the schedule
        /// window.
        #[target_feature(enable = $feature)]
        fn compress256(state: &mut [V; 8], w: &mut [V; 16]) {
            use s256::{big0, big1};
            let mut v = *state;
            for (chunk, k) in (0..4u8).zip(K256.as_chunks::<16>().0) {
                let more = chunk < 3;
                rounds16!(step, add32, set32, s256, v, w, k, more);
            }
            for (s, x) in state.iter_mut().zip(v) {
                *s = add32(*s, x);
            }
        }

        #[target_feature(enable = $feature)]
        fn compress512(state: &mut [V; 8], w: &mut [V; 16]) {
            use s512::{big0, big1};
            let mut v = *state;
            for (chunk, k) in (0..5u8).zip(K512.as_chunks::<16>().0) {
                let more = chunk < 4;
                rounds16!(step, add64, set64, s512, v, w, k, more);
            }
            for (s, x) in state.iter_mut().zip(v) {
                *s = add64(*s, x);
            }
        }
    };
}

mod avx2 {
    use super::{K256, K512, LANES, State, overwrite, rounds16};
    use crate::platform::simd::arch::{
        __m256i, _mm256_add_epi32, _mm256_add_epi64, _mm256_and_si256, _mm256_andnot_si256,
        _mm256_permute2x128_si256, _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_setzero_si256,
        _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_slli_epi64, _mm256_srli_epi32,
        _mm256_srli_epi64, _mm256_unpackhi_epi64, _mm256_unpacklo_epi64, _mm256_xor_si256,
    };
    use crate::platform::simd::{
        load_u8x32, load_u32x8, load_u64x4, store_u32x8, store_u64x4, transpose_u32x8,
    };

    type V = __m256i;

    #[target_feature(enable = "avx2")]
    fn add32(a: V, b: V) -> V {
        _mm256_add_epi32(a, b)
    }
    #[target_feature(enable = "avx2")]
    fn add64(a: V, b: V) -> V {
        _mm256_add_epi64(a, b)
    }
    #[target_feature(enable = "avx2")]
    fn set32(k: u32) -> V {
        _mm256_set1_epi32(k.cast_signed())
    }
    #[target_feature(enable = "avx2")]
    fn set64(k: u64) -> V {
        _mm256_set1_epi64x(k.cast_signed())
    }
    #[target_feature(enable = "avx2")]
    fn srl32<const N: i32>(x: V) -> V {
        _mm256_srli_epi32::<N>(x)
    }
    #[target_feature(enable = "avx2")]
    fn sll32<const N: i32>(x: V) -> V {
        _mm256_slli_epi32::<N>(x)
    }
    #[target_feature(enable = "avx2")]
    fn srl64<const N: i32>(x: V) -> V {
        _mm256_srli_epi64::<N>(x)
    }
    #[target_feature(enable = "avx2")]
    fn sll64<const N: i32>(x: V) -> V {
        _mm256_slli_epi64::<N>(x)
    }
    #[target_feature(enable = "avx2")]
    fn xor(a: V, b: V) -> V {
        _mm256_xor_si256(a, b)
    }
    #[target_feature(enable = "avx2")]
    fn and(a: V, b: V) -> V {
        _mm256_and_si256(a, b)
    }
    /// `!a & b`.
    #[target_feature(enable = "avx2")]
    fn andnot(a: V, b: V) -> V {
        _mm256_andnot_si256(a, b)
    }

    compressions!("avx2");

    /// Big-endian 32-bit and 64-bit words to little-endian, for VPSHUFB.
    static SWAP32: [u8; 32] = [
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8,
        15, 14, 13, 12,
    ];
    static SWAP64: [u8; 32] = [
        7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13,
        12, 11, 10, 9, 8,
    ];

    /// The bytes `32 * part..` of a block, byte-swapped by `swap`.
    #[target_feature(enable = "avx2")]
    fn row<const B: usize>(block: &[u8; B], part: usize, swap: V) -> V {
        let bytes = block
            .as_chunks::<32>()
            .0
            .get(part)
            .copied()
            .unwrap_or([0; 32]);
        _mm256_shuffle_epi8(load_u8x32(&bytes), swap)
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn sha256(state: &mut State<u32>, blocks: &[[u8; 64]; LANES]) {
        let swap = load_u8x32(&SWAP32);
        let mut w = [_mm256_setzero_si256(); 16];
        for (part, words) in w.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *words = blocks.each_ref().map(|block| row(block, part, swap));
            transpose_u32x8(words);
        }
        let mut v = state.each_ref().map(|lanes| load_u32x8(lanes));
        compress256(&mut v, &mut w);
        for (lanes, x) in state.iter_mut().zip(v) {
            *lanes = store_u32x8(x);
        }
        overwrite(&mut w, [_mm256_setzero_si256(); 16]);
    }

    /// Lanes `0..4`, then `4..8`. A transpose of four lanes' 64-bit words
    /// interleaves pairs within the 128-bit halves, which VPERM2I128 then
    /// swaps into place.
    #[target_feature(enable = "avx2")]
    pub(super) fn sha512(state: &mut State<u64>, blocks: &[[u8; 128]; LANES]) {
        let swap = load_u8x32(&SWAP64);
        let groups = blocks.as_chunks::<4>().0;
        for (g, group) in groups.iter().enumerate() {
            let mut w = [_mm256_setzero_si256(); 16];
            for (part, words) in w.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let [r0, r1, r2, r3] = group.each_ref().map(|block| row(block, part, swap));
                let (t0, t1) = (_mm256_unpacklo_epi64(r0, r1), _mm256_unpackhi_epi64(r0, r1));
                let (t2, t3) = (_mm256_unpacklo_epi64(r2, r3), _mm256_unpackhi_epi64(r2, r3));
                *words = [
                    _mm256_permute2x128_si256::<0x20>(t0, t2),
                    _mm256_permute2x128_si256::<0x20>(t1, t3),
                    _mm256_permute2x128_si256::<0x31>(t0, t2),
                    _mm256_permute2x128_si256::<0x31>(t1, t3),
                ];
            }
            let quarter =
                |lanes: &[u64; LANES]| lanes.as_chunks::<4>().0.get(g).copied().unwrap_or([0; 4]);
            let mut v = state.each_ref().map(|lanes| load_u64x4(&quarter(lanes)));
            compress512(&mut v, &mut w);
            for (lanes, x) in state.iter_mut().zip(v) {
                if let Some(out) = lanes.as_chunks_mut::<4>().0.get_mut(g) {
                    *out = store_u64x4(x);
                }
            }
            overwrite(&mut w, [_mm256_setzero_si256(); 16]);
        }
    }
}

mod sse2 {
    use super::{K256, K512, LANES, State, overwrite, rounds16};
    use crate::platform::simd::arch::{
        __m128i, _mm_add_epi32, _mm_add_epi64, _mm_and_si128, _mm_andnot_si128, _mm_or_si128,
        _mm_set1_epi32, _mm_set1_epi64x, _mm_setzero_si128, _mm_shufflehi_epi16,
        _mm_shufflelo_epi16, _mm_slli_epi16, _mm_slli_epi32, _mm_slli_epi64, _mm_srli_epi16,
        _mm_srli_epi32, _mm_srli_epi64, _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi32,
        _mm_unpacklo_epi64, _mm_xor_si128,
    };
    use crate::platform::simd::{load_u32x4, load_u64x2, load128, store_u32x4, store_u64x2};

    type V = __m128i;

    #[target_feature(enable = "sse2")]
    fn add32(a: V, b: V) -> V {
        _mm_add_epi32(a, b)
    }
    #[target_feature(enable = "sse2")]
    fn add64(a: V, b: V) -> V {
        _mm_add_epi64(a, b)
    }
    #[target_feature(enable = "sse2")]
    fn set32(k: u32) -> V {
        _mm_set1_epi32(k.cast_signed())
    }
    #[target_feature(enable = "sse2")]
    fn set64(k: u64) -> V {
        _mm_set1_epi64x(k.cast_signed())
    }
    #[target_feature(enable = "sse2")]
    fn srl32<const N: i32>(x: V) -> V {
        _mm_srli_epi32::<N>(x)
    }
    #[target_feature(enable = "sse2")]
    fn sll32<const N: i32>(x: V) -> V {
        _mm_slli_epi32::<N>(x)
    }
    #[target_feature(enable = "sse2")]
    fn srl64<const N: i32>(x: V) -> V {
        _mm_srli_epi64::<N>(x)
    }
    #[target_feature(enable = "sse2")]
    fn sll64<const N: i32>(x: V) -> V {
        _mm_slli_epi64::<N>(x)
    }
    #[target_feature(enable = "sse2")]
    fn xor(a: V, b: V) -> V {
        _mm_xor_si128(a, b)
    }
    #[target_feature(enable = "sse2")]
    fn and(a: V, b: V) -> V {
        _mm_and_si128(a, b)
    }
    /// `!a & b`.
    #[target_feature(enable = "sse2")]
    fn andnot(a: V, b: V) -> V {
        _mm_andnot_si128(a, b)
    }

    compressions!("sse2");

    /// Swaps the bytes of each 16-bit word.
    #[target_feature(enable = "sse2")]
    fn swap_halves(x: V) -> V {
        _mm_or_si128(_mm_slli_epi16::<8>(x), _mm_srli_epi16::<8>(x))
    }

    /// The bytes `16 * part..` of a block, as big-endian 32-bit words.
    #[target_feature(enable = "sse2")]
    fn row32(block: &[u8; 64], part: usize) -> V {
        let bytes = block
            .as_chunks::<16>()
            .0
            .get(part)
            .copied()
            .unwrap_or([0; 16]);
        let x = load128(&bytes);
        swap_halves(_mm_shufflehi_epi16::<0xb1>(_mm_shufflelo_epi16::<0xb1>(x)))
    }

    /// As [`row32`], 64-bit words.
    #[target_feature(enable = "sse2")]
    fn row64(block: &[u8; 128], part: usize) -> V {
        let bytes = block
            .as_chunks::<16>()
            .0
            .get(part)
            .copied()
            .unwrap_or([0; 16]);
        let x = load128(&bytes);
        swap_halves(_mm_shufflehi_epi16::<0x1b>(_mm_shufflelo_epi16::<0x1b>(x)))
    }

    /// Lanes `0..4`, then `4..8`.
    #[target_feature(enable = "sse2")]
    pub(super) fn sha256(state: &mut State<u32>, blocks: &[[u8; 64]; LANES]) {
        for (g, group) in blocks.as_chunks::<4>().0.iter().enumerate() {
            let mut w = [_mm_setzero_si128(); 16];
            for (part, words) in w.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let [r0, r1, r2, r3] = group.each_ref().map(|block| row32(block, part));
                let (a0, a1) = (_mm_unpacklo_epi32(r0, r1), _mm_unpackhi_epi32(r0, r1));
                let (a2, a3) = (_mm_unpacklo_epi32(r2, r3), _mm_unpackhi_epi32(r2, r3));
                *words = [
                    _mm_unpacklo_epi64(a0, a2),
                    _mm_unpackhi_epi64(a0, a2),
                    _mm_unpacklo_epi64(a1, a3),
                    _mm_unpackhi_epi64(a1, a3),
                ];
            }
            let half =
                |lanes: &[u32; LANES]| lanes.as_chunks::<4>().0.get(g).copied().unwrap_or([0; 4]);
            let mut v = state.each_ref().map(|lanes| load_u32x4(&half(lanes)));
            compress256(&mut v, &mut w);
            for (lanes, x) in state.iter_mut().zip(v) {
                if let Some(out) = lanes.as_chunks_mut::<4>().0.get_mut(g) {
                    *out = store_u32x4(x);
                }
            }
            overwrite(&mut w, [_mm_setzero_si128(); 16]);
        }
    }

    /// Two lanes at a time.
    #[target_feature(enable = "sse2")]
    pub(super) fn sha512(state: &mut State<u64>, blocks: &[[u8; 128]; LANES]) {
        for (g, [b0, b1]) in blocks.as_chunks::<2>().0.iter().enumerate() {
            let mut w = [_mm_setzero_si128(); 16];
            for (part, words) in w.as_chunks_mut::<2>().0.iter_mut().enumerate() {
                let (r0, r1) = (row64(b0, part), row64(b1, part));
                *words = [_mm_unpacklo_epi64(r0, r1), _mm_unpackhi_epi64(r0, r1)];
            }
            let pair =
                |lanes: &[u64; LANES]| lanes.as_chunks::<2>().0.get(g).copied().unwrap_or([0; 2]);
            let mut v = state.each_ref().map(|lanes| load_u64x2(&pair(lanes)));
            compress512(&mut v, &mut w);
            for (lanes, x) in state.iter_mut().zip(v) {
                if let Some(out) = lanes.as_chunks_mut::<2>().0.get_mut(g) {
                    *out = store_u64x2(x);
                }
            }
            overwrite(&mut w, [_mm_setzero_si128(); 16]);
        }
    }
}
