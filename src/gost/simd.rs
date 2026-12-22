//! Registers of 1, 2 or 4 lanes of 16 bytes, and the byte operations the
//! vector tiers of these algorithms are written in: a module per width with
//! the same names, from the Intel Intrinsics Guide's and the Arm ACLE's
//! intrinsics. Each needs its target features enabled.

/// The operations of one x86 width.
#[cfg(target_feature = "sse2")]
macro_rules! x86_width {
    ($(#[$doc:meta])* $name:ident: $feature:literal, $v:ident, $lanes:literal,
     $load:ident, $store:ident, $splat:expr, $set1:ident, $xor:ident, $and:ident,
     $or:ident, $andnot:ident, $srli:ident, $add:ident, $add32:ident, $slli32:ident,
     $srli32:ident, $adds:ident, $sub:ident, $min:ident,
     $shuffle:ident, $lo8:ident, $hi8:ident, $lo16:ident, $hi16:ident,
     $zero8:expr, $eq8:expr, $ge8:expr, $top_bit8:expr) => {
        $(#[$doc])*
        #[allow(dead_code, reason = "each algorithm uses its own")]
        pub(super) mod $name {
            #[allow(clippy::wildcard_imports, reason = "a width's intrinsics")]
            use crate::platform::simd::arch::*;
            use crate::platform::simd::load128;

            pub(crate) type V = $v;
            pub(crate) const LANES: usize = $lanes;

            #[allow(clippy::missing_const_for_fn, reason = "one width's is")]
            #[target_feature(enable = $feature)]
            pub(crate) fn load(x: &[[u8; 16]; LANES]) -> V {
                crate::platform::simd::$load(x)
            }

            #[allow(clippy::missing_const_for_fn, reason = "one width's is")]
            #[target_feature(enable = $feature)]
            pub(crate) fn store(x: V) -> [[u8; 16]; LANES] {
                crate::platform::simd::$store(x)
            }

            /// `x` in every lane.
            #[target_feature(enable = $feature)]
            pub(crate) fn splat(x: &[u8; 16]) -> V {
                ($splat)(load128(x))
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn set1(x: u8) -> V {
                $set1(x.cast_signed())
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn xor(a: V, b: V) -> V {
                $xor(a, b)
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn and(a: V, b: V) -> V {
                $and(a, b)
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn or(a: V, b: V) -> V {
                $or(a, b)
            }

            /// `!a & b`.
            #[target_feature(enable = $feature)]
            pub(crate) fn andnot(a: V, b: V) -> V {
                $andnot(a, b)
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn add8(a: V, b: V) -> V {
                $add(a, b)
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn add32(a: V, b: V) -> V {
                $add32(a, b)
            }

            /// Each 32-bit element rotated left by `L`, with `R = 32 - L`.
            #[target_feature(enable = $feature)]
            pub(crate) fn rotate32<const L: i32, const R: i32>(x: V) -> V {
                $or($slli32::<L>(x), $srli32::<R>(x))
            }

            /// Saturating, unsigned.
            #[target_feature(enable = $feature)]
            pub(crate) fn adds8(a: V, b: V) -> V {
                $adds(a, b)
            }

            #[target_feature(enable = $feature)]
            pub(crate) fn sub8(a: V, b: V) -> V {
                $sub(a, b)
            }

            /// Unsigned.
            #[target_feature(enable = $feature)]
            pub(crate) fn min8(a: V, b: V) -> V {
                $min(a, b)
            }

            /// All ones in the zero bytes.
            #[target_feature(enable = $feature)]
            pub(crate) fn zero8(x: V) -> V {
                ($zero8)(x)
            }

            /// All ones where the bytes are equal.
            #[target_feature(enable = $feature)]
            pub(crate) fn eq8(a: V, b: V) -> V {
                ($eq8)(a, b)
            }

            /// All ones where `a >= b`, unsigned.
            #[target_feature(enable = $feature)]
            pub(crate) fn ge8(a: V, b: V) -> V {
                ($ge8)(a, b)
            }

            /// All ones in the bytes whose top bit is set.
            #[target_feature(enable = $feature)]
            pub(crate) fn top_bit8(x: V) -> V {
                ($top_bit8)(x)
            }

            /// Byte `i` of each lane of `table`, zero where the top bit of
            /// `i` is set.
            #[target_feature(enable = $feature)]
            pub(crate) fn shuffle(table: V, i: V) -> V {
                $shuffle(table, i)
            }

            /// The low and high nibble of each byte.
            #[target_feature(enable = $feature)]
            pub(crate) fn nibbles(x: V) -> [V; 2] {
                let low = $set1(0x0f);
                [$and(x, low), $and($srli::<4>(x), low)]
            }

            /// The low, then the high bytes of each lane of `a` and `b`,
            /// alternating.
            #[target_feature(enable = $feature)]
            pub(crate) fn zip8(a: V, b: V) -> [V; 2] {
                [$lo8(a, b), $hi8(a, b)]
            }

            /// [`zip8`] with 16-bit elements.
            #[target_feature(enable = $feature)]
            pub(crate) fn zip16(a: V, b: V) -> [V; 2] {
                [$lo16(a, b), $hi16(a, b)]
            }
        }
    };
}

#[cfg(target_feature = "sse2")]
x86_width! {
    /// SSSE3.
    ssse3: "ssse3", __m128i, 1, load_lane, store_lane, |x| x, _mm_set1_epi8,
    _mm_xor_si128, _mm_and_si128, _mm_or_si128, _mm_andnot_si128, _mm_srli_epi16,
    _mm_add_epi8, _mm_add_epi32, _mm_slli_epi32, _mm_srli_epi32, _mm_adds_epu8, _mm_sub_epi8, _mm_min_epu8, _mm_shuffle_epi8, _mm_unpacklo_epi8,
    _mm_unpackhi_epi8, _mm_unpacklo_epi16, _mm_unpackhi_epi16,
    |x| _mm_cmpeq_epi8(x, _mm_setzero_si128()),
    |a, b| _mm_cmpeq_epi8(a, b),
    |a, b| _mm_cmpeq_epi8(_mm_max_epu8(a, b), a),
    |x| _mm_cmpgt_epi8(_mm_setzero_si128(), x)
}

#[cfg(target_feature = "sse2")]
x86_width! {
    /// AVX2.
    avx2: "avx2", __m256i, 2, load256, store256, |x| _mm256_broadcastsi128_si256(x),
    _mm256_set1_epi8, _mm256_xor_si256, _mm256_and_si256, _mm256_or_si256,
    _mm256_andnot_si256, _mm256_srli_epi16, _mm256_add_epi8, _mm256_add_epi32,
    _mm256_slli_epi32, _mm256_srli_epi32, _mm256_adds_epu8, _mm256_sub_epi8,
    _mm256_min_epu8, _mm256_shuffle_epi8, _mm256_unpacklo_epi8, _mm256_unpackhi_epi8,
    _mm256_unpacklo_epi16, _mm256_unpackhi_epi16,
    |x| _mm256_cmpeq_epi8(x, _mm256_setzero_si256()),
    |a, b| _mm256_cmpeq_epi8(a, b),
    |a, b| _mm256_cmpeq_epi8(_mm256_max_epu8(a, b), a),
    |x| _mm256_cmpgt_epi8(_mm256_setzero_si256(), x)
}

/// Advanced SIMD.
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
#[allow(dead_code, reason = "each algorithm uses its own")]
pub(super) mod neon {
    use crate::platform::neon::{load_u8, store_u8};
    use core::arch::aarch64::{
        uint8x16_t, vaddq_u8, vaddq_u32, vandq_u8, vbicq_u8, vceqq_u8, vceqzq_u8, vcgeq_u8,
        vcltzq_s8, vdupq_n_u8, veorq_u8, vminq_u8, vorrq_u8, vqaddq_u8, vqtbl1q_u8,
        vreinterpretq_s8_u8, vreinterpretq_u8_u16, vreinterpretq_u8_u32, vreinterpretq_u16_u8,
        vreinterpretq_u32_u8, vshlq_n_u32, vshrq_n_u8, vsriq_n_u32, vsubq_u8, vzip1q_u8,
        vzip1q_u16, vzip2q_u8, vzip2q_u16,
    };

    pub(crate) type V = uint8x16_t;
    pub(crate) const LANES: usize = 1;

    #[target_feature(enable = "neon")]
    pub(crate) const fn load([x]: &[[u8; 16]; LANES]) -> V {
        load_u8(x)
    }

    #[target_feature(enable = "neon")]
    pub(crate) const fn store(x: V) -> [[u8; 16]; LANES] {
        [store_u8(x)]
    }

    #[target_feature(enable = "neon")]
    pub(crate) const fn splat(x: &[u8; 16]) -> V {
        load_u8(x)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn set1(x: u8) -> V {
        vdupq_n_u8(x)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn xor(a: V, b: V) -> V {
        veorq_u8(a, b)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn and(a: V, b: V) -> V {
        vandq_u8(a, b)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn or(a: V, b: V) -> V {
        vorrq_u8(a, b)
    }

    /// `!a & b`.
    #[target_feature(enable = "neon")]
    pub(crate) fn andnot(a: V, b: V) -> V {
        vbicq_u8(b, a)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn add8(a: V, b: V) -> V {
        vaddq_u8(a, b)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn add32(a: V, b: V) -> V {
        vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)))
    }

    /// Each 32-bit element rotated left by `L`, with `R = 32 - L`.
    #[target_feature(enable = "neon")]
    pub(crate) fn rotate32<const L: i32, const R: i32>(x: V) -> V {
        let x = vreinterpretq_u32_u8(x);
        vreinterpretq_u8_u32(vsriq_n_u32::<R>(vshlq_n_u32::<L>(x), x))
    }

    /// Saturating, unsigned.
    #[target_feature(enable = "neon")]
    pub(crate) fn adds8(a: V, b: V) -> V {
        vqaddq_u8(a, b)
    }

    #[target_feature(enable = "neon")]
    pub(crate) fn sub8(a: V, b: V) -> V {
        vsubq_u8(a, b)
    }

    /// Unsigned.
    #[target_feature(enable = "neon")]
    pub(crate) fn min8(a: V, b: V) -> V {
        vminq_u8(a, b)
    }

    /// All ones in the zero bytes.
    #[target_feature(enable = "neon")]
    pub(crate) fn zero8(x: V) -> V {
        vceqzq_u8(x)
    }

    /// All ones where the bytes are equal.
    #[target_feature(enable = "neon")]
    pub(crate) fn eq8(a: V, b: V) -> V {
        vceqq_u8(a, b)
    }

    /// All ones where `a >= b`, unsigned.
    #[target_feature(enable = "neon")]
    pub(crate) fn ge8(a: V, b: V) -> V {
        vcgeq_u8(a, b)
    }

    /// All ones in the bytes whose top bit is set.
    #[target_feature(enable = "neon")]
    pub(crate) fn top_bit8(x: V) -> V {
        vcltzq_s8(vreinterpretq_s8_u8(x))
    }

    /// Byte `i` of `table`, zero where `i` is over 15.
    #[target_feature(enable = "neon")]
    pub(crate) fn shuffle(table: V, i: V) -> V {
        vqtbl1q_u8(table, i)
    }

    /// The low and high nibble of each byte.
    #[target_feature(enable = "neon")]
    pub(crate) fn nibbles(x: V) -> [V; 2] {
        [vandq_u8(x, vdupq_n_u8(0x0f)), vshrq_n_u8::<4>(x)]
    }

    /// The low, then the high bytes of `a` and `b`, alternating.
    #[target_feature(enable = "neon")]
    pub(crate) fn zip8(a: V, b: V) -> [V; 2] {
        [vzip1q_u8(a, b), vzip2q_u8(a, b)]
    }

    /// [`zip8`] with 16-bit elements.
    #[target_feature(enable = "neon")]
    pub(crate) fn zip16(a: V, b: V) -> [V; 2] {
        let (a, b) = (vreinterpretq_u16_u8(a), vreinterpretq_u16_u8(b));
        [
            vreinterpretq_u8_u16(vzip1q_u16(a, b)),
            vreinterpretq_u8_u16(vzip2q_u16(a, b)),
        ]
    }
}
