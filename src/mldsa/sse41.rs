//! The NTT, its inverse, the inner product and `Decompose` with SSE4.1, for
//! x86 without AVX2: `x86`'s arithmetic on rows of four coefficients, laid
//! out as [`super::lanes4`] describes. SSE4.1 brings the signed 32-bit
//! products PMULDQ and PMULLD.

use super::lanes4::ntt4;
use super::poly::{GAMMA2_32, HALF_Q, Poly, Q, QINV};
use crate::platform::cpu;
use crate::platform::simd::arch::{
    __m128i, _mm_add_epi32, _mm_add_epi64, _mm_and_si128, _mm_andnot_si128, _mm_blend_epi16,
    _mm_cmpgt_epi32, _mm_mul_epi32, _mm_mullo_epi32, _mm_set1_epi32, _mm_setzero_si128,
    _mm_shuffle_epi32, _mm_srai_epi32, _mm_sub_epi32, _mm_sub_epi64, _mm_unpackhi_epi32,
    _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64,
};
use crate::platform::simd::{load_i32x4, opaque128, store_i32x4};

type V = __m128i;

cpu::kernel! { MlDsaSse41 =>
    pub(super) fn ntt(f: &mut Poly) {
        ntt4(f);
    }
}

cpu::kernel! { MlDsaSse41 =>
    pub(super) fn inverse_ntt(f: &mut Poly) {
        inverse_ntt4(f);
    }
}

cpu::kernel! { MlDsaSse41 =>
    pub(super) fn inner_product(out: &mut Poly, f: &[Poly], g: &[Poly]) {
        inner_product_sse41(out, f, g);
    }
}

cpu::kernel! { MlDsaSse41 =>
    pub(super) fn decompose(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
        decompose_sse41(f, gamma2, high, low);
    }
}

ntt4!("sse4.1");

#[target_feature(enable = "sse2")]
fn load(row: &[i32; 4]) -> V {
    load_i32x4(row)
}

#[target_feature(enable = "sse2")]
fn store(x: V) -> [i32; 4] {
    store_i32x4(x)
}

#[target_feature(enable = "sse2")]
fn splat(x: i32) -> V {
    _mm_set1_epi32(x)
}

#[target_feature(enable = "sse2")]
fn add(a: V, b: V) -> V {
    _mm_add_epi32(a, b)
}

#[target_feature(enable = "sse2")]
fn sub(a: V, b: V) -> V {
    _mm_sub_epi32(a, b)
}

/// The odd 32-bit lanes copied down, for PMULDQ.
#[target_feature(enable = "sse2")]
fn high(x: V) -> V {
    _mm_shuffle_epi32::<0xf5>(x)
}

/// `a b 2^-32 mod q`, lane by lane, for `b_qinv = b q^-1 mod 2^32`; as
/// `x86::fqmul`.
#[target_feature(enable = "sse4.1")]
fn fqmul(a: V, b: V, b_qinv: V) -> V {
    let q = _mm_set1_epi32(Q);
    let t = _mm_mullo_epi32(a, b_qinv);
    let even = _mm_sub_epi64(_mm_mul_epi32(a, b), _mm_mul_epi32(t, q));
    let odd = _mm_sub_epi64(_mm_mul_epi32(high(a), high(b)), _mm_mul_epi32(high(t), q));
    _mm_blend_epi16::<0xcc>(high(even), odd)
}

#[target_feature(enable = "sse4.1")]
fn times_qinv(b: V) -> V {
    _mm_mullo_epi32(b, _mm_set1_epi32(QINV))
}

/// All ones in each negative lane, through a barrier: as `x86::sign_mask`.
#[target_feature(enable = "sse2")]
fn sign_mask(a: V) -> V {
    opaque128(_mm_srai_epi32::<31>(a))
}

#[target_feature(enable = "sse2")]
fn caddq(a: V) -> V {
    _mm_add_epi32(a, _mm_and_si128(sign_mask(a), _mm_set1_epi32(Q)))
}

/// Four rows of four lanes, transposed.
#[target_feature(enable = "sse2")]
fn transpose(r: &mut [V; 4]) {
    let [r0, r1, r2, r3] = *r;
    let (t0, t1) = (_mm_unpacklo_epi32(r0, r1), _mm_unpackhi_epi32(r0, r1));
    let (t2, t3) = (_mm_unpacklo_epi32(r2, r3), _mm_unpackhi_epi32(r2, r3));
    *r = [
        _mm_unpacklo_epi64(t0, t2),
        _mm_unpackhi_epi64(t0, t2),
        _mm_unpacklo_epi64(t1, t3),
        _mm_unpackhi_epi64(t1, t3),
    ];
}

/// As `x86::inner_product_avx2`.
#[target_feature(enable = "sse4.1")]
fn inner_product_sse41(out: &mut Poly, f: &[Poly], g: &[Poly]) {
    for (i, row) in (0..64usize).zip(out.as_chunks_mut::<4>().0) {
        let (mut even, mut odd) = (_mm_setzero_si128(), _mm_setzero_si128());
        for (f, g) in f.iter().zip(g) {
            let (a, b) = (load_row(f, i), load_row(g, i));
            even = _mm_add_epi64(even, _mm_mul_epi32(a, b));
            odd = _mm_add_epi64(odd, _mm_mul_epi32(high(a), high(b)));
        }
        *row = store(montgomery_reduce(even, odd));
    }
}

/// `super::poly::montgomery_reduce` of the 64-bit lanes of `even` and
/// `odd`, into the even and odd 32-bit lanes of the result.
#[target_feature(enable = "sse4.1")]
fn montgomery_reduce(even: V, odd: V) -> V {
    let (q, qinv) = (_mm_set1_epi32(Q), _mm_set1_epi32(QINV));
    let reduced = |x| _mm_sub_epi64(x, _mm_mul_epi32(_mm_mul_epi32(x, qinv), q));
    _mm_blend_epi16::<0xcc>(high(reduced(even)), reduced(odd))
}

#[target_feature(enable = "sse2")]
fn load_row(f: &Poly, i: usize) -> V {
    f.as_chunks::<4>()
        .0
        .get(i)
        .map_or_else(|| _mm_setzero_si128(), |row| load(row))
}

/// As `x86::decompose_avx2`.
#[target_feature(enable = "sse4.1")]
fn decompose_sse41(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
    let two_gamma2 = _mm_set1_epi32(gamma2.wrapping_mul(2));
    let half_q = _mm_set1_epi32(HALF_Q);
    let q = _mm_set1_epi32(Q);
    let rows = f.as_chunks::<4>().0.iter();
    let out = high
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(low.as_chunks_mut::<4>().0);
    for (row, (r1_out, r0_out)) in rows.zip(out) {
        let r = load(row);
        let r1 = _mm_srai_epi32::<7>(_mm_add_epi32(r, _mm_set1_epi32(127)));
        let r1 = if gamma2 == GAMMA2_32 {
            let scaled = _mm_mullo_epi32(r1, _mm_set1_epi32(1025));
            let rounded = _mm_add_epi32(scaled, _mm_set1_epi32(1 << 21));
            _mm_and_si128(_mm_srai_epi32::<22>(rounded), _mm_set1_epi32(15))
        } else {
            let scaled = _mm_mullo_epi32(r1, _mm_set1_epi32(11275));
            let rounded = _mm_add_epi32(scaled, _mm_set1_epi32(1 << 23));
            let r1 = _mm_srai_epi32::<24>(rounded);
            _mm_andnot_si128(_mm_cmpgt_epi32(r1, _mm_set1_epi32(43)), r1)
        };
        let r0 = _mm_sub_epi32(r, _mm_mullo_epi32(r1, two_gamma2));
        let over = sign_mask(_mm_sub_epi32(half_q, r0));
        *r1_out = store(r1);
        *r0_out = store(_mm_sub_epi32(r0, _mm_and_si128(over, q)));
    }
}
