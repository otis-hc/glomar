//! Polynomials in `R_q = Z_q[X] / (X^256 + 1)`, `q = 8380417` (FIPS 204
//! §2.3), and the rounding and sampling of §7.3 to §7.5.
//!
//! Products use Montgomery reduction (FIPS 204 Appendix A), as the
//! reference implementation does: [`ntt`]'s twiddles carry the factor
//! `2^32`, [`pointwise`] products lose it, and [`inverse_ntt`] restores it.
//! [`freeze`] gives the representative in `[0, q)`. No `/` or `%`: they
//! are variable time.

use crate::keccak::sponge::{RATE_128, RATE_256, Squeeze, shake128, shake256};
use crate::platform::buffer::blocks_mut;
use crate::platform::ct::{Choice, opaque};

pub(crate) const N: usize = 256;
pub(crate) const Q: i32 = 8_380_417;
/// `q^-1 mod 2^32`.
const QINV: i32 = 58_728_449;
/// `(q - 1) / 2`.
const HALF_Q: i32 = 4_190_208;
/// The two values of `γ2`: `(q - 1) / 32` and `(q - 1) / 88`.
pub(crate) const GAMMA2_32: i32 = 261_888;
pub(crate) const GAMMA2_88: i32 = 95_232;
/// `d`, the bits [`power2round`] drops from `t`.
pub(crate) const D: u32 = 13;

pub(crate) type Poly = [i32; N];

/// `ζ^BitRev8(k) 2^32 mod± q`, `ζ = 1753` (FIPS 204 Appendix B, in
/// Montgomery form); a test regenerates them. Entry 0 is unused.
pub(super) const ZETAS: [i32; N] = [
    -4_186_625, 25847, -2_608_894, -518_909, 237_124, -777_960, -876_248, 466_468, 1_826_347,
    2_353_451, -359_251, -2_091_905, 3_119_733, -2_884_855, 3_111_497, 2_680_103, 2_725_464,
    1_024_112, -1_079_900, 3_585_928, -549_488, -1_119_584, 2_619_752, -2_108_549, -2_118_186,
    -3_859_737, -1_399_561, -3_277_672, 1_757_237, -19422, 4_010_497, 280_005, 2_706_023, 95776,
    3_077_325, 3_530_437, -1_661_693, -3_592_148, -2_537_516, 3_915_439, -3_861_115, -3_043_716,
    3_574_422, -2_867_647, 3_539_968, -300_467, 2_348_700, -539_299, -1_699_267, -1_643_818,
    3_505_694, -3_821_735, 3_507_263, -2_140_649, -1_600_420, 3_699_596, 811_944, 531_354, 954_230,
    3_881_043, 3_900_724, -2_556_880, 2_071_892, -2_797_779, -3_930_395, -1_528_703, -3_677_745,
    -3_041_255, -1_452_451, 3_475_950, 2_176_455, -1_585_221, -1_257_611, 1_939_314, -4_083_598,
    -1_000_202, -3_190_144, -3_157_330, -3_632_928, 126_922, 3_412_210, -983_419, 2_147_896,
    2_715_295, -2_967_645, -3_693_493, -411_027, -2_477_047, -671_102, -1_228_525, -22981,
    -1_308_169, -381_987, 1_349_076, 1_852_771, -1_430_430, -3_343_383, 264_944, 508_951,
    3_097_992, 44288, -1_100_098, 904_516, 3_958_618, -3_724_342, -8578, 1_653_064, -3_249_728,
    2_389_356, -210_977, 759_969, -1_316_856, 189_548, -3_553_272, 3_159_746, -1_851_402,
    -2_409_325, -177_440, 1_315_589, 1_341_330, 1_285_669, -1_584_928, -812_732, -1_439_742,
    -3_019_102, -3_881_060, -3_628_969, 3_839_961, 2_091_667, 3_407_706, 2_316_500, 3_817_976,
    -3_342_478, 2_244_091, -2_446_433, -3_562_462, 266_997, 2_434_439, -1_235_728, 3_513_181,
    -3_520_352, -3_759_364, -1_197_226, -3_193_378, 900_702, 1_859_098, 909_542, 819_034, 495_491,
    -1_613_174, -43260, -522_500, -655_327, -3_122_442, 2_031_748, 3_207_046, -3_556_995, -525_098,
    -768_622, -3_595_838, 342_297, 286_988, -2_437_823, 4_108_315, 3_437_287, -3_342_277,
    1_735_879, 203_044, 2_842_341, 2_691_481, -2_590_150, 1_265_009, 4_055_324, 1_247_620,
    2_486_353, 1_595_974, -3_767_016, 1_250_494, 2_635_921, -3_548_272, -2_994_039, 1_869_119,
    1_903_435, -1_050_970, -1_333_058, 1_237_275, -3_318_210, -1_430_225, -451_100, 1_312_455,
    3_306_115, -1_962_642, -1_279_661, 1_917_081, -2_546_312, -1_374_803, 1_500_165, 777_191,
    2_235_880, 3_406_031, -542_412, -2_831_860, -1_671_176, -1_846_953, -2_584_293, -3_724_270,
    594_136, -3_776_993, -2_013_608, 2_432_395, 2_454_455, -164_721, 1_957_272, 3_369_112, 185_531,
    -1_207_385, -3_183_426, 162_844, 1_616_392, 3_014_001, 810_149, 1_652_634, -3_694_233,
    -1_799_107, -3_038_916, 3_523_897, 3_866_901, 269_760, 2_213_111, -975_884, 1_717_735, 472_078,
    -426_683, 1_723_600, -1_803_090, 1_910_376, -1_667_432, -1_104_333, -260_646, -3_833_893,
    -2_939_036, -2_235_985, -420_899, -2_286_327, 183_443, -976_891, 1_612_842, -3_545_687,
    -554_416, 3_919_660, -48306, -1_362_209, 3_937_738, 1_400_424, -846_154, 1_976_782,
];

/// `a 2^-32 mod q`, in `(-q, q)`, for `|a| < 2^31 q`.
pub(crate) fn montgomery_reduce(a: i64) -> i32 {
    let t = low_i32(a).wrapping_mul(QINV);
    low_i32(a.wrapping_sub(i64::from(t).wrapping_mul(i64::from(Q))) >> 32)
}

/// The low 32 bits of `x`, without a branch.
const fn low_i32(x: i64) -> i32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

/// A representative of `a mod q` in `[-6283008, 6283008]`, for
/// `a <= 2^31 - 2^22 - 1`.
const fn reduce32(a: i32) -> i32 {
    let t = a.wrapping_add(1 << 22) >> 23;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// `a + q` if `a` is negative.
const fn caddq(a: i32) -> i32 {
    a.wrapping_add((a >> 31) & Q)
}

/// `a mod q` in `[0, q)`, for `a <= 2^31 - 2^22 - 1`.
pub(crate) const fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

/// `a mod± q`, in `(-(q - 1) / 2, (q - 1) / 2]`, for `a` in `[0, q)`.
pub(crate) const fn centered(a: i32) -> i32 {
    a.wrapping_sub(HALF_Q.wrapping_sub(a) >> 31 & Q)
}

pub(crate) fn add(f: &Poly, g: &Poly) -> Poly {
    core::array::from_fn(|i| {
        let (a, b) = (f.get(i).copied(), g.get(i).copied());
        freeze(a.unwrap_or(0).wrapping_add(b.unwrap_or(0)))
    })
}

pub(crate) fn sub(f: &Poly, g: &Poly) -> Poly {
    core::array::from_fn(|i| {
        let (a, b) = (f.get(i).copied(), g.get(i).copied());
        freeze(a.unwrap_or(0).wrapping_sub(b.unwrap_or(0)))
    })
}

/// FIPS 204 Algorithm 41, `NTT`, with Montgomery twiddles. Coefficients
/// below `q` in absolute value grow to below `9q`.
pub(crate) fn ntt(f: &mut Poly) {
    let mut zetas = ZETAS.iter().skip(1);
    for len in [128, 64, 32, 16, 8, 4, 2, 1] {
        for (chunk, &zeta) in blocks_mut(f, len << 1).zip(&mut zetas) {
            let Some((lo, hi)) = chunk.split_at_mut_checked(len) else {
                continue;
            };
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = montgomery_reduce(i64::from(zeta).wrapping_mul(i64::from(*b)));
                *b = a.wrapping_sub(t);
                *a = a.wrapping_add(t);
            }
        }
    }
}

/// FIPS 204 Algorithm 42, `NTT^-1`, times `2^32`, which cancels
/// [`pointwise`]'s `2^-32`. Coefficients below `q` in absolute value stay
/// so, and come out reduced to `[0, q)`.
pub(crate) fn inverse_ntt(f: &mut Poly) {
    // Algorithm 42 walks `m` down from 255, chunk by chunk.
    let mut zetas = ZETAS.iter().rev();
    for len in [1, 2, 4, 8, 16, 32, 64, 128] {
        for (chunk, &zeta) in blocks_mut(f, len << 1).zip(&mut zetas) {
            let Some((lo, hi)) = chunk.split_at_mut_checked(len) else {
                continue;
            };
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = *a;
                *a = t.wrapping_add(*b);
                let diff = i64::from(t.wrapping_sub(*b));
                *b = montgomery_reduce(i64::from(zeta.wrapping_neg()).wrapping_mul(diff));
            }
        }
    }
    // 2^64 / 256 mod q: the `2^32` for `pointwise`, and `256^-1`.
    for a in f.iter_mut() {
        *a = freeze(montgomery_reduce(41978i64.wrapping_mul(i64::from(*a))));
    }
}

/// `f ∘ g 2^-32`, coefficient by coefficient, for coefficients below `9q`
/// in absolute value. The result is below `q` in absolute value.
pub(crate) fn pointwise(f: &Poly, g: &Poly) -> Poly {
    core::array::from_fn(|i| {
        let (a, b) = (f.get(i).copied(), g.get(i).copied());
        montgomery_reduce(i64::from(a.unwrap_or(0)).wrapping_mul(i64::from(b.unwrap_or(0))))
    })
}

/// `Σ_j f[j] ∘ g[j] 2^-32`, reduced for [`inverse_ntt`].
pub(crate) fn inner_product<const L: usize>(f: &[Poly; L], g: &[Poly; L]) -> Poly {
    let mut acc: Poly = [0; N];
    for (f, g) in f.iter().zip(g) {
        for (a, p) in acc.iter_mut().zip(pointwise(f, g)) {
            *a = a.wrapping_add(p);
        }
    }
    acc.map(reduce32)
}

/// `f - g` for [`inverse_ntt`], from an [`inner_product`] and a
/// [`pointwise`] product.
pub(crate) fn sub_products(f: &Poly, g: &Poly) -> Poly {
    core::array::from_fn(|i| {
        let (a, b) = (f.get(i).copied(), g.get(i).copied());
        reduce32(a.unwrap_or(0).wrapping_sub(b.unwrap_or(0)))
    })
}

/// `NTT^-1(f)` of a product, as [`inner_product`] or [`pointwise`] give it.
pub(crate) fn inverse_ntt_of(mut f: Poly) -> Poly {
    inverse_ntt(&mut f);
    f
}

/// `NTT(f)`.
pub(crate) fn ntt_of(mut f: Poly) -> Poly {
    ntt(&mut f);
    f
}

/// FIPS 204 Algorithm 35, `Power2Round`: `(r1, r0)` with
/// `r = r1 2^d + r0`, `r0` in `(-2^(d-1), 2^(d-1)]`, for `r` in `[0, q)`.
pub(crate) const fn power2round(r: i32) -> (i32, i32) {
    let r1 = r.wrapping_add(4095) >> D;
    (r1, r.wrapping_sub(r1 << D))
}

/// FIPS 204 Algorithm 36, `Decompose`, for `r` in `[0, q)`: `(r1, r0)`.
/// The reference implementation's division-free form; a test compares it
/// with Algorithm 36 on every input.
pub(crate) fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let mut r1 = r.wrapping_add(127) >> 7;
    if gamma2 == GAMMA2_32 {
        r1 = (r1.wrapping_mul(1025).wrapping_add(1 << 21) >> 22) & 15;
    } else {
        r1 = r1.wrapping_mul(11275).wrapping_add(1 << 23) >> 24;
        // 0 if `r1 > 43`. The bit passes a barrier: at opt-level 1, LLVM
        // turns the mask into a branch.
        let over = (43i32.wrapping_sub(r1) >> 31).cast_unsigned() & 1;
        let [over, ..] = opaque(u64::from(over)).to_le_bytes();
        r1 &= i32::from(over).wrapping_sub(1);
    }
    let mut r0 = r.wrapping_sub(r1.wrapping_mul(gamma2).wrapping_mul(2));
    r0 = r0.wrapping_sub(HALF_Q.wrapping_sub(r0) >> 31 & Q);
    (r1, r0)
}

/// FIPS 204 Algorithm 37, `HighBits`.
pub(crate) fn high_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

/// FIPS 204 Algorithm 38, `LowBits`.
pub(crate) fn low_bits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).1
}

/// FIPS 204 Algorithm 39, `MakeHint(z, r)`, for `z`, `r` in `[0, q)`.
pub(crate) fn make_hint(z: i32, r: i32, gamma2: i32) -> bool {
    high_bits(r, gamma2) != high_bits(freeze(r.wrapping_add(z)), gamma2)
}

/// FIPS 204 Algorithm 40, `UseHint`, for `r` in `[0, q)`. On public data.
pub(crate) fn use_hint(h: bool, r: i32, gamma2: i32) -> i32 {
    let top = if gamma2 == GAMMA2_32 { 15 } else { 43 };
    let (r1, r0) = decompose(r, gamma2);
    match (h, r0 > 0) {
        (false, _) => r1,
        (true, true) if r1 == top => 0,
        (true, true) => r1.wrapping_add(1),
        (true, false) if r1 == 0 => top,
        (true, false) => r1.wrapping_sub(1),
    }
}

/// FIPS 204 Algorithm 30, `RejNTTPoly`, on `ρ || s || r`. Public data.
pub(crate) fn rej_ntt_poly(seed: &[&[u8]]) -> Poly {
    let mut xof = shake128(seed);
    let mut f = [0; N];
    let mut filled = 0;
    let mut block = [0; RATE_128];
    while filled < N {
        xof.squeeze(&mut block);
        for &[b0, b1, b2] in block.as_chunks::<3>().0 {
            // Algorithm 14, `CoeffFromThreeBytes`.
            let z = i32::from_le_bytes([b0, b1, b2 & 0x7f, 0]);
            if z < Q && filled < N {
                if let Some(c) = f.get_mut(filled) {
                    *c = z;
                }
                filled = filled.wrapping_add(1);
            }
        }
    }
    f
}

/// FIPS 204 Algorithm 31, `RejBoundedPoly`, on `ρ' || r`, in `[0, q)`.
/// Like the reference implementation, the rejections are variable time:
/// they reveal only which SHAKE256 output nibbles were discarded, which are
/// independent of the kept ones.
pub(crate) fn rej_bounded_poly(seed: &[&[u8]], eta: i32) -> Poly {
    let mut xof: Squeeze<RATE_256> = shake256(seed);
    let mut f = [0; N];
    let mut filled = 0;
    let mut block = [0; RATE_256];
    while filled < N {
        xof.squeeze(&mut block);
        for &byte in &block {
            for nibble in [byte & 15, byte >> 4] {
                let (c, valid) = coeff_from_half_byte(nibble, eta);
                if valid.declassify() && filled < N {
                    if let Some(slot) = f.get_mut(filled) {
                        *slot = freeze(c);
                    }
                    filled = filled.wrapping_add(1);
                }
            }
        }
    }
    block.fill(0);
    f
}

/// FIPS 204 Algorithm 15, `CoeffFromHalfByte`, without branching on `b`:
/// the coefficient, meaningful only if `b` is accepted, and whether it is.
/// `b mod 5` is `b - 5 floor(205 b / 1024)` for `b < 16`.
pub(crate) fn coeff_from_half_byte(b: u8, eta: i32) -> (i32, Choice) {
    let b = i32::from(b);
    if eta == 2 {
        let b_mod_5 = b.wrapping_sub(b.wrapping_mul(205).wrapping_shr(10).wrapping_mul(5));
        (
            2i32.wrapping_sub(b_mod_5),
            Choice::from_bit(u8::from(b < 15)),
        )
    } else {
        (4i32.wrapping_sub(b), Choice::from_bit(u8::from(b < 9)))
    }
}

/// FIPS 204 Algorithm 29, `SampleInBall`, in `[0, q)`. Constant time in
/// `c̃`: only an accepted signature reveals it, and the challenges of
/// rejected attempts suffice for key recovery. Each candidate byte reads and
/// writes every coefficient under masks; whole SHAKE256 blocks are consumed,
/// so only whether a second block was needed leaks (probability below
/// `2^-87`).
pub(crate) fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Poly {
    let mut xof: Squeeze<RATE_256> = shake256(&[c_tilde]);
    let mut signs = [0; 8];
    xof.squeeze(&mut signs);
    let mut signs = u64::from_le_bytes(signs);
    let mut c = [0; N];
    // The next position to fill, `i` in Algorithm 29; done at `N`.
    let mut i = u32::try_from(N.wrapping_sub(tau)).unwrap_or(0);
    let mut block = [0; RATE_256];
    while !Choice::from_bit(u8::from(i >= 256)).declassify() {
        xof.squeeze(&mut block);
        for &j in &block {
            let j = u32::from(j);
            let accept = Choice::from_bit(u8::from(j <= i) & u8::from(i < 256)).bit();
            let mask = 0i32.wrapping_sub(i32::from(accept));
            let [low, ..] = signs.to_le_bytes();
            let sign = 1i32.wrapping_add((Q - 2) & 0i32.wrapping_sub(i32::from(low & 1)));
            let cj = c
                .iter()
                .zip(0u32..)
                .fold(0, |acc, (&v, k)| acc | (v & eq_mask(k, j)));
            for (v, k) in c.iter_mut().zip(0u32..) {
                let (at_i, at_j) = (mask & eq_mask(k, i), mask & eq_mask(k, j));
                *v = (*v & !at_i) | (cj & at_i);
                *v = (*v & !at_j) | (sign & at_j);
            }
            let shift = 0u64.wrapping_sub(u64::from(accept));
            signs = (signs >> 1 & shift) | (signs & !shift);
            i = i.wrapping_add(u32::from(accept));
        }
    }
    block.fill(0);
    c
}

/// All ones if `a == b`, else zero; for `a`, `b` below `2^31`.
const fn eq_mask(a: u32, b: u32) -> i32 {
    0i32.wrapping_sub(((a ^ b).wrapping_sub(1) >> 31).cast_signed())
}
