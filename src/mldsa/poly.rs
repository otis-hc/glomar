//! Polynomials in `R_q = Z_q[X] / (X^256 + 1)`, `q = 8380417` (FIPS 204
//! §2.3), and the rounding and sampling of §7.3 to §7.5.
//!
//! Products use Montgomery reduction (FIPS 204 Appendix A), as the
//! reference implementation does: [`ntt`]'s twiddles carry the factor
//! `2^32`, [`pointwise`] products lose it, and [`inverse_ntt`] restores it.
//! [`caddq`] gives the representative in `[0, q)`. No `/` or `%`: they are
//! variable time. The hot transforms run in [`soft`] or a tier's module.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
use super::neon;
use super::{WAYS, soft};
#[cfg(target_feature = "sse2")]
use super::{sse41, x86};
use crate::keccak::parallel;
use crate::keccak::sponge::{RATE_128, RATE_256, SHAKE_SUFFIX, Squeeze, shake256};
use crate::platform::cpu::MlDsaTier;
use crate::platform::ct::{Choice, opaque};

pub(crate) const N: usize = 256;
pub(crate) const Q: i32 = 8_380_417;
/// `q^-1 mod 2^32`.
pub(super) const QINV: i32 = 58_728_449;
/// `(q - 1) / 2`.
pub(super) const HALF_Q: i32 = 4_190_208;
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

/// `a mod q` in `[0, q)`, for `a` in `(-q, q)`. The sign passes a barrier,
/// or LLVM turns the mask into a conditional move.
pub(crate) fn caddq(a: i32) -> i32 {
    let negative = opaque(u64::from((a >> 31).cast_unsigned()) & 1);
    a.wrapping_add(low_i32(negative.cast_signed().wrapping_neg()) & Q)
}

/// `a mod± q`, in `[-(q - 1) / 2, (q - 1) / 2]`, for `a` in `[0, q)`. The
/// sign passes a barrier, or LLVM turns the mask into a branch at opt-level z.
pub(crate) fn centered(a: i32) -> i32 {
    let over = opaque(u64::from((HALF_Q.wrapping_sub(a) >> 31).cast_unsigned()) & 1);
    a.wrapping_sub(low_i32(over.cast_signed().wrapping_neg()) & Q)
}

/// `f += g`, all in `[0, q)`.
pub(crate) fn add_assign(f: &mut Poly, g: &Poly) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::add_assign(t, f, g),
        MlDsaTier::MlDsaSse41(_) | MlDsaTier::MlDsaNeon(_) | MlDsaTier::SoftMlDsa(_) => {
            soft::add_assign(f, g);
        }
    }
}

/// `f = g - f`, all in `[0, q)`.
pub(crate) fn rsub_assign(f: &mut Poly, g: &Poly) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::rsub_assign(t, f, g),
        MlDsaTier::MlDsaSse41(_) | MlDsaTier::MlDsaNeon(_) | MlDsaTier::SoftMlDsa(_) => {
            soft::rsub_assign(f, g);
        }
    }
}

/// 1 if every value of `v` is in `(-bound, bound)`, else 0; after
/// [`centered`] if `centre`, which takes `[0, q)`.
pub(crate) fn all_below(v: &[Poly], bound: i32, centre: bool) -> u8 {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::all_below(t, v, bound, centre),
        MlDsaTier::MlDsaSse41(_) | MlDsaTier::MlDsaNeon(_) | MlDsaTier::SoftMlDsa(_) => {
            soft::all_below(v, bound, centre)
        }
    }
}

/// `BitUnpack(bytes, γ1 - 1, γ1)` (Algorithm 19), for `ExpandMask` and `z`
/// (every `gamma1_bits + 1`-bit value is in range), in `[0, q)`.
pub(crate) fn unpack_mask(out: &mut Poly, bytes: &[u8], gamma1_bits: u32) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::unpack_mask(t, out, bytes, gamma1_bits),
        MlDsaTier::MlDsaSse41(_) | MlDsaTier::MlDsaNeon(_) | MlDsaTier::SoftMlDsa(_) => {
            soft::unpack_mask(out, bytes, gamma1_bits);
        }
    }
}

/// FIPS 204 Algorithm 41, `NTT`, with Montgomery twiddles. Coefficients
/// below `q` in absolute value grow to below `9q`.
pub(crate) fn ntt(f: &mut Poly) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::ntt(t, f),
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaSse41(t) => sse41::ntt(t, f),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        MlDsaTier::MlDsaNeon(t) => neon::ntt(t, f),
        MlDsaTier::SoftMlDsa(_) => soft::ntt(f),
    }
}

/// FIPS 204 Algorithm 42, `NTT^-1`, times `2^32`, which cancels
/// [`inner_product`]'s `2^-32`. Coefficients below `q` in absolute value
/// stay so, and come out reduced to `[0, q)`.
pub(crate) fn inverse_ntt(f: &mut Poly) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::inverse_ntt(t, f),
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaSse41(t) => sse41::inverse_ntt(t, f),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        MlDsaTier::MlDsaNeon(t) => neon::inverse_ntt(t, f),
        MlDsaTier::SoftMlDsa(_) => soft::inverse_ntt(f),
    }
}

/// `out = Σ_j f[j] ∘ g[j] 2^-32`, reduced once. Below `q` in absolute value
/// for sums below `81 q²` (`Â ∘ NTT(s)` over `L`, or two [`ntt`] outputs).
pub(crate) fn inner_product(out: &mut Poly, f: &[Poly], g: &[Poly]) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::inner_product(t, out, f, g),
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaSse41(t) => sse41::inner_product(t, out, f, g),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        MlDsaTier::MlDsaNeon(t) => neon::inner_product(t, out, f, g),
        MlDsaTier::SoftMlDsa(_) => soft::inner_product(out, f, g),
    }
}

/// `out = f ∘ g 2^-32`, coefficient by coefficient.
pub(crate) fn pointwise(out: &mut Poly, f: &Poly, g: &Poly) {
    inner_product(out, core::slice::from_ref(f), core::slice::from_ref(g));
}

/// `f -= g` for [`inverse_ntt`], from an [`inner_product`] and a
/// [`pointwise`] product.
pub(crate) fn sub_products(f: &mut Poly, g: &Poly) {
    for (a, &b) in f.iter_mut().zip(g) {
        *a = reduce32(a.wrapping_sub(b));
    }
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

/// FIPS 204 Algorithm 36, `Decompose`, on each coefficient of `f`, in
/// `[0, q)`, into `high` and `low`: Algorithms 37 and 38, `HighBits` and
/// `LowBits`. A test compares it with Algorithm 36 on every input.
pub(crate) fn decompose(f: &Poly, gamma2: i32, high: &mut Poly, low: &mut Poly) {
    match MlDsaTier::get() {
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaAvx2(t) => x86::decompose(t, f, gamma2, high, low),
        #[cfg(target_feature = "sse2")]
        MlDsaTier::MlDsaSse41(t) => sse41::decompose(t, f, gamma2, high, low),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        MlDsaTier::MlDsaNeon(t) => neon::decompose(t, f, gamma2, high, low),
        MlDsaTier::SoftMlDsa(_) => soft::decompose(f, gamma2, high, low),
    }
}

/// FIPS 204 Algorithm 39, `MakeHint(z, r)`, from `HighBits(r)` and
/// `HighBits(r + z)`.
pub(crate) fn make_hint(h: &mut [bool; N], high: &Poly, high_sum: &Poly) {
    for ((h, a), b) in h.iter_mut().zip(high).zip(high_sum) {
        *h = a != b;
    }
}

/// FIPS 204 Algorithm 40, `UseHint`, for `w` in `[0, q)`. On public data.
pub(crate) fn use_hint(w1: &mut Poly, h: &[bool; N], w: &Poly, gamma2: i32) {
    let top = if gamma2 == GAMMA2_32 { 15 } else { 43 };
    let mut low = [0; N];
    decompose(w, gamma2, w1, &mut low);
    for ((r1, &r0), _) in w1.iter_mut().zip(&low).zip(h).filter(|(_, h)| **h) {
        *r1 = match (r0 > 0, *r1) {
            (true, r1) if r1 == top => 0,
            (true, r1) => r1.wrapping_add(1),
            (false, 0) => top,
            (false, r1) => r1.wrapping_sub(1),
        };
    }
}

/// `f[j] = RejNTTPoly(seeds[j])` (FIPS 204 Algorithm 30), four XOFs in
/// lockstep; `f` may be shorter than four. Public data.
pub(crate) fn rej_ntt_polys(f: &mut [Poly], seeds: [&[u8]; WAYS]) {
    let mut sponge = parallel::Sponge::<WAYS, RATE_128>::new();
    sponge.update(seeds);
    let mut xof = sponge.finish(SHAKE_SUFFIX);
    let mut filled = [0; WAYS];
    while f.iter().zip(&filled).any(|(_, &n)| n < N) {
        let blocks = xof.next_blocks();
        for ((f, filled), block) in f.iter_mut().zip(&mut filled).zip(blocks) {
            *filled = match MlDsaTier::get() {
                #[cfg(target_feature = "sse2")]
                MlDsaTier::MlDsaAvx2(t) => x86::rej_ntt_block(t, f, *filled, block),
                MlDsaTier::MlDsaSse41(_) | MlDsaTier::MlDsaNeon(_) | MlDsaTier::SoftMlDsa(_) => {
                    soft::rej_ntt_block(f, *filled, block)
                }
            };
        }
    }
}

/// `f[j] = RejBoundedPoly(seeds[j])` (FIPS 204 Algorithm 31), in `[0, q)`,
/// four XOFs in lockstep; `f` may be shorter than four. Like the reference
/// implementation, the rejections are variable time: they reveal only which
/// SHAKE256 output nibbles were discarded, which are independent of the kept
/// ones.
pub(crate) fn rej_bounded_polys(f: &mut [Poly], seeds: [&[u8]; WAYS], eta: i32) {
    let mut sponge = parallel::Sponge::<WAYS, RATE_256>::new();
    sponge.update(seeds);
    let mut xof = sponge.finish(SHAKE_SUFFIX);
    let mut filled = [0; WAYS];
    while f.iter().zip(&filled).any(|(_, &n)| n < N) {
        let blocks = xof.next_blocks();
        for ((f, filled), block) in f.iter_mut().zip(&mut filled).zip(blocks) {
            for nibble in block.iter().flat_map(|&byte| [byte & 15, byte >> 4]) {
                let (c, valid) = coeff_from_half_byte(nibble, eta);
                if let Some(slot) = f.get_mut(*filled) {
                    *slot = caddq(c);
                    *filled = filled.wrapping_add(usize::from(valid.declassify()));
                }
            }
        }
    }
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
/// `c`: only an accepted signature reveals it, and the challenges of
/// rejected attempts suffice for key recovery. Each accepted byte reads and
/// writes every coefficient under masks. Which bytes were rejected is
/// variable time, but is independent of the kept ones: an accepted `j` is
/// uniform in `[0, i]` whatever came before it.
pub(crate) fn sample_in_ball(c_tilde: &[u8], tau: usize) -> Poly {
    let mut xof: Squeeze<RATE_256> = shake256(&[c_tilde]);
    let mut signs = [0; 8];
    xof.squeeze(&mut signs);
    let mut signs = u64::from_le_bytes(signs);
    let mut c = [0i8; N];
    let mut i = N.wrapping_sub(tau);
    let mut block = [0; RATE_256];
    while i < N {
        xof.squeeze(&mut block);
        for &j in &block {
            if !Choice::from_bit(u8::from(usize::from(j) <= i)).declassify() {
                continue;
            }
            let [low, ..] = signs.to_le_bytes();
            let sign = 1i8.wrapping_sub((low & 1).wrapping_mul(2).cast_signed());
            // `c[i]` is still 0, so this holds for `j == i` too.
            let old = replace_masked(&mut c, j, sign);
            if let Some(v) = c.get_mut(i) {
                *v |= old;
            }
            signs >>= 1;
            i = i.wrapping_add(1);
            if i == N {
                break;
            }
        }
    }
    block.fill(0);
    let f = c.map(|v| caddq(i32::from(v)));
    c.fill(0);
    f
}

/// `c[j]`, which becomes `value`, touching every coefficient: one pass, a
/// mask per position, in bytes so that LLVM can vectorise it.
fn replace_masked(c: &mut [i8; N], j: u8, value: i8) -> i8 {
    let mut old = 0;
    for (v, k) in c.iter_mut().zip(POSITIONS) {
        let diff = (k ^ j).cast_signed();
        let at_j = !((diff | diff.wrapping_neg()) >> 7);
        old |= *v & at_j;
        *v = (*v & !at_j) | (value & at_j);
    }
    old
}

/// `0, 1, ..., 255`.
const POSITIONS: [u8; N] = {
    let mut positions = [0; N];
    let (mut k, mut rest) = (0u8, positions.as_mut_slice());
    while let [p, tail @ ..] = rest {
        *p = k;
        k = k.wrapping_add(1);
        rest = tail;
    }
    positions
};
