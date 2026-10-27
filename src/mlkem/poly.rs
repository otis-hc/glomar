//! Polynomials in `R_q = Z_q[X] / (X^256 + 1)`, `q = 3329` (FIPS 203 §2.4.4),
//! with every coefficient kept reduced to `[0, q)`. Reduction is Barrett's,
//! by multiplication: never `/` or `%`, which are variable time
//! (`KyberSlash`).

use crate::bits;
use crate::keccak::sponge::Squeeze;
use crate::platform::buffer::blocks_mut;
use crate::platform::ct::opaque;

pub(crate) const N: usize = 256;
pub(crate) const Q: u32 = 3329;

pub(crate) type Poly = [u32; N];

/// `ζ^BitRev7(i) mod q`, `ζ = 17` (FIPS 203 Appendix A); a test
/// regenerates them.
pub(super) const ZETAS: [u32; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// `ζ^(2 BitRev7(i) + 1) mod q` (FIPS 203 Appendix A); a test regenerates
/// them.
pub(super) const GAMMAS: [u32; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

/// `x mod q`, for any `x`. The quotient estimate `x * floor(2^32 / q) / 2^32`
/// is at most one short, so one conditional subtraction finishes.
fn reduce(x: u32) -> u32 {
    let quotient = low_u32(u64::from(x).wrapping_mul(1_290_167) >> 32);
    csub(x.wrapping_sub(quotient.wrapping_mul(Q)))
}

/// The low 32 bits of `x`, without a branch.
const fn low_u32(x: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// `x - q` if `x >= q`, else `x`; for `x < 2q`.
/// An unsigned minimum (`x - q` wraps above `x` when `x < q`), which
/// vectorises to `pminud`, in Intel's DOIT list; the sign-mask form became
/// `blendvps`, which is not.
fn csub(x: u32) -> u32 {
    x.min(x.wrapping_sub(Q))
}

fn add(a: u32, b: u32) -> u32 {
    csub(a.wrapping_add(b))
}

fn sub(a: u32, b: u32) -> u32 {
    csub(a.wrapping_add(Q).wrapping_sub(b))
}

fn mul(a: u32, b: u32) -> u32 {
    reduce(a.wrapping_mul(b))
}

pub(crate) fn add_assign(f: &mut Poly, g: &Poly) {
    f.iter_mut().zip(g).for_each(|(a, &b)| *a = add(*a, b));
}

pub(crate) fn sub_assign(f: &mut Poly, g: &Poly) {
    f.iter_mut().zip(g).for_each(|(a, &b)| *a = sub(*a, b));
}

/// FIPS 203 Algorithm 9, `NTT`.
pub(crate) fn ntt(f: &mut Poly) {
    let mut zetas = ZETAS.iter().skip(1);
    for len in [128, 64, 32, 16, 8, 4, 2] {
        for (chunk, &zeta) in blocks_mut(f, len << 1).zip(&mut zetas) {
            let Some((lo, hi)) = chunk.split_at_mut_checked(len) else {
                continue;
            };
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = mul(zeta, *b);
                *b = sub(*a, t);
                *a = add(*a, t);
            }
        }
    }
}

/// FIPS 203 Algorithm 10, `NTT^-1`.
pub(crate) fn inverse_ntt(f: &mut Poly) {
    let mut zetas = ZETAS.iter().rev();
    for len in [2, 4, 8, 16, 32, 64, 128] {
        for (chunk, &zeta) in blocks_mut(f, len << 1).zip(&mut zetas) {
            let Some((lo, hi)) = chunk.split_at_mut_checked(len) else {
                continue;
            };
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = *a;
                *a = add(t, *b);
                *b = mul(zeta, sub(*b, t));
            }
        }
    }
    // 128^-1 mod q.
    for a in f.iter_mut() {
        *a = mul(*a, 3303);
    }
}

/// `f + g ∘ h` in the NTT domain: FIPS 203 Algorithms 11 and 12,
/// `MultiplyNTTs` and `BaseCaseMultiply`, accumulated into `f`.
pub(crate) fn multiply_add(f: &mut Poly, g: &Poly, h: &Poly) {
    let pairs = f.as_chunks_mut::<2>().0.iter_mut();
    for (((c, a), b), &gamma) in pairs
        .zip(g.as_chunks::<2>().0)
        .zip(h.as_chunks::<2>().0)
        .zip(&GAMMAS)
    {
        let [a0, a1] = *a;
        let [b0, b1] = *b;
        c[0] = add(c[0], add(mul(a0, b0), mul(mul(a1, b1), gamma)));
        c[1] = add(c[1], add(mul(a0, b1), mul(a1, b0)));
    }
}

/// FIPS 203 Algorithm 7, `SampleNTT`, from a SHAKE128 stream. Rejection
/// sampling on public data (`ρ`), so variable time.
pub(crate) fn sample_ntt(xof: &mut Squeeze<168>) -> Poly {
    let mut f = [0; N];
    let mut j = 0;
    let mut block = [0; 168];
    while j < N {
        xof.squeeze(&mut block);
        for &[c0, c1, c2] in block.as_chunks::<3>().0 {
            let d1 = u32::from(c0) | (u32::from(c1 & 0x0f) << 8);
            let d2 = u32::from(c1 >> 4) | (u32::from(c2) << 4);
            for d in [d1, d2] {
                if d < Q && j < N {
                    if let Some(c) = f.get_mut(j) {
                        *c = d;
                    }
                    j = j.wrapping_add(1);
                }
            }
        }
    }
    f
}

/// FIPS 203 Algorithm 8, `SamplePolyCBD_η`, from `64η` bytes.
pub(crate) fn sample_cbd(bytes: &[u8], eta: usize) -> Poly {
    let mut bits = bits::unpack(bytes, 1);
    core::array::from_fn(|_| {
        let x: u32 = bits.by_ref().take(eta).sum();
        let y: u32 = bits.by_ref().take(eta).sum();
        sub(x, y)
    })
}

/// `Compress_d` (FIPS 203 §4.2.1): `round(2^d x / q) mod 2^d`, for `x < q`
/// and `d <= 11`. `floor(n / q) = n * ceil(2^36 / q) >> 36` for every
/// `n < 2^23`, which covers `2^d x + q / 2`; a test checks every input.
pub(crate) fn compress(x: u32, d: u32) -> u32 {
    let numerator = u64::from(x.wrapping_shl(d).wrapping_add(1664));
    low_u32(numerator.wrapping_mul(20_642_679) >> 36) & 1u32.wrapping_shl(d).wrapping_sub(1)
}

/// `Decompress_d` (FIPS 203 §4.2.1): `round(q y / 2^d)`.
pub(crate) const fn decompress(y: u32, d: u32) -> u32 {
    y.wrapping_mul(Q)
        .wrapping_add(1u32.wrapping_shl(d) >> 1)
        .wrapping_shr(d)
}

/// `ByteEncode_d(Compress_d(f))`.
pub(crate) fn compress_encode(f: &Poly, d: u32, out: &mut [u8]) {
    bits::pack(f.iter().map(|&x| compress(x, d)), d, out);
}

/// `Decompress_d(ByteDecode_d(bytes))`, for `d < 12`.
pub(crate) fn decode_decompress(bytes: &[u8], d: u32) -> Poly {
    let mut values = bits::unpack(bytes, d);
    core::array::from_fn(|_| decompress(values.next().unwrap_or(0), d))
}

/// `ByteEncode_12`.
pub(crate) fn encode12(f: &Poly, out: &mut [u8]) {
    bits::pack(f.iter().copied(), 12, out);
}

/// `ByteDecode_12`, reducing each value mod `q`.
pub(crate) fn decode12(bytes: &[u8]) -> Poly {
    let mut values = bits::unpack(bytes, 12);
    core::array::from_fn(|_| csub(values.next().unwrap_or(0)))
}

/// Whether every 12-bit value in `bytes` is below `q`: FIPS 203 §7.2's
/// modulus check, `ByteEncode_12(ByteDecode_12(ek)) = ek`. On public data.
pub(crate) fn is_reduced12(bytes: &[u8]) -> bool {
    bits::unpack(bytes, 12).all(|v| v < Q)
}

/// `Decompress_1(ByteDecode_1(m))`: each message bit to `0` or
/// `round(q / 2)`. The bit passes through [`opaque`], or LLVM may turn the
/// mask into a branch, as clang did to Kyber's reference code
/// ("Clangover").
pub(crate) fn from_message(m: &[u8; 32]) -> Poly {
    let mut bits = bits::unpack(m, 1);
    core::array::from_fn(|_| {
        let [bit, ..] = opaque(u64::from(bits.next().unwrap_or(0))).to_le_bytes();
        0u32.wrapping_sub(u32::from(bit)) & 0x681
    })
}
