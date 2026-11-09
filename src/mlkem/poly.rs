//! Polynomials in `R_q = Z_q[X] / (X^256 + 1)`, `q = 3329` (FIPS 203 §2.4.4),
//! with signed 16-bit coefficients as in Kyber's reference code: products
//! are reduced Montgomery's way (`R = 2^16`), sums Barrett's, both by
//! multiplication: never `/` or `%`, which are variable time (`KyberSlash`).
//! Reduction is lazy, within the bounds each function states, and to
//! `[0, q)` only for encoding. The NTT, its inverse, the base case
//! products and the transposes run in [`soft`] or [`x86`], row by row.

use super::soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::x86;
use crate::bits;
use crate::keccak::sponge::RATE_128;
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::cpu::MlKemTier;
use crate::platform::ct::opaque;
use crate::platform::zeroize::overwrite;

pub(crate) const N: usize = 256;
pub(crate) const Q: i16 = 3329;

/// `q^-1 mod 2^16`.
pub(super) const QINV: i16 = -3327;

pub(crate) type Poly = [i16; N];

/// `ζ^BitRev7(i) R mod q`, `ζ = 17` (FIPS 203 Appendix A), centred; a test
/// regenerates them.
pub(super) const ZETAS: [i16; 128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653, -246,
    778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75, 817, 1097,
    603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659, -1185,
    -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628,
];

/// Sixteen coefficients: a row of a polynomial seen as a 16 x 16 matrix.
pub(super) type Row = [i16; 16];

/// The zetas of the layers between whole rows, `ZETAS[1..16]`, each in
/// every lane.
pub(super) const SPLAT_ZETAS: [Row; 15] = [
    [ZETAS[1]; 16],
    [ZETAS[2]; 16],
    [ZETAS[3]; 16],
    [ZETAS[4]; 16],
    [ZETAS[5]; 16],
    [ZETAS[6]; 16],
    [ZETAS[7]; 16],
    [ZETAS[8]; 16],
    [ZETAS[9]; 16],
    [ZETAS[10]; 16],
    [ZETAS[11]; 16],
    [ZETAS[12]; 16],
    [ZETAS[13]; 16],
    [ZETAS[14]; 16],
    [ZETAS[15]; 16],
];

/// [`ntt`]'s zetas within the original rows, after [`transpose`], for the
/// layers with `B` = 1, 2 and 4 blocks a row: lane `r` of row `b` is
/// `ZETAS[16B + rB + b]`. A test regenerates them.
pub(super) const NTT_LANE_ZETAS: [Row; 7] = [
    [
        573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205,
        -1571,
    ],
    [
        1223, -552, -1293, -282, 516, -320, -1618, 126, -853, -271, 107, -247, -398, -1508, 448,
        677,
    ],
    [
        652, 1015, 1491, -1544, -8, -666, -1162, 1469, -90, 830, -1421, -951, 961, -725, -1065,
        -1275,
    ],
    [
        -1103, -1251, 422, -291, -246, -777, -1590, 418, 817, 1322, -1215, -874, -1185, -1510,
        -108, 958,
    ],
    [
        430, 871, 587, -460, 778, 1483, 644, 329, 1097, -1285, -136, 220, -1530, -854, -308, -1460,
    ],
    [
        555, 1550, 177, 1574, 1159, -602, -872, -156, 603, -1465, 1218, -1187, -1278, -870, 996,
        1522,
    ],
    [
        843, 105, -235, 1653, -147, 1119, 349, -75, 610, 384, -1335, -1659, 794, 478, 991, 1628,
    ],
];
/// [`inverse_ntt`]'s, for `B` = 4, 2 and 1: the same blocks, counted from
/// the end, lane `r` of row `b` being `ZETAS[32B - 1 - rB - b]`. A test
/// regenerates them.
pub(super) const INVERSE_LANE_ZETAS: [Row; 7] = [
    [
        1628, 991, 478, 794, -1659, -1335, 384, 610, -75, 349, 1119, -147, 1653, -235, 105, 843,
    ],
    [
        1522, 996, -870, -1278, -1187, 1218, -1465, 603, -156, -872, -602, 1159, 1574, 177, 1550,
        555,
    ],
    [
        -1460, -308, -854, -1530, 220, -136, -1285, 1097, 329, 644, 1483, 778, -460, 587, 871, 430,
    ],
    [
        958, -108, -1510, -1185, -874, -1215, 1322, 817, 418, -1590, -777, -246, -291, 422, -1251,
        -1103,
    ],
    [
        -1275, -1065, -725, 961, -951, -1421, 830, -90, 1469, -1162, -666, -8, -1544, 1491, 1015,
        652,
    ],
    [
        677, 448, -1508, -398, -247, 107, -271, -853, 126, -1618, -320, 516, -282, -1293, -552,
        1223,
    ],
    [
        -1571, -205, 411, -1542, 608, 732, 1017, -681, -130, -1602, 1458, -829, 383, 264, -1325,
        573,
    ],
];
/// `γ_i = ζ^(2 BitRev7(i) + 1) R mod q` (FIPS 203 Appendix A), centred, for
/// [`inner_product`]'s row pairs: lane `r` of row `j` is `γ_(8r + j)`. A
/// test regenerates them.
pub(super) const GAMMA_ROWS: [Row; 8] = [
    [
        -1103, -1251, 422, -291, -246, -777, -1590, 418, 817, 1322, -1215, -874, -1185, -1510,
        -108, 958,
    ],
    [
        1103, 1251, -422, 291, 246, 777, 1590, -418, -817, -1322, 1215, 874, 1185, 1510, 108, -958,
    ],
    [
        430, 871, 587, -460, 778, 1483, 644, 329, 1097, -1285, -136, 220, -1530, -854, -308, -1460,
    ],
    [
        -430, -871, -587, 460, -778, -1483, -644, -329, -1097, 1285, 136, -220, 1530, 854, 308,
        1460,
    ],
    [
        555, 1550, 177, 1574, 1159, -602, -872, -156, 603, -1465, 1218, -1187, -1278, -870, 996,
        1522,
    ],
    [
        -555, -1550, -177, -1574, -1159, 602, 872, 156, -603, 1465, -1218, 1187, 1278, 870, -996,
        -1522,
    ],
    [
        843, 105, -235, 1653, -147, 1119, 349, -75, 610, 384, -1335, -1659, 794, 478, 991, 1628,
    ],
    [
        -843, -105, 235, -1653, 147, -1119, -349, 75, -610, -384, 1335, 1659, -794, -478, -991,
        -1628,
    ],
];

/// The low 16 bits of `x`.
const fn low_i16(x: i32) -> i16 {
    let [b0, b1, ..] = x.to_le_bytes();
    i16::from_le_bytes([b0, b1])
}

/// The high 16 bits of `x`.
const fn high_i16(x: i32) -> i16 {
    low_i16(x >> 16)
}

/// The high half of the 32-bit product (PMULHW).
fn mulhi(a: i16, b: i16) -> i16 {
    high_i16(i32::from(a).wrapping_mul(i32::from(b)))
}

/// `a R^-1 mod q`, in `(-q, q)` for `|a| < q 2^15`. `a - t q` has a zero low
/// half, so its high half is the difference of the two high halves.
pub(super) fn montgomery_reduce(a: i32) -> i16 {
    let t = low_i16(a).wrapping_mul(QINV);
    high_i16(a).wrapping_sub(mulhi(t, Q))
}

/// `a b R^-1 mod q`, in `(-q, q)` for `|a b| < q 2^15`: [`montgomery_reduce`]
/// in 16-bit halves (PMULLW, PMULHW).
pub(super) fn fqmul(a: i16, b: i16) -> i16 {
    let t = a.wrapping_mul(b).wrapping_mul(QINV);
    mulhi(a, b).wrapping_sub(mulhi(t, Q))
}

/// `a mod q`, in `[-(q - 1) / 2, (q - 1) / 2]`: the reference's
/// `(20159 a + 2^25) >> 26`, as `(mulhi(a, 20159) + 2^9) >> 10` like the
/// AVX2 code. The fused form vectorises to VNNI's VPDPWSSD, which is not
/// in Intel's DOIT list.
pub(super) fn barrett_reduce(a: i16) -> i16 {
    let quotient = i32::from(mulhi(a, 20159)).wrapping_add(1 << 9) >> 10;
    a.wrapping_sub(low_i16(quotient).wrapping_mul(Q))
}

/// `a + q` if `a < 0`, else `a`.
const fn caddq(a: i16) -> i16 {
    a.wrapping_add((a >> 15) & Q)
}

/// `a mod q`, in `[0, q)`.
fn freeze(a: i16) -> u32 {
    u32::from(caddq(barrett_reduce(a)).cast_unsigned())
}

/// `f + g`, unreduced.
pub(crate) fn add_assign(f: &mut Poly, g: &Poly) {
    f.iter_mut()
        .zip(g)
        .for_each(|(a, &b)| *a = a.wrapping_add(b));
}

/// `f - g`, unreduced.
pub(crate) fn sub_assign(f: &mut Poly, g: &Poly) {
    f.iter_mut()
        .zip(g)
        .for_each(|(a, &b)| *a = a.wrapping_sub(b));
}

/// FIPS 203 Algorithm 9, `NTT`, for `|f| < q`; the output is Barrett
/// reduced, in the order [`transpose`] describes.
///
/// Butterflies `len >= 16` apart pair whole rows of `f` as a 16 x 16 matrix.
/// It is then transposed, which makes the ones `len < 16` apart pair whole
/// rows too, with lane `r` taking the zeta of original row `r`: every layer,
/// and the base case multiplication, is row by row, sixteen lanes wide.
pub(crate) fn ntt(f: &mut Poly) {
    match MlKemTier::get() {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        MlKemTier::MlKemAvx2(t) => x86::ntt(t, f),
        MlKemTier::SoftMlKem(_) => soft::ntt(f),
    }
}

/// FIPS 203 Algorithm 10, `NTT^-1`, from the NTT's order, times `R`, which
/// cancels the `R^-1` of [`inner_product`]; the output is in `(-q, q)`.
pub(crate) fn inverse_ntt(f: &mut Poly) {
    match MlKemTier::get() {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        MlKemTier::MlKemAvx2(t) => x86::inverse_ntt(t, f),
        MlKemTier::SoftMlKem(_) => soft::inverse_ntt(f),
    }
}

/// Transposes `f` as a 16 x 16 matrix, row `n / 16` and column `n mod 16`
/// holding coefficient `n`: between FIPS 203's order and the NTT's, which
/// keeps NTT-domain polynomials transposed.
pub(crate) fn transpose(f: &mut Poly) {
    match MlKemTier::get() {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        MlKemTier::MlKemAvx2(t) => x86::transpose(t, f),
        MlKemTier::SoftMlKem(_) => soft::transpose(f),
    }
}

/// `Σ a[k] ∘ b[k]` in the NTT domain, times `R^-1`: FIPS 203 Algorithms 11
/// and 12, `MultiplyNTTs` and `BaseCaseMultiply`. In the NTT's order the
/// pairs are rows `2j` and `2j + 1`, lane `r` taking `γ_(8r + j)`. The
/// products are summed in 32 bits and reduced once; for `a` in `[0, q)`,
/// `|b| <= q / 2` and up to four products, the sums stay below
/// `6 q^2 < q 2^15`. Output in `(-q, q)`.
pub(crate) fn inner_product(a: &[Poly], b: &[Poly]) -> Poly {
    match MlKemTier::get() {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        MlKemTier::MlKemAvx2(t) => x86::inner_product(t, a, b),
        MlKemTier::SoftMlKem(_) => soft::inner_product(a, b),
    }
}

/// `f R`, undoing [`inner_product`]'s `R^-1` outside [`inverse_ntt`].
pub(crate) fn to_montgomery(f: &mut Poly) {
    // R^2 mod q.
    for a in f.iter_mut() {
        *a = fqmul(*a, 1353);
    }
}

/// FIPS 203 Algorithm 7, `SampleNTT`'s rejection step: the 12-bit values
/// in `bytes` below `q`, into `f` from the `filled`th on, in FIPS 203's
/// order ([`transpose`] for the NTT's). Returns the new count, which passes
/// `N` once `f` is full. On public data (`ρ`), so variable time.
pub(crate) fn sample_ntt(f: &mut Poly, mut filled: usize, bytes: &[u8; RATE_128]) -> usize {
    for &[b0, b1, b2, b3, b4, b5] in bytes.as_chunks().0 {
        if filled >= N {
            break;
        }
        let mut candidates = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, 0, 0]);
        for _ in 0..4 {
            let [d0, d1, ..] = (candidates & 0xfff).to_le_bytes();
            let d = i16::from_le_bytes([d0, d1]);
            // A rejected value is written too, then overwritten.
            if let Some(c) = f.get_mut(filled) {
                *c = d;
            }
            filled = filled.wrapping_add(usize::from(d < Q));
            candidates >>= 12;
        }
    }
    filled
}

/// FIPS 203 Algorithm 8, `SamplePolyCBD_η`, from `64η` bytes, `η` 2 or 3:
/// each coefficient's two `η`-bit sums at once, in the bit fields of a word.
pub(crate) fn sample_cbd(bytes: &[u8; 192], eta: usize) -> Poly {
    let mut f = [0; N];
    if let (2, Some(bytes)) = (eta, bytes.first_chunk::<128>()) {
        for (f, b) in f.as_chunks_mut::<8>().0.iter_mut().zip(bytes.as_chunks().0) {
            let t = u32::from_le_bytes(*b);
            let sums = (t & 0x5555_5555).wrapping_add((t >> 1) & 0x5555_5555);
            cbd_coefficients(f, sums, 2);
        }
    } else {
        for (f, &[b0, b1, b2]) in f.as_chunks_mut::<4>().0.iter_mut().zip(bytes.as_chunks().0) {
            let t = u32::from_le_bytes([b0, b1, b2, 0]);
            let bits = 0x0024_9249;
            let sums = (t & bits)
                .wrapping_add((t >> 1) & bits)
                .wrapping_add((t >> 2) & bits);
            cbd_coefficients(f, sums, 3);
        }
    }
    f
}

/// `x - y` from each pair of `width`-bit fields of `sums`, low first.
fn cbd_coefficients(f: &mut [i16], mut sums: u32, width: u32) {
    let mask = (1u32 << width).wrapping_sub(1);
    for c in f {
        let x = sums & mask;
        let y = (sums >> width) & mask;
        *c = low_i16(x.wrapping_sub(y).cast_signed());
        sums >>= width.wrapping_mul(2);
    }
}

/// `Compress_d` (FIPS 203 §4.2.1): `round(2^d x / q) mod 2^d`, for `x < q`
/// and `d <= 11`. `floor(n / q) = n * ceil(2^36 / q) >> 36` for every
/// `n < 2^23`, which covers `2^d x + q / 2`; a test checks every input.
pub(crate) fn compress(x: u32, d: u32) -> u32 {
    let numerator = u64::from(x.wrapping_shl(d).wrapping_add(1664));
    low_u32(numerator.wrapping_mul(20_642_679) >> 36) & 1u32.wrapping_shl(d).wrapping_sub(1)
}

/// The low 32 bits of `x`, without a branch.
const fn low_u32(x: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// `Decompress_d` (FIPS 203 §4.2.1): `round(q y / 2^d)`.
const fn decompress(y: u32, d: u32) -> u32 {
    y.wrapping_mul(3329)
        .wrapping_add(1u32.wrapping_shl(d) >> 1)
        .wrapping_shr(d)
}

/// `ByteEncode_d(Compress_d(f))`, `d` in {1, 4, 5, 10, 11}.
pub(crate) fn compress_encode(f: &Poly, d: u32, out: &mut [u8]) {
    let mut values = *f;
    for v in &mut values {
        *v = low_i16(compress(freeze(*v), d).cast_signed());
    }
    match d {
        1 => encode::<1>(&values, out),
        4 => encode::<4>(&values, out),
        5 => encode::<5>(&values, out),
        10 => encode::<10>(&values, out),
        _ => encode::<11>(&values, out),
    }
    overwrite(&mut values, [0; N]);
}

/// `Decompress_d(ByteDecode_d(bytes))`, `d` in {4, 5, 10, 11}, in `[0, q]`.
pub(crate) fn decode_decompress(bytes: &[u8], d: u32) -> Poly {
    let mut f = match d {
        4 => decode::<4>(bytes),
        5 => decode::<5>(bytes),
        10 => decode::<10>(bytes),
        _ => decode::<11>(bytes),
    };
    for a in &mut f {
        *a = low_i16(decompress(u32::from(a.cast_unsigned()), d).cast_signed());
    }
    f
}

/// `ByteEncode_12` of `f mod q`, from the NTT's order.
pub(crate) fn encode12(f: &Poly, out: &mut [u8]) {
    let mut values = *f;
    transpose(&mut values);
    for v in &mut values {
        *v = low_i16(freeze(*v).cast_signed());
    }
    encode::<12>(&values, out);
    overwrite(&mut values, [0; N]);
}

/// `ByteDecode_12`, reducing each value mod `q`, into `[0, q)`, in the NTT's
/// order.
pub(crate) fn decode12(bytes: &[u8]) -> Poly {
    let mut f = decode::<12>(bytes);
    for a in &mut f {
        *a = caddq(a.wrapping_sub(Q));
    }
    transpose(&mut f);
    f
}

/// `ByteEncode_D` of values below `2^D`.
fn encode<const D: usize>(values: &Poly, out: &mut [u8]) {
    for (out, values) in blocks_mut(out, D).zip(values.as_chunks().0) {
        if let Some(out) = out.first_chunk_mut() {
            *out = pack::<D>(values.map(|v| u32::from(v.cast_unsigned())));
        }
    }
}

/// `ByteDecode_D`, `D <= 12`.
fn decode<const D: usize>(bytes: &[u8]) -> Poly {
    let mut f = [0; N];
    for (f, bytes) in f.as_chunks_mut().0.iter_mut().zip(blocks(bytes, D)) {
        if let Some(bytes) = bytes.first_chunk() {
            *f = unpack::<D>(bytes).map(|v| low_i16(v.cast_signed()));
        }
    }
    f
}

/// `ByteEncode_D` of eight `D`-bit values: `D` bytes, least significant bit
/// first.
fn pack<const D: usize>(values: [u32; 8]) -> [u8; D] {
    let bits = u32::try_from(D).unwrap_or(0);
    let packed = values
        .iter()
        .rev()
        .fold(0u128, |acc, &v| (acc << bits) | u128::from(v));
    packed
        .to_le_bytes()
        .first_chunk()
        .copied()
        .unwrap_or([0; D])
}

/// `ByteDecode_D` of `D` bytes: eight `D`-bit values.
fn unpack<const D: usize>(bytes: &[u8; D]) -> [u32; 8] {
    let bits = u32::try_from(D).unwrap_or(0);
    let mut padded = [0; 16];
    if let Some(low) = padded.first_chunk_mut::<D>() {
        *low = *bytes;
    }
    let mut packed = u128::from_le_bytes(padded);
    let mask = (1u128 << bits).wrapping_sub(1);
    core::array::from_fn(|_| {
        let [b0, b1, b2, b3, ..] = (packed & mask).to_le_bytes();
        packed >>= bits;
        u32::from_le_bytes([b0, b1, b2, b3])
    })
}

/// Whether every 12-bit value in `bytes` is below `q`: FIPS 203 §7.2's
/// modulus check, `ByteEncode_12(ByteDecode_12(ek)) = ek`. On public data.
pub(crate) fn is_reduced12(bytes: &[u8]) -> bool {
    bits::unpack(bytes, 12).all(|v| v < 3329)
}

/// `Decompress_1(ByteDecode_1(m))`: each message bit to `0` or
/// `round(q / 2)`. The bit passes through [`opaque`], or LLVM may turn the
/// mask into a branch, as clang did to Kyber's reference code
/// ("Clangover").
pub(crate) fn from_message(m: &[u8; 32]) -> Poly {
    let mut bits = bits::unpack(m, 1);
    core::array::from_fn(|_| {
        let [bit, ..] = opaque(u64::from(bits.next().unwrap_or(0))).to_le_bytes();
        0i16.wrapping_sub(i16::from(bit)) & 0x681
    })
}
