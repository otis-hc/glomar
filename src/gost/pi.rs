//! The 8-bit S-box `π` that Streebog (RFC 6986 §6.2) and Kuznyechik (RFC
//! 7801 §4.1) share, and its inverse, without a secret-indexed table.
//!
//! The standards only list its values. Biryukov, Perrin and Udovenko
//! ("Reverse-Engineering the S-Box of Streebog, Kuznyechik and `STRIBOBr1`",
//! EUROCRYPT 2016) decompose it over GF(2^4) = GF(2)[x]/(x^4 + x^3 + 1):
//!
//! ```text
//! l || r = α(x)
//! l' = r = 0 ? ν0(l) : ν1(l · I(r))
//! r' = σ(r · φ(l'))
//! π(x) = ω(l' || r')
//! ```
//!
//! with `α` and `ω` linear. In software it runs on bit planes. The vector
//! tiers look nibbles up with byte shuffles and multiply by adding
//! logarithms to the base `x`: a zero's is [`ZERO_LOG`], whose top bit
//! survives the reductions mod 15 and makes the next lookup return zero.
//! The tests check both forms against the standards' values.

use crate::block::affine::Matrix;

const ALPHA: Matrix = [0x20, 0x1a, 0x44, 0x8a, 0xef, 0x43, 0x41, 0x08];
const OMEGA: Matrix = [0x01, 0x82, 0x44, 0x08, 0x9a, 0x20, 0x04, 0x0a];
const ALPHA_INV: Matrix = [0x1d, 0x60, 0x59, 0x80, 0xe2, 0x01, 0x5d, 0xe8];
const OMEGA_INV: Matrix = [0x01, 0x88, 0x40, 0x08, 0x1a, 0x20, 0x44, 0x8a];

// Nibble `i` is the value at `i`.
const I: u64 = 0x5792_abd3_e4f6_8c10;
const NU0: u64 = 0x7cd8_1f40_ae96_b352;
const NU1: u64 = 0xa32d_eb54_18f0_9c67;
const PHI: u64 = 0xb63e_8536_c14c_8b2b;
const SIGMA: u64 = 0x761f_2593_eab8_40dc;
const NU0_INV: u64 = 0xa6de_375c_f419_20b8;
const NU1_INV: u64 = 0x5bc2_af36_0198_ed74;
/// `1 / φ`, which is never zero.
const PHI_RECIPROCAL: u64 = 0xa487_3f84_2162_3aca;
const SIGMA_INV: u64 = 0xc710_5694_fea3_8bd2;

type Nibble = [u64; 4];

/// `π` of the 64 bytes whose bit `i` is in plane `i`.
pub(super) fn pi(x: &[u64; 8]) -> [u64; 8] {
    let [r0, r1, r2, r3, l0, l1, l2, l3] = linear(ALPHA, x);
    let (r, l) = ([r0, r1, r2, r3], [l0, l1, l2, l3]);
    let l = select(
        r0 | r1 | r2 | r3,
        lookup::<NU1>(mul(l, lookup::<I>(r))),
        lookup::<NU0>(l),
    );
    let [r0, r1, r2, r3] = lookup::<SIGMA>(mul(r, lookup::<PHI>(l)));
    let [l0, l1, l2, l3] = l;
    linear(OMEGA, &[r0, r1, r2, r3, l0, l1, l2, l3])
}

/// The inverse of [`pi`].
pub(super) fn pi_inv(x: &[u64; 8]) -> [u64; 8] {
    let [r0, r1, r2, r3, l0, l1, l2, l3] = linear(OMEGA_INV, x);
    let l = [l0, l1, l2, l3];
    let r = mul(
        lookup::<SIGMA_INV>([r0, r1, r2, r3]),
        lookup::<PHI_RECIPROCAL>(l),
    );
    let [r0, r1, r2, r3] = r;
    let [l0, l1, l2, l3] = select(
        r0 | r1 | r2 | r3,
        mul(lookup::<NU1_INV>(l), r),
        lookup::<NU0_INV>(l),
    );
    linear(ALPHA_INV, &[r0, r1, r2, r3, l0, l1, l2, l3])
}

fn select(mask: u64, a: Nibble, b: Nibble) -> Nibble {
    let mut out = b;
    for (o, a) in out.iter_mut().zip(a) {
        *o ^= (*o ^ a) & mask;
    }
    out
}

fn linear(m: Matrix, x: &[u64; 8]) -> [u64; 8] {
    m.map(|row| {
        let mut row = u64::from(row);
        x.iter().fold(0, |acc, plane| {
            let taken = plane & 0u64.wrapping_sub(row & 1);
            row >>= 1;
            acc ^ taken
        })
    })
}

/// The product in GF(2^4).
const fn mul([a0, a1, a2, a3]: Nibble, [b0, b1, b2, b3]: Nibble) -> Nibble {
    let c0 = a0 & b0;
    let c1 = a0 & b1 ^ a1 & b0;
    let c2 = a0 & b2 ^ a1 & b1 ^ a2 & b0;
    let c3 = a0 & b3 ^ a1 & b2 ^ a2 & b1 ^ a3 & b0;
    let c4 = a1 & b3 ^ a2 & b2 ^ a3 & b1;
    let c5 = a2 & b3 ^ a3 & b2;
    let c6 = a3 & b3;
    // x^4 = x^3 + 1, x^5 = x^3 + x + 1, x^6 = x^3 + x^2 + x + 1.
    [c0 ^ c4 ^ c5 ^ c6, c1 ^ c5 ^ c6, c2 ^ c6, c3 ^ c4 ^ c5 ^ c6]
}

/// The 4-bit function `TABLE` (nibble `i` its value at `i`), by its
/// algebraic normal form.
#[inline]
fn lookup<const TABLE: u64>(x: Nibble) -> Nibble {
    let mut coefficients = const { normal_form(TABLE) };
    let mut out = [0; 4];
    for monomial in monomials(x) {
        for bit in &mut out {
            *bit ^= monomial & 0u64.wrapping_sub(coefficients & 1);
            coefficients >>= 1;
        }
    }
    out
}

/// The product of the input bits set in each index.
pub(super) const fn monomials([x0, x1, x2, x3]: Nibble) -> [u64; 16] {
    let (x01, x23) = (x0 & x1, x2 & x3);
    [
        u64::MAX,
        x0,
        x1,
        x01,
        x2,
        x0 & x2,
        x1 & x2,
        x01 & x2,
        x3,
        x0 & x3,
        x1 & x3,
        x01 & x3,
        x23,
        x0 & x23,
        x1 & x23,
        x01 & x23,
    ]
}

/// The Möbius transform of four Boolean functions at once: bit `b` of
/// nibble `m` is whether monomial `m` is in function `b`.
pub(super) const fn normal_form(mut t: u64) -> u64 {
    t ^= (t & 0x0f0f_0f0f_0f0f_0f0f) << 4;
    t ^= (t & 0x00ff_00ff_00ff_00ff) << 8;
    t ^= (t & 0x0000_ffff_0000_ffff) << 16;
    t ^ (t << 32)
}

/// The logarithm of zero: added to one or two others and reduced twice, its
/// top bit stays set.
#[cfg(test)]
const ZERO_LOG: u8 = 0xc0;

/// Lookups for the vector tiers. A name after `LOG` is the function whose
/// logarithm it holds; `ν1` and `σ` take logarithms. A lookup that can meet
/// a zero's returns zero there, so `ν1` and `σ` are offset by their values
/// at zero, which the tables of `l'` and `ω` undo.
#[cfg_attr(
    not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )),
    allow(dead_code, reason = "vector tiers only")
)]
pub(super) mod tables {
    use super::{ALPHA, OMEGA_INV};
    use crate::block::affine::nibble_tables;

    pub(crate) const ALPHA_LO_HI: [[u8; 16]; 2] = nibble_tables(ALPHA, 0);
    pub(crate) const LOG: [u8; 16] = [
        0xc0, 0x00, 0x01, 0x0c, 0x02, 0x09, 0x0d, 0x07, 0x03, 0x04, 0x0a, 0x05, 0x0e, 0x0b, 0x08,
        0x06,
    ];
    pub(crate) const LOG_I: [u8; 16] = [
        0xc0, 0x00, 0x0e, 0x03, 0x0d, 0x06, 0x02, 0x08, 0x0c, 0x0b, 0x05, 0x0a, 0x01, 0x04, 0x07,
        0x09,
    ];
    /// `ν1(x^i) ^ ν1(0)`.
    pub(crate) const NU1_EXP: [u8; 16] = [
        0x01, 0x0b, 0x07, 0x03, 0x02, 0x09, 0x0d, 0x06, 0x04, 0x08, 0x0c, 0x05, 0x0e, 0x0f, 0x0a, 0,
    ];
    /// `ν0(l) ^ ν1(0)`.
    pub(crate) const NU0: [u8; 16] = [
        0x05, 0x02, 0x04, 0x0c, 0x01, 0x0e, 0x09, 0x0d, 0x07, 0x03, 0x08, 0x06, 0x0f, 0x0a, 0x0b,
        0x00,
    ];
    /// Of `l' ^ ν1(0)`.
    pub(crate) const LOG_PHI: [u8; 16] = [
        0x0e, 0x00, 0x02, 0x0e, 0x03, 0x05, 0x01, 0x05, 0x05, 0x0d, 0x0c, 0x08, 0x03, 0x09, 0x0c,
        0x0d,
    ];
    /// `ω(l' || σ(0))` of `l' ^ ν1(0)`.
    pub(crate) const OMEGA_L: [u8; 16] = [
        0xe8, 0xf8, 0xc8, 0xd8, 0xec, 0xfc, 0xcc, 0xdc, 0xfa, 0xea, 0xda, 0xca, 0xfe, 0xee, 0xde,
        0xce,
    ];
    /// `ω(0 || σ(x^i) ^ σ(0))`.
    pub(crate) const OMEGA_R_EXP: [u8; 16] = [
        0x01, 0xdc, 0x44, 0x4f, 0x45, 0x4e, 0x0b, 0x92, 0x0a, 0xd7, 0x99, 0xdd, 0x98, 0xd6, 0x93, 0,
    ];

    pub(crate) const OMEGA_INV_LO_HI: [[u8; 16]; 2] = nibble_tables(OMEGA_INV, 0);
    pub(crate) const LOG_SIGMA_INV: [u8; 16] = [
        0x01, 0x0b, 0x05, 0x03, 0x0c, 0x0a, 0x08, 0x06, 0x02, 0x04, 0x0d, 0x09, 0xc0, 0x00, 0x07,
        0x0e,
    ];
    pub(crate) const LOG_PHI_RECIPROCAL: [u8; 16] = [
        0x0a, 0x0e, 0x0a, 0x0c, 0x01, 0x0d, 0x00, 0x01, 0x02, 0x03, 0x06, 0x0c, 0x07, 0x03, 0x02,
        0x0a,
    ];
    pub(crate) const LOG_NU1_INV: [u8; 16] = [
        0x02, 0x07, 0x0b, 0x08, 0x03, 0x04, 0x00, 0xc0, 0x0d, 0x0c, 0x06, 0x0a, 0x01, 0x0e, 0x05,
        0x09,
    ];
    /// `α^-1(0 || x^i)`.
    pub(crate) const ALPHA_INV_R_EXP: [u8; 16] = [
        0x65, 0x10, 0x41, 0xc5, 0xa0, 0xb0, 0xf1, 0x34, 0x94, 0x24, 0xd5, 0xe1, 0x75, 0x51, 0x84, 0,
    ];
    /// `α^-1(x^i || 0)`.
    pub(crate) const ALPHA_INV_L_EXP: [u8; 16] = [
        0x45, 0x92, 0xd6, 0x98, 0xdd, 0x4f, 0x99, 0x01, 0xdc, 0x93, 0x0a, 0x0b, 0xd7, 0x44, 0x4e, 0,
    ];
    /// `α^-1(ν0^-1(l') || 0)`.
    pub(crate) const ALPHA_INV_NU0_INV: [u8; 16] = [
        0x98, 0x4f, 0x00, 0x92, 0xdd, 0x45, 0xd6, 0x99, 0x4e, 0x93, 0x01, 0xd7, 0xdc, 0x0b, 0x44,
        0x0a,
    ];
}

/// `π` and its inverse on every byte of a register, from the operations of
/// [`super::simd`] in scope: `pi_halves` stops before `ω`, whose lookups a
/// following linear layer can absorb.
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
macro_rules! vector_pi {
    ($feature:literal) => {
        /// `l' ^ ν1(0)`, and the logarithm of `r · φ(l')`: `π` is
        /// [`OMEGA_L`](tables::OMEGA_L) of the first plus
        /// [`OMEGA_R_EXP`](tables::OMEGA_R_EXP) of the second.
        #[target_feature(enable = $feature)]
        fn pi_halves(x: V) -> [V; 2] {
            let [r, l] = nibbles(lookup2(&tables::ALPHA_LO_HI, nibbles(x)));
            let product = reduce(adds8(lookup(&tables::LOG, l), lookup(&tables::LOG_I, r)));
            let l = xor(
                lookup(&tables::NU1_EXP, product),
                and(lookup(&tables::NU0, l), zero8(r)),
            );
            [
                l,
                reduce(adds8(lookup(&tables::LOG, r), lookup(&tables::LOG_PHI, l))),
            ]
        }

        /// The logarithm below 15, or with the top bit set.
        #[target_feature(enable = $feature)]
        fn reduce(log: V) -> V {
            min8(log, sub8(log, set1(15)))
        }

        #[target_feature(enable = $feature)]
        fn lookup(table: &[u8; 16], i: V) -> V {
            shuffle(splat(table), i)
        }

        #[target_feature(enable = $feature)]
        fn lookup2([t, u]: &[[u8; 16]; 2], [i, j]: [V; 2]) -> V {
            xor(lookup(t, i), lookup(u, j))
        }
    };
}

/// The inverse of [`vector_pi`]'s `pi`, beside it.
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
macro_rules! vector_pi_inv {
    ($feature:literal) => {
        #[target_feature(enable = $feature)]
        fn pi_inv(x: V) -> V {
            let [r, l] = nibbles(lookup2(&tables::OMEGA_INV_LO_HI, nibbles(x)));
            let r = reduce(adds8(
                lookup(&tables::LOG_SIGMA_INV, r),
                lookup(&tables::LOG_PHI_RECIPROCAL, l),
            ));
            let product = reduce(adds8(lookup(&tables::LOG_NU1_INV, l), r));
            xor(
                lookup2(
                    &[tables::ALPHA_INV_R_EXP, tables::ALPHA_INV_L_EXP],
                    [r, product],
                ),
                // Where `r` is a zero's logarithm.
                and(lookup(&tables::ALPHA_INV_NU0_INV, l), top_bit8(r)),
            )
        }
    };
}

#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
pub(super) use {vector_pi, vector_pi_inv};

/// `π`'s values (RFC 6986 §6.2, RFC 7801 §4.1).
#[cfg(any(test, target_feature = "sse2"))]
#[rustfmt::skip]
pub(super) const VALUES: [u8; 256] = [
    0xfc, 0xee, 0xdd, 0x11, 0xcf, 0x6e, 0x31, 0x16, 0xfb, 0xc4, 0xfa, 0xda, 0x23, 0xc5, 0x04, 0x4d,
    0xe9, 0x77, 0xf0, 0xdb, 0x93, 0x2e, 0x99, 0xba, 0x17, 0x36, 0xf1, 0xbb, 0x14, 0xcd, 0x5f, 0xc1,
    0xf9, 0x18, 0x65, 0x5a, 0xe2, 0x5c, 0xef, 0x21, 0x81, 0x1c, 0x3c, 0x42, 0x8b, 0x01, 0x8e, 0x4f,
    0x05, 0x84, 0x02, 0xae, 0xe3, 0x6a, 0x8f, 0xa0, 0x06, 0x0b, 0xed, 0x98, 0x7f, 0xd4, 0xd3, 0x1f,
    0xeb, 0x34, 0x2c, 0x51, 0xea, 0xc8, 0x48, 0xab, 0xf2, 0x2a, 0x68, 0xa2, 0xfd, 0x3a, 0xce, 0xcc,
    0xb5, 0x70, 0x0e, 0x56, 0x08, 0x0c, 0x76, 0x12, 0xbf, 0x72, 0x13, 0x47, 0x9c, 0xb7, 0x5d, 0x87,
    0x15, 0xa1, 0x96, 0x29, 0x10, 0x7b, 0x9a, 0xc7, 0xf3, 0x91, 0x78, 0x6f, 0x9d, 0x9e, 0xb2, 0xb1,
    0x32, 0x75, 0x19, 0x3d, 0xff, 0x35, 0x8a, 0x7e, 0x6d, 0x54, 0xc6, 0x80, 0xc3, 0xbd, 0x0d, 0x57,
    0xdf, 0xf5, 0x24, 0xa9, 0x3e, 0xa8, 0x43, 0xc9, 0xd7, 0x79, 0xd6, 0xf6, 0x7c, 0x22, 0xb9, 0x03,
    0xe0, 0x0f, 0xec, 0xde, 0x7a, 0x94, 0xb0, 0xbc, 0xdc, 0xe8, 0x28, 0x50, 0x4e, 0x33, 0x0a, 0x4a,
    0xa7, 0x97, 0x60, 0x73, 0x1e, 0x00, 0x62, 0x44, 0x1a, 0xb8, 0x38, 0x82, 0x64, 0x9f, 0x26, 0x41,
    0xad, 0x45, 0x46, 0x92, 0x27, 0x5e, 0x55, 0x2f, 0x8c, 0xa3, 0xa5, 0x7d, 0x69, 0xd5, 0x95, 0x3b,
    0x07, 0x58, 0xb3, 0x40, 0x86, 0xac, 0x1d, 0xf7, 0x30, 0x37, 0x6b, 0xe4, 0x88, 0xd9, 0xe7, 0x89,
    0xe1, 0x1b, 0x83, 0x49, 0x4c, 0x3f, 0xf8, 0xfe, 0x8d, 0x53, 0xaa, 0x90, 0xca, 0xd8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xa4, 0x2d, 0x2b, 0x09, 0x5b, 0xcb, 0x9b, 0x25, 0xd0, 0xbe, 0xe5, 0x6c, 0x52,
    0x59, 0xa6, 0x74, 0xd2, 0xe6, 0xf4, 0xb4, 0xc0, 0xd1, 0x66, 0xaf, 0xc2, 0x39, 0x4b, 0x63, 0xb6,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::soft::bit_planes;

    #[test]
    fn planes_match_the_standard() {
        for start in (0..256).step_by(64) {
            let mut words: [u64; 8] = core::array::from_fn(|w| {
                u64::from_le_bytes(core::array::from_fn(|b| {
                    u8::try_from(start + 8 * w + b).unwrap()
                }))
            });
            let input = words;
            bit_planes(&mut words);
            let mut output = pi(&words);
            let mut back = pi_inv(&output);
            bit_planes(&mut output);
            bit_planes(&mut back);
            let bytes: std::vec::Vec<u8> = output.iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(bytes, VALUES[start..start + 64]);
            assert_eq!(back, input);
        }
    }

    #[test]
    fn a_zero_logarithm_stays_one() {
        let reduce = |x: u8| x.min(x.wrapping_sub(15));
        for (a, b) in (0..15).chain([ZERO_LOG]).flat_map(|a| {
            let others = (0..15).chain([ZERO_LOG]);
            others.map(move |b| (a, b))
        }) {
            let sum = reduce(reduce(ZERO_LOG.saturating_add(a)).saturating_add(b));
            assert!(sum & 0x80 != 0);
            let sum = reduce(a.saturating_add(b));
            assert_eq!(sum & 0x80 != 0, a == ZERO_LOG || b == ZERO_LOG);
        }
    }
}
