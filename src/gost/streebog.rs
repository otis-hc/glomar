//! Streebog, the hash of GOST R 34.11-2012 (GOST 34.11-2018, RFC 6986), with
//! 512- and 256-bit digests.
//!
//! The compression function `g` runs a 12-round block cipher under a key
//! schedule of the same rounds, `LPS`: the S-box `π` on each byte, a byte
//! transpose, and a matrix on each 64-bit word. The standard gives that as
//! 64x64 bits; it is an 8x8 matrix over GF(2^8) = GF(2)[x]/(x^8 + x^4 + x^3 +
//! x^2 + 1), so after the S-box row `b` of the transpose's transpose is
//! `XOR_m MATRIX[m][b] · word m`. No tier reads a table by a secret index.
//!
//! 512-bit vectors are eight words, little-endian and the lowest first: the
//! standard's `a_0` is the first byte, as in every implementation, and the
//! RFC prints them the other way around.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
mod soft;
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
mod vector;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::platform::buffer::BlockBuffer;
use crate::platform::cpu::StreebogTier;
use crate::platform::zeroize::overwrite;

type Words = [u64; 8];

/// `A` (§6.4) over GF(2^8), row by row: entry `8 m + b` is the byte of the
/// output that byte `m = 1` alone gives at `b`.
const MATRIX: [u8; 64] = [
    0x83, 0xe0, 0x8e, 0x2b, 0x4b, 0x31, 0x1c, 0x64, 0x18, 0xdc, 0xf5, 0x9e, 0x4f, 0x47, 0x8b, 0xa4,
    0x28, 0x77, 0x32, 0x8a, 0xd9, 0x86, 0x7d, 0xf9, 0x9e, 0xa8, 0x10, 0x18, 0x65, 0x8c, 0x06, 0x5b,
    0x38, 0xc1, 0x93, 0xba, 0x8c, 0x65, 0x21, 0x03, 0x50, 0x89, 0x8a, 0x32, 0xa9, 0x9c, 0xcc, 0xac,
    0x8e, 0x98, 0x83, 0x1a, 0x01, 0x0f, 0xb6, 0x46, 0x64, 0x87, 0x46, 0xb2, 0x07, 0x8b, 0x47, 0x83,
];

/// `C[1]` to `C[12]` (§6.5).
const C: [Words; 12] = [
    [
        0xdd80_6559_f2a6_4507,
        0x0576_7436_cc74_4d23,
        0xa242_2a08_a460_d315,
        0x4b7c_e091_9267_6901,
        0x714e_b88d_7585_c4fc,
        0x2f6a_7643_2e45_d016,
        0xebcb_2f81_c065_7c1f,
        0xb108_5bda_1eca_dae9,
    ],
    [
        0xe679_0470_21b1_9bb7,
        0x55dd_a21b_d7cb_cd56,
        0x5cb5_61c2_db0a_a7ca,
        0x9ab5_176b_12d6_9958,
        0x61d5_5e0f_16b5_0131,
        0xf3fe_ea72_0a23_2b98,
        0x4fe3_9d46_0f70_b5d7,
        0x6fa3_b58a_a99d_2f1a,
    ],
    [
        0x991e_96f5_0aba_0ab2,
        0xc2b6_f443_867a_db31,
        0xc1c9_3a37_6062_db09,
        0xd3e2_0fe4_9035_9eb1,
        0xf2ea_7514_b129_7b7b,
        0x06f1_5e5f_529c_1f8b,
        0x0a39_fc28_6a3d_8435,
        0xf574_dcac_2bce_2fc7,
    ],
    [
        0x220c_bebc_84e3_d12e,
        0x3453_eaa1_93e8_37f1,
        0xd8b7_1333_9352_03be,
        0xa9d7_2c82_ed03_d675,
        0x9d72_1cad_685e_353f,
        0x488e_857e_335c_3c7d,
        0xf948_e1a0_5d71_e4dd,
        0xef1f_dfb3_e815_66d2,
    ],
    [
        0x6017_58fd_7c6c_fe57,
        0x7a56_a27e_a9ea_63f5,
        0xdfff_00b7_2327_1a16,
        0xbfcd_1747_253a_f5a3,
        0x359e_35d7_800f_ffbd,
        0x7f15_1c1f_1686_104a,
        0x9a3f_410c_6ca9_2363,
        0x4bea_6bac_ad47_4799,
    ],
    [
        0xfa68_407a_4664_7d6e,
        0xbf71_c572_3690_4f35,
        0x0af2_1f66_c2be_c6b6,
        0xcffa_a6b7_1c9a_b7b4,
        0x187f_9ab4_9af0_8ec6,
        0x2d66_c4f9_5142_a46c,
        0x6fa4_c33b_7a30_39c0,
        0xae4f_aeae_1d3a_d3d9,
    ],
    [
        0x8886_564d_3a14_d493,
        0x3517_454c_a23c_4af3,
        0x0647_6983_284a_0504,
        0x0992_abc5_2d82_2c37,
        0xd347_3e33_197a_93c9,
        0x399e_c6c7_e6bf_87c9,
        0x51ac_86fe_bf24_0954,
        0xf4c7_0e16_eeaa_c5ec,
    ],
    [
        0xa47f_0dd4_bf02_e71e,
        0x36ac_c235_5951_a8d9,
        0x69d1_8d2b_d1a5_c42f,
        0xf489_2bcb_929b_0690,
        0x89b4_443b_4ddb_c49a,
        0x4eb7_f871_9c36_de1e,
        0x03e7_aa02_0c6e_4141,
        0x9b1f_5b42_4d93_c9a7,
    ],
    [
        0x7261_4451_8323_5adb,
        0x0e38_dc92_cb1f_2a60,
        0x7b2b_8a9a_a607_9c54,
        0x800a_440b_dbb2_ceb1,
        0x3cd9_55b7_e00d_0984,
        0x3a7d_3a1b_2589_4224,
        0x944c_9ad8_ec16_5fde,
        0x378f_5a54_1631_229b,
    ],
    [
        0x74b4_c7fb_9845_9ced,
        0x3698_fad1_153b_b6c3,
        0x7a1e_6c30_3b76_52f4,
        0x9fe7_6702_af69_334b,
        0x1fff_e18a_1b33_6103,
        0x8941_e71c_ff8a_78db,
        0x382a_e548_b2e4_f3f3,
        0xabbe_dea6_8005_6f52,
    ],
    [
        0x6bca_a4cd_81f3_2d1b,
        0xdea2_594a_c06f_d85d,
        0xefba_cd1d_7d47_6e98,
        0x8a1d_71ef_ea48_b9ca,
        0x2001_8021_1484_6679,
        0xd8fa_6bbb_ebab_0761,
        0x3002_c6cd_635a_fe94,
        0x7bcd_9ed0_efc8_89fb,
    ],
    [
        0x48bc_924a_f11b_d720,
        0xfaf4_17d5_d9b2_1b99,
        0xe71d_a4aa_88e1_2852,
        0x5d80_ef9d_1891_cc86,
        0xf820_12d4_3021_9f9b,
        0xcda4_3c32_bcdf_1d77,
        0xd213_80b0_0449_b17a,
        0x378e_e767_f116_31ba,
    ],
];

/// `c · x`.
#[cfg(any(
    test,
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
const fn mul(mut c: u8, mut x: u8) -> u8 {
    let mut out = 0;
    while c != 0 {
        if c & 1 == 1 {
            out ^= x;
        }
        c >>= 1;
        x = x << 1 ^ if x & 0x80 == 0 { 0 } else { 0x1d };
    }
    out
}

/// `MATRIX[m][b]`.
const fn matrix(m: usize, b: usize) -> u8 {
    let (mut entries, mut n): (&[u8], usize) = (&MATRIX, m.wrapping_mul(8).wrapping_add(b));
    while let [entry, rest @ ..] = entries {
        if n == 0 {
            return *entry;
        }
        (entries, n) = (rest, n.wrapping_sub(1));
    }
    0
}

#[derive(Clone)]
pub(crate) struct Streebog {
    h: Words,
    /// The bits hashed, and the sum of the blocks: `N` and `EPSILON` (§9).
    n: Words,
    sigma: Words,
    buffer: BlockBuffer<64>,
    output_len: usize,
}

impl Streebog {
    pub(crate) const fn new_512() -> Self {
        Self::new([0; 8], 64)
    }

    pub(crate) const fn new_256() -> Self {
        Self::new([0x0101_0101_0101_0101; 8], 32)
    }

    const fn new(iv: Words, output_len: usize) -> Self {
        Self {
            h: iv,
            n: [0; 8],
            sigma: [0; 8],
            buffer: BlockBuffer::new(),
            output_len,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let tier = StreebogTier::get();
        let (h, n, sigma) = (&mut self.h, &mut self.n, &mut self.sigma);
        self.buffer.update(data, |block| {
            absorb(tier, h, n, sigma, block, 512);
        });
    }

    /// The digest in the first 64 or 32 bytes.
    pub(crate) fn finish(mut self) -> [u8; 64] {
        let tier = StreebogTier::get();
        // Step 3.1: a one bit after the message, then zeros.
        let used = self.buffer.len();
        let mut last = self.buffer.padded();
        if let Some(end) = last.get_mut(used) {
            *end = 1;
        }
        let bits = u64::try_from(used).unwrap_or(0).wrapping_mul(8);
        let (h, n, sigma) = (&mut self.h, &mut self.n, &mut self.sigma);
        absorb(tier, h, n, sigma, &last, bits);
        overwrite(&mut last, [0; 64]);
        g(tier, h, &[0; 8], n);
        g(tier, h, &[0; 8], sigma);

        let mut out = [0; 64];
        // The 256-bit digest is the high half (step 3.6).
        let skip = 64usize.wrapping_sub(self.output_len) >> 3;
        for (chunk, word) in out
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.h.iter().skip(skip))
        {
            *chunk = word.to_le_bytes();
        }
        out
    }
}

impl Drop for Streebog {
    fn drop(&mut self) {
        overwrite(&mut self.h, [0; 8]);
        overwrite(&mut self.sigma, [0; 8]);
    }
}

/// Steps 2.3 to 2.5 (§9).
fn absorb(
    tier: StreebogTier,
    h: &mut Words,
    n: &mut Words,
    sigma: &mut Words,
    block: &[u8; 64],
    bits: u64,
) {
    let mut m = [0; 8];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    g(tier, h, n, &m);
    add(n, &[bits, 0, 0, 0, 0, 0, 0, 0]);
    add(sigma, &m);
    overwrite(&mut m, [0; 8]);
}

/// `a + b mod 2^512`.
fn add(a: &mut Words, b: &Words) {
    let mut carry = false;
    for (a, &b) in a.iter_mut().zip(b) {
        (*a, carry) = a.carrying_add(b, carry);
    }
}

/// `h = g_N(h, m)` (§8).
fn g(tier: StreebogTier, h: &mut Words, n: &Words, m: &Words) {
    match tier {
        StreebogTier::SoftStreebog(_) => soft::g(h, n, m),
        #[cfg(target_feature = "sse2")]
        StreebogTier::StreebogGfni512(t) => x86::g_gfni512(t, h, n, m),
        #[cfg(target_feature = "sse2")]
        StreebogTier::StreebogAvx2(t) => x86::g_avx2(t, h, n, m),
        #[cfg(target_feature = "sse2")]
        StreebogTier::StreebogSsse3(t) => x86::g_ssse3(t, h, n, m),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        StreebogTier::StreebogNeon(t) => aarch64::g(t, h, n, m),
    }
}

#[cfg(test)]
mod tests;
