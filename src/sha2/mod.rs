//! SHA-2, transcribed from FIPS 180-4. Only add, rotate, shift and logic ops:
//! constant time by construction. SHA-224/256 use SHA-NI or the Armv8
//! SHA-256 instructions, and SHA-384/512 Arm's `FEAT_SHA512`, where
//! available; x86 without them schedules with AVX2 or SSSE3
//! (see [`crate::platform::cpu`]).

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(target_feature = "sse2")]
mod avx2;
pub(crate) mod lanes;
#[cfg(target_feature = "sse2")]
mod lanes_x86;
#[cfg(target_feature = "sse2")]
mod ssse3;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::platform::buffer::BlockBuffer;
use crate::platform::cpu::{Sha256Tier, Sha512Tier};
use crate::platform::zeroize::overwrite;

/// FIPS 180-4 §4.2.2.
pub(crate) const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// FIPS 180-4 §4.2.3.
pub(crate) const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Initial hash values, FIPS 180-4 §5.3.
pub(crate) const SHA224_IV: [u32; 8] = [
    0xc105_9ed8,
    0x367c_d507,
    0x3070_dd17,
    0xf70e_5939,
    0xffc0_0b31,
    0x6858_1511,
    0x64f9_8fa7,
    0xbefa_4fa4,
];
pub(crate) const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
pub(crate) const SHA384_IV: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];
pub(crate) const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];
pub(crate) const SHA512_224_IV: [u64; 8] = [
    0x8c3d_37c8_1954_4da2,
    0x73e1_9966_89dc_d4d6,
    0x1dfa_b7ae_32ff_9c82,
    0x679d_d514_582f_9fcf,
    0x0f6d_2b69_7bd4_4da8,
    0x77e3_6f73_04c4_8942,
    0x3f9d_85a8_6a1d_36c8,
    0x1112_e6ad_91d6_92a1,
];
pub(crate) const SHA512_256_IV: [u64; 8] = [
    0x2231_2194_fc2b_f72c,
    0x9f55_5fa3_c84c_64c2,
    0x2393_b86b_6f53_b151,
    0x9638_7719_5940_eabd,
    0x9628_3ee2_a88e_ffe3,
    0xbe5e_1e25_5386_3992,
    0x2b01_99fc_2c85_b8aa,
    0x0eb7_2ddc_81c5_2ca2,
];

/// The SHA-224 / SHA-256 engine (32-bit words, 64-byte blocks). Wiped on
/// drop (best effort): the state of a keyed hash is secret.
#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Sha256 {
    pub(crate) const fn new(iv: [u32; 8]) -> Self {
        Self {
            state: iv,
            buffer: BlockBuffer::new(),
            total: 0,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total = self
            .total
            .wrapping_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let (state, tier) = (&mut self.state, Sha256Tier::get());
        self.buffer
            .update_runs(data, |blocks| sha256_with(tier, state, blocks));
    }

    /// The full 32-byte state; SHA-224 keeps the first 28 bytes.
    pub(crate) fn finish(mut self) -> [u8; 32] {
        // §5.1.1: the 64-bit length.
        let (mut tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_be_bytes());
        let tail_blocks = tail.get(..blocks).unwrap_or_default();
        sha256_with(Sha256Tier::get(), &mut self.state, tail_blocks);
        overwrite(&mut tail, [[0; 64]; 2]);

        let mut out = [0; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

/// The SHA-384 / SHA-512 / SHA-512/t engine (64-bit words, 128-byte
/// blocks). Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Sha512 {
    state: [u64; 8],
    buffer: BlockBuffer<128>,
    /// Bytes, not the §5.1.2 128-bit bit count: a `u128` would align the
    /// struct to 16 and pad `digest::State`.
    total: u64,
}

impl Sha512 {
    pub(crate) const fn new(iv: [u64; 8]) -> Self {
        Self {
            state: iv,
            buffer: BlockBuffer::new(),
            total: 0,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total = self
            .total
            .wrapping_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let (state, tier) = (&mut self.state, Sha512Tier::get());
        self.buffer
            .update_runs(data, |blocks| sha512_with(tier, state, blocks));
    }

    /// The full 64-byte state; the truncated variants keep a prefix.
    pub(crate) fn finish(mut self) -> [u8; 64] {
        // §5.1.2: the 128-bit length.
        let bit_len = u128::from(self.total).wrapping_mul(8);
        let (mut tail, blocks) = self.buffer.md_tail(&bit_len.to_be_bytes());
        let tail_blocks = tail.get(..blocks).unwrap_or_default();
        sha512_with(Sha512Tier::get(), &mut self.state, tail_blocks);
        overwrite(&mut tail, [[0; 128]; 2]);

        let mut out = [0; 64];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 8]);
    }
}

impl Drop for Sha512 {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 8]);
    }
}

/// SHA-512 of the concatenation of `parts`.
pub(crate) fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hash = Sha512::new(SHA512_IV);
    for part in parts {
        hash.update(part);
    }
    hash.finish()
}

/// FIPS 180-4 §4.1.2: Σ0, Σ1, σ0 and σ1 on 32-bit words.
mod sigma256 {
    pub(super) const fn big0(x: u32) -> u32 {
        x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
    }
    pub(super) const fn big1(x: u32) -> u32 {
        x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
    }
    pub(super) const fn small0(x: u32) -> u32 {
        x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
    }
    pub(super) const fn small1(x: u32) -> u32 {
        x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
    }
}

/// FIPS 180-4 §4.1.3: Σ0, Σ1, σ0 and σ1 on 64-bit words.
mod sigma512 {
    pub(super) const fn big0(x: u64) -> u64 {
        x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
    }
    pub(super) const fn big1(x: u64) -> u64 {
        x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
    }
    pub(super) const fn small0(x: u64) -> u64 {
        x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
    }
    pub(super) const fn small1(x: u64) -> u64 {
        x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
    }
}

/// One round of FIPS 180-4 §6.2.2 / §6.4.2 step 3 on the working variables
/// `$v[$a]`..`$v[$h]`, with `$wk = K_t + W_t`. The new `a` lands in `$v[$h]`
/// and the new `e` in `$v[$d]`, so callers rotate the indices instead of
/// moving values. `Ch` is added as its two disjoint halves, and
/// `Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c))` shares `b ^ c` with the previous
/// round's `a ^ b`.
macro_rules! round {
    ($sigma:ident, $v:ident, $wk:expr; $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $f:literal, $g:literal, $h:literal) => {{
        let t1 = $v[$h]
            .wrapping_add($sigma::big1($v[$e]))
            .wrapping_add($v[$e] & $v[$f])
            .wrapping_add(!$v[$e] & $v[$g])
            .wrapping_add($wk);
        $v[$d] = $v[$d].wrapping_add(t1);
        $v[$h] = t1
            .wrapping_add($sigma::big0($v[$a]))
            .wrapping_add($v[$b] ^ (($v[$a] ^ $v[$b]) & ($v[$b] ^ $v[$c])));
    }};
}
#[cfg(target_feature = "sse2")]
use round;

/// `$step!(args.., i; a, b, c, d, e, f, g, h)` for rounds `i` in `0..16`,
/// with the working-variable indices for [`round`] rotated one place per
/// round.
macro_rules! rounds16 {
    ($step:ident $(, $arg:tt)*) => {
        $step!($($arg,)* 0; 0, 1, 2, 3, 4, 5, 6, 7);
        $step!($($arg,)* 1; 7, 0, 1, 2, 3, 4, 5, 6);
        $step!($($arg,)* 2; 6, 7, 0, 1, 2, 3, 4, 5);
        $step!($($arg,)* 3; 5, 6, 7, 0, 1, 2, 3, 4);
        $step!($($arg,)* 4; 4, 5, 6, 7, 0, 1, 2, 3);
        $step!($($arg,)* 5; 3, 4, 5, 6, 7, 0, 1, 2);
        $step!($($arg,)* 6; 2, 3, 4, 5, 6, 7, 0, 1);
        $step!($($arg,)* 7; 1, 2, 3, 4, 5, 6, 7, 0);
        $step!($($arg,)* 8; 0, 1, 2, 3, 4, 5, 6, 7);
        $step!($($arg,)* 9; 7, 0, 1, 2, 3, 4, 5, 6);
        $step!($($arg,)* 10; 6, 7, 0, 1, 2, 3, 4, 5);
        $step!($($arg,)* 11; 5, 6, 7, 0, 1, 2, 3, 4);
        $step!($($arg,)* 12; 4, 5, 6, 7, 0, 1, 2, 3);
        $step!($($arg,)* 13; 3, 4, 5, 6, 7, 0, 1, 2);
        $step!($($arg,)* 14; 2, 3, 4, 5, 6, 7, 0, 1);
        $step!($($arg,)* 15; 1, 2, 3, 4, 5, 6, 7, 0);
    };
}
#[cfg(target_feature = "sse2")]
use rounds16;

/// Round `$i` of a chunk on the working variables `$v`, from a `Chunk256` or
/// `Chunk512`; expanded in place, so `$v` stays in registers across chunks.
#[cfg(target_feature = "sse2")]
macro_rules! step256 {
    ($v:ident, $wk:ident, $i:literal; $($x:literal),+) => {
        round!(sigma256, $v, $wk[$i >> 2][$i & 3]; $($x),+)
    };
}
#[cfg(target_feature = "sse2")]
macro_rules! step512 {
    ($v:ident, $wk:ident, $i:literal; $($x:literal),+) => {
        round!(sigma512, $v, $wk[$i >> 1][$i & 1]; $($x),+)
    };
}

/// As `step256` and `step512`, also advancing the schedule `$x` one group
/// per group of rounds while `$more`.
#[cfg(target_feature = "sse2")]
macro_rules! step256_scheduling {
    ($v:ident, $wk:ident, $x:ident, $more:ident, $i:literal; $($idx:literal),+) => {
        step256!($v, $wk, $i; $($idx),+);
        if $i & 3 == 3 && $more {
            $x = next_group256($x);
        }
    };
}
#[cfg(target_feature = "sse2")]
macro_rules! step512_scheduling {
    ($v:ident, $wk:ident, $x:ident, $more:ident, $i:literal; $($idx:literal),+) => {
        step512!($v, $wk, $i; $($idx),+);
        if $i & 1 == 1 && $more {
            $x = next_group512($x);
        }
    };
}
#[cfg(target_feature = "sse2")]
use {step256, step256_scheduling, step512, step512_scheduling};

/// The SHA-256 compression function over `blocks`, for a caller that pads
/// the message itself (`tls_cbc`'s constant-time MAC).
pub(crate) fn compress256_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    sha256_with(Sha256Tier::get(), state, blocks);
}

/// The SHA-512 compression function over `blocks`, as
/// [`compress256_blocks`] (`tls_cbc`'s SHA-384 MAC).
pub(crate) fn compress512_blocks(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    sha512_with(Sha512Tier::get(), state, blocks);
}

/// FIPS 180-4 §6.2.2, sixteen rounds at a time. `w` is the schedule window:
/// once round `16j + i` has used `W_t` in `w[i]`, it becomes `W_{t+16}`.
fn sha256_with(tier: Sha256Tier, state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    match tier {
        Sha256Tier::SoftSha256(_) => blocks.iter().for_each(|block| compress256(state, block)),
        #[cfg(target_feature = "sse2")]
        Sha256Tier::ShaNi(t) => x86::sha256(t, state, blocks),
        #[cfg(target_feature = "sse2")]
        Sha256Tier::Sha256Avx2(t) => avx2::sha256(t, state, blocks),
        #[cfg(target_feature = "sse2")]
        Sha256Tier::Sha256Ssse3(t) => ssse3::sha256(t, state, blocks),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        Sha256Tier::ArmSha256(t) => aarch64::sha256(t, state, blocks),
    }
}

fn sha512_with(tier: Sha512Tier, state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    match tier {
        Sha512Tier::SoftSha512(_) => blocks.iter().for_each(|block| compress512(state, block)),
        #[cfg(target_feature = "sse2")]
        Sha512Tier::Sha512Avx2(t) => avx2::sha512(t, state, blocks),
        #[cfg(target_feature = "sse2")]
        Sha512Tier::Sha512Ssse3(t) => ssse3::sha512(t, state, blocks),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        Sha512Tier::ArmSha512(t) => aarch64::sha512(t, state, blocks),
    }
}

fn compress256(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let mut v = *state;
    for (chunk, k) in (0..).zip(K256.as_chunks::<16>().0) {
        macro_rules! step {
            ($i:literal; $($x:literal),+) => {
                round!(sigma256, v, k[$i].wrapping_add(w[$i]); $($x),+);
                if chunk < 3 {
                    w[$i] = sigma256::small1(w[($i + 14) & 15])
                        .wrapping_add(w[($i + 9) & 15])
                        .wrapping_add(sigma256::small0(w[($i + 1) & 15]))
                        .wrapping_add(w[$i]);
                }
            };
        }
        rounds16!(step);
    }
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

/// FIPS 180-4 §6.4.2, structured like `compress256`.
fn compress512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 16];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*bytes);
    }
    let mut v = *state;
    for (chunk, k) in (0..).zip(K512.as_chunks::<16>().0) {
        macro_rules! step {
            ($i:literal; $($x:literal),+) => {
                round!(sigma512, v, k[$i].wrapping_add(w[$i]); $($x),+);
                if chunk < 4 {
                    w[$i] = sigma512::small1(w[($i + 14) & 15])
                        .wrapping_add(w[($i + 9) & 15])
                        .wrapping_add(sigma512::small0(w[($i + 1) & 15]))
                        .wrapping_add(w[$i]);
                }
            };
        }
        rounds16!(step);
    }
    for (word, add) in state.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
}

// Only the hardware tiers are tested here.
#[cfg(all(
    test,
    any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )
))]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Every tier this build and CPU can run, against the portable
    /// compression, on three random blocks.
    #[test]
    fn tiers_agree() {
        let blocks: Vec<[u8; 64]> = (0..3).map(|_| rand::random()).collect();
        let mut software = SHA256_IV;
        for block in &blocks {
            compress256(&mut software, block);
        }
        for tier in Sha256Tier::available() {
            let mut state = SHA256_IV;
            sha256_with(tier, &mut state, &blocks);
            assert_eq!(state, software);
        }

        let blocks: Vec<[u8; 128]> = (0..3).map(|_| rand::random()).collect();
        let mut software = SHA512_IV;
        for block in &blocks {
            compress512(&mut software, block);
        }
        for tier in Sha512Tier::available() {
            let mut state = SHA512_IV;
            sha512_with(tier, &mut state, &blocks);
            assert_eq!(state, software);
        }
    }
}
