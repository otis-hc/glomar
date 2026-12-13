//! ARIA on `AArch64` (Arm ARM, A64) on [`super::vector`]'s byte-sliced
//! rounds: sixteen blocks in sixteen Advanced SIMD registers, AESE and AESD
//! with a zero key for the S-boxes (as AESENCLAST and AESDECLAST: the same
//! `SubBytes` and `ShiftRows`), TBL for the byte lookups.

use super::vector::{
    POST2_TABLES, PRE4_TABLES, SHIFT_ROWS2, aes_sboxes, bit_reverse, diffusion, flatten,
    interleave, tail, width, words,
};
use crate::block::Block;
use crate::platform::cpu;
use crate::platform::neon::{load_u8, store_u8};
use core::arch::aarch64::{
    uint8x16_t, vaesdq_u8, vaeseq_u8, vandq_u8, vdupq_n_u8, veorq_u8, vqtbl1q_u8,
    vreinterpretq_u8_u16, vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u16_u8,
    vreinterpretq_u32_u8, vreinterpretq_u64_u8, vshrq_n_u8, vzip1q_u8, vzip1q_u16, vzip1q_u32,
    vzip1q_u64, vzip2q_u8, vzip2q_u16, vzip2q_u32, vzip2q_u64,
};

cpu::kernel! { ArmAesAria =>
    pub(super) fn crypt_aes(keys: &[Block], blocks: &mut [Block]) {
        let (sets, rest) = blocks.as_chunks_mut::<16>();
        neon::crypt(keys, sets);
        tail(keys, rest, |keys, set| neon::crypt(keys, set));
    }
}

/// ZIP1 and ZIP2 (x86's low and high unpacks) on the elements `$to` gives.
macro_rules! unpack {
    ($name:ident, $to:ident, $from:ident, $zip1:ident, $zip2:ident) => {
        #[target_feature(enable = "neon")]
        fn $name(a: uint8x16_t, b: uint8x16_t) -> [uint8x16_t; 2] {
            let (a, b) = ($to(a), $to(b));
            [$from($zip1(a, b)), $from($zip2(a, b))]
        }
    };
}

macro_rules! neon {
    ($feature:literal $(,)?) => {
        type V = uint8x16_t;
        const LANES: usize = 1;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> V {
            load_u8(m)
        }

        #[target_feature(enable = $feature)]
        fn set1(byte: i8) -> V {
            vdupq_n_u8(byte.cast_unsigned())
        }

        #[target_feature(enable = $feature)]
        fn xor(a: V, b: V) -> V {
            veorq_u8(a, b)
        }

        #[target_feature(enable = $feature)]
        fn nibbles(x: V) -> [V; 2] {
            [vandq_u8(x, vdupq_n_u8(0x0f)), vshrq_n_u8::<4>(x)]
        }

        /// TBL: an index of 16 or more gives 0, as PSHUFB's high bit.
        #[target_feature(enable = $feature)]
        fn shuffle(a: V, m: V) -> V {
            vqtbl1q_u8(a, m)
        }

        #[target_feature(enable = $feature)]
        fn load_lanes([block]: &[Block; 1]) -> V {
            load_u8(block)
        }

        #[target_feature(enable = $feature)]
        fn store_lanes(v: V) -> [Block; 1] {
            [store_u8(v)]
        }

        #[target_feature(enable = $feature)]
        fn unpack8(a: V, b: V) -> [V; 2] {
            [vzip1q_u8(a, b), vzip2q_u8(a, b)]
        }

        unpack!(
            unpack16,
            vreinterpretq_u16_u8,
            vreinterpretq_u8_u16,
            vzip1q_u16,
            vzip2q_u16
        );
        unpack!(
            unpack32,
            vreinterpretq_u32_u8,
            vreinterpretq_u8_u32,
            vzip1q_u32,
            vzip2q_u32
        );
        unpack!(
            unpack64,
            vreinterpretq_u64_u8,
            vreinterpretq_u8_u64,
            vzip1q_u64,
            vzip2q_u64
        );
    };
}

width! {
    /// Sixteen blocks per set.
    neon: "aes", 16, neon!(), aes_sboxes!(
        |y| vaeseq_u8(y, vdupq_n_u8(0)),
        |z| vaesdq_u8(z, vdupq_n_u8(0))
    );
}
