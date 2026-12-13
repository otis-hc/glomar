//! SEED on `AArch64` (Arm ARM, A64) on [`super::vector`]'s rounds: four
//! blocks per set of Advanced SIMD registers, two sets interleaved, AESE
//! with a zero key between TBL lookups for the S-boxes.

use super::MIX;
use super::vector::{
    INV_SHIFT_ROWS, ODD_BYTES, POST0_TABLES, POST1_TABLES, PRE_TABLES, ROTL8, ROTL16, ROTL24,
    aes_sboxes, width,
};
use crate::block::Block;
use crate::platform::cpu;
use crate::platform::neon::{load_u8, store_u8, transpose_u32};
use crate::platform::zeroize::overwrite;
use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vaeseq_u8, vandq_u8, vandq_u32, vbslq_u32, vdupq_n_u8, vdupq_n_u32,
    veorq_u32, vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vrev32q_u8, vshrq_n_u8,
};

cpu::kernel! { ArmAesSeed =>
    pub(super) fn crypt_aes(round_keys: &[u32; 32], blocks: &mut [Block]) {
        let (fours, rest) = blocks.as_chunks_mut::<4>();
        let (pairs, single) = fours.as_chunks_mut::<2>();
        neon::crypt::<2>(round_keys, pairs);
        neon::crypt::<1>(round_keys, single.as_chunks_mut::<1>().0);
        if !rest.is_empty() {
            let mut four = [[[[0; 16]; 4]]];
            let [[padded]] = &mut four;
            padded.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
            neon::crypt::<1>(round_keys, &mut four);
            let [[padded]] = &four;
            rest.iter_mut().zip(padded).for_each(|(d, s)| *d = *s);
            overwrite(&mut four, [[[[0; 16]; 4]]]);
        }
    }
}

macro_rules! neon {
    ($feature:literal $(,)?) => {
        type V = uint32x4_t;

        #[target_feature(enable = $feature)]
        fn mask(m: &[u8; 16]) -> V {
            vreinterpretq_u32_u8(load_u8(m))
        }

        #[target_feature(enable = $feature)]
        fn set1(word: u32) -> V {
            vdupq_n_u32(word)
        }

        #[target_feature(enable = $feature)]
        fn xor(a: V, b: V) -> V {
            veorq_u32(a, b)
        }

        #[target_feature(enable = $feature)]
        fn and(a: V, b: V) -> V {
            vandq_u32(a, b)
        }

        #[target_feature(enable = $feature)]
        fn add(a: V, b: V) -> V {
            vaddq_u32(a, b)
        }

        #[target_feature(enable = $feature)]
        fn nibbles(x: V) -> [V; 2] {
            let x = vreinterpretq_u8_u32(x);
            [vandq_u8(x, vdupq_n_u8(0x0f)), vshrq_n_u8::<4>(x)].map(|v| vreinterpretq_u32_u8(v))
        }

        /// TBL: an index of 16 or more gives 0, as PSHUFB's high bit.
        #[target_feature(enable = $feature)]
        fn shuffle(a: V, m: V) -> V {
            vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(a), vreinterpretq_u8_u32(m)))
        }

        #[target_feature(enable = $feature)]
        fn select(m: V, a: V, b: V) -> V {
            vbslq_u32(m, a, b)
        }

        /// Big-endian words of each block, transposed.
        #[target_feature(enable = $feature)]
        fn load(blocks: &[Block; 4]) -> [V; 4] {
            transpose_u32(
                blocks
                    .each_ref()
                    .map(|b| vreinterpretq_u32_u8(vrev32q_u8(load_u8(b)))),
            )
        }

        #[target_feature(enable = $feature)]
        fn store(x: [V; 4]) -> [Block; 4] {
            transpose_u32(x).map(|v| store_u8(vrev32q_u8(vreinterpretq_u8_u32(v))))
        }
    };
}

width! {
    /// Four blocks per set.
    neon: "aes", 4, neon!(), aes_sboxes!(|y| {
        vreinterpretq_u32_u8(vaeseq_u8(vreinterpretq_u8_u32(y), vdupq_n_u8(0)))
    });
}
