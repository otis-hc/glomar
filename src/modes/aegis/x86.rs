//! AEGIS on AES-NI: `AESRound` is one AESENC. Built twice: with AVX, the
//! three-operand VEX forms save the copy each two-operand AESENC needs, as
//! every state block is both a round input and the next one's key.

use crate::platform::cpu;
use crate::platform::simd::arch::{__m128i, _mm_aesenc_si128, _mm_and_si128, _mm_xor_si128};
use crate::platform::simd::{load128, store128};

#[target_feature(enable = "aes,sse2")]
fn rounds<const N: usize>(mut x: [__m128i; N], k: [__m128i; N]) -> [__m128i; N] {
    for (x, k) in x.iter_mut().zip(k) {
        *x = _mm_aesenc_si128(*x, k);
    }
    x
}

mod sse {
    use super::{__m128i, _mm_and_si128, _mm_xor_si128, cpu, load128, rounds, store128};

    aegis! {
        #[target_feature(enable = "aes,sse2")]
        lane: __m128i, load: load128, store: store128, xor: _mm_xor_si128, and: _mm_and_si128,
        rounds: rounds,
    }

    cpu::kernel! { AesNi =>
        pub(in super::super) fn run_ni<const K: usize, const D: usize>(
            key: &[u8; K],
            nonce: &[u8; K],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            run::<K, D>(key, nonce, aad, data, direction)
        }
    }
}

mod avx {
    use super::{__m128i, _mm_and_si128, _mm_xor_si128, cpu, load128, rounds, store128};

    aegis! {
        #[target_feature(enable = "aes,avx")]
        lane: __m128i, load: load128, store: store128, xor: _mm_xor_si128, and: _mm_and_si128,
        rounds: rounds,
    }

    cpu::kernel! { AesNiAvx =>
        pub(in super::super) fn run_avx<const K: usize, const D: usize>(
            key: &[u8; K],
            nonce: &[u8; K],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            run::<K, D>(key, nonce, aad, data, direction)
        }
    }
}

pub(super) use avx::run_avx;
pub(super) use sse::run_ni;
