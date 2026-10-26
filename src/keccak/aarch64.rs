//! Keccak-f[1600] on two states, one per 64-bit element of 128-bit
//! registers, with `FEAT_SHA3` (Arm ARM, A64): EOR3 for θ's column
//! parities, RAX1 for `D[x] = C[x - 1] ^ rot(C[x + 1], 1)`, XAR for θ and ρ
//! together (`rot(A ^ D, r)`, a right rotation by `64 - r`) and BCAX for χ.

#[cfg(miri)]
use super::aarch64_miri::{vbcaxq_u64, veor3q_u64, vrax1q_u64, vxarq_u64};
use crate::platform::cpu;
use crate::platform::neon::{load_u64, store_u64};
use crate::platform::zeroize::overwrite;
use core::arch::aarch64::{uint64x2_t, vdupq_n_u64, veorq_u64};
#[cfg(not(miri))]
use core::arch::aarch64::{vbcaxq_u64, veor3q_u64, vrax1q_u64, vxarq_u64};

pub(super) fn permute_sha3<const N: usize>(_: cpu::KeccakSha3, lanes: &mut [[u64; N]; 25]) {
    #[allow(unsafe_code, reason = "calls a SHA-3 extension function")]
    // SAFETY: the token proves `FEAT_SHA3` (the `sha3` feature) is available.
    unsafe {
        permute2(lanes);
    }
}

/// Each pair of states of `lanes`.
#[target_feature(enable = "sha3")]
fn permute2<const N: usize>(lanes: &mut [[u64; N]; 25]) {
    for pair in 0..N >> 1 {
        let mut a = [vdupq_n_u64(0); 25];
        for (a, row) in a.iter_mut().zip(lanes.iter()) {
            *a = load_u64(row.as_chunks::<2>().0.get(pair).unwrap_or(&[0; 2]));
        }
        rounds(&mut a);
        for (a, row) in a.iter().zip(lanes.iter_mut()) {
            if let Some(chunk) = row.as_chunks_mut::<2>().0.get_mut(pair) {
                *chunk = store_u64(*a);
            }
        }
        overwrite(&mut a, [vdupq_n_u64(0); 25]);
    }
}

/// `rot(a ^ d, r)` as XAR's right rotation.
macro_rules! xar {
    ($a:expr, $d:expr, 0) => {
        veorq_u64($a, $d)
    };
    ($a:expr, $d:expr, $r:literal) => {
        vxarq_u64::<{ 64 - $r }>($a, $d)
    };
}

/// The 24 rounds, laid out as [`super::keccak_rounds`].
#[target_feature(enable = "sha3")]
fn rounds(a: &mut [uint64x2_t; 25]) {
    for rc in super::ROUND_CONSTANTS {
        let c = [
            veor3q_u64(veor3q_u64(a[0], a[5], a[10]), a[15], a[20]),
            veor3q_u64(veor3q_u64(a[1], a[6], a[11]), a[16], a[21]),
            veor3q_u64(veor3q_u64(a[2], a[7], a[12]), a[17], a[22]),
            veor3q_u64(veor3q_u64(a[3], a[8], a[13]), a[18], a[23]),
            veor3q_u64(veor3q_u64(a[4], a[9], a[14]), a[19], a[24]),
        ];
        let d = [
            vrax1q_u64(c[4], c[1]),
            vrax1q_u64(c[0], c[2]),
            vrax1q_u64(c[1], c[3]),
            vrax1q_u64(c[2], c[4]),
            vrax1q_u64(c[3], c[0]),
        ];
        let b = [
            xar!(a[0], d[0], 0),
            xar!(a[6], d[1], 44),
            xar!(a[12], d[2], 43),
            xar!(a[18], d[3], 21),
            xar!(a[24], d[4], 14),
            xar!(a[3], d[3], 28),
            xar!(a[9], d[4], 20),
            xar!(a[10], d[0], 3),
            xar!(a[16], d[1], 45),
            xar!(a[22], d[2], 61),
            xar!(a[1], d[1], 1),
            xar!(a[7], d[2], 6),
            xar!(a[13], d[3], 25),
            xar!(a[19], d[4], 8),
            xar!(a[20], d[0], 18),
            xar!(a[4], d[4], 27),
            xar!(a[5], d[0], 36),
            xar!(a[11], d[1], 10),
            xar!(a[17], d[2], 15),
            xar!(a[23], d[3], 56),
            xar!(a[2], d[2], 62),
            xar!(a[8], d[3], 55),
            xar!(a[14], d[4], 39),
            xar!(a[15], d[0], 41),
            xar!(a[21], d[1], 2),
        ];
        // χ: `B[x] ^ (!B[x + 1] & B[x + 2])` is BCAX(B[x], B[x + 2], B[x + 1]).
        *a = [
            vbcaxq_u64(b[0], b[2], b[1]),
            vbcaxq_u64(b[1], b[3], b[2]),
            vbcaxq_u64(b[2], b[4], b[3]),
            vbcaxq_u64(b[3], b[0], b[4]),
            vbcaxq_u64(b[4], b[1], b[0]),
            vbcaxq_u64(b[5], b[7], b[6]),
            vbcaxq_u64(b[6], b[8], b[7]),
            vbcaxq_u64(b[7], b[9], b[8]),
            vbcaxq_u64(b[8], b[5], b[9]),
            vbcaxq_u64(b[9], b[6], b[5]),
            vbcaxq_u64(b[10], b[12], b[11]),
            vbcaxq_u64(b[11], b[13], b[12]),
            vbcaxq_u64(b[12], b[14], b[13]),
            vbcaxq_u64(b[13], b[10], b[14]),
            vbcaxq_u64(b[14], b[11], b[10]),
            vbcaxq_u64(b[15], b[17], b[16]),
            vbcaxq_u64(b[16], b[18], b[17]),
            vbcaxq_u64(b[17], b[19], b[18]),
            vbcaxq_u64(b[18], b[15], b[19]),
            vbcaxq_u64(b[19], b[16], b[15]),
            vbcaxq_u64(b[20], b[22], b[21]),
            vbcaxq_u64(b[21], b[23], b[22]),
            vbcaxq_u64(b[22], b[24], b[23]),
            vbcaxq_u64(b[23], b[20], b[24]),
            vbcaxq_u64(b[24], b[21], b[20]),
        ];
        a[0] = veorq_u64(a[0], vdupq_n_u64(rc));
    }
}
