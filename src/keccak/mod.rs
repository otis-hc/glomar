//! Keccak-f[1600], the SHA-3 / SHAKE permutation (FIPS 202 §3.3, §3.4).
//!
//! The state is 25 lanes, `A[x, y]` at index `x + 5y`. Only XOR, AND, NOT and
//! fixed rotations: constant time by construction. [`parallel`] runs four or
//! eight states at once, in SIMD lanes where the CPU has them (two per
//! register with `AArch64`'s `FEAT_SHA3`), for the
//! independent hashes of ML-KEM, ML-DSA and SLH-DSA.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(all(target_arch = "aarch64", miri))]
mod aarch64_miri;
pub(crate) mod parallel;
pub(crate) mod sp800_185;
pub(crate) mod sponge;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::platform::cpu::KeccakScalarTier;

/// FIPS 202 §3.2.5 round constants; a test regenerates them with Algorithm 5.
pub(crate) const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The 24 rounds of Keccak-f[1600] on `$state`, 25 lanes of any width (or,
/// given round constants, the last `n_r` of them: Keccak-p), from the
/// lane operations `$xor(a, b)`, `$andn(a, b) = !a & b`, `$rotl!(a, n)`
/// (rotate each 64-bit lane left by a literal `n`) and `$splat(rc)` (a
/// round constant in every lane). θ is folded into ρ and π, which become one
/// fixed assignment per lane: `B[y, 2x + 3y] = rot(A[x, y] ^ D[x], r[x, y])`.
macro_rules! keccak_rounds {
    ($state:expr, $xor:path, $andn:path, $rotl:ident, $splat:path) => {
        keccak_rounds!(
            $state,
            $crate::keccak::ROUND_CONSTANTS,
            $xor,
            $andn,
            $rotl,
            $splat
        )
    };
    ($state:expr, $round_constants:expr, $xor:path, $andn:path, $rotl:ident, $splat:path) => {{
        let a = $state;
        for rc in $round_constants {
            // θ: column parities C[x], then D[x] = C[x - 1] ^ rot(C[x + 1], 1).
            let c = [
                $xor($xor($xor(a[0], a[5]), $xor(a[10], a[15])), a[20]),
                $xor($xor($xor(a[1], a[6]), $xor(a[11], a[16])), a[21]),
                $xor($xor($xor(a[2], a[7]), $xor(a[12], a[17])), a[22]),
                $xor($xor($xor(a[3], a[8]), $xor(a[13], a[18])), a[23]),
                $xor($xor($xor(a[4], a[9]), $xor(a[14], a[19])), a[24]),
            ];
            let d = [
                $xor(c[4], $rotl!(c[1], 1)),
                $xor(c[0], $rotl!(c[2], 1)),
                $xor(c[1], $rotl!(c[3], 1)),
                $xor(c[2], $rotl!(c[4], 1)),
                $xor(c[3], $rotl!(c[0], 1)),
            ];
            // θ, ρ and π.
            let b = [
                $rotl!($xor(a[0], d[0]), 0),
                $rotl!($xor(a[6], d[1]), 44),
                $rotl!($xor(a[12], d[2]), 43),
                $rotl!($xor(a[18], d[3]), 21),
                $rotl!($xor(a[24], d[4]), 14),
                $rotl!($xor(a[3], d[3]), 28),
                $rotl!($xor(a[9], d[4]), 20),
                $rotl!($xor(a[10], d[0]), 3),
                $rotl!($xor(a[16], d[1]), 45),
                $rotl!($xor(a[22], d[2]), 61),
                $rotl!($xor(a[1], d[1]), 1),
                $rotl!($xor(a[7], d[2]), 6),
                $rotl!($xor(a[13], d[3]), 25),
                $rotl!($xor(a[19], d[4]), 8),
                $rotl!($xor(a[20], d[0]), 18),
                $rotl!($xor(a[4], d[4]), 27),
                $rotl!($xor(a[5], d[0]), 36),
                $rotl!($xor(a[11], d[1]), 10),
                $rotl!($xor(a[17], d[2]), 15),
                $rotl!($xor(a[23], d[3]), 56),
                $rotl!($xor(a[2], d[2]), 62),
                $rotl!($xor(a[8], d[3]), 55),
                $rotl!($xor(a[14], d[4]), 39),
                $rotl!($xor(a[15], d[0]), 41),
                $rotl!($xor(a[21], d[1]), 2),
            ];
            // χ, then ι.
            *a = [
                $xor(b[0], $andn(b[1], b[2])),
                $xor(b[1], $andn(b[2], b[3])),
                $xor(b[2], $andn(b[3], b[4])),
                $xor(b[3], $andn(b[4], b[0])),
                $xor(b[4], $andn(b[0], b[1])),
                $xor(b[5], $andn(b[6], b[7])),
                $xor(b[6], $andn(b[7], b[8])),
                $xor(b[7], $andn(b[8], b[9])),
                $xor(b[8], $andn(b[9], b[5])),
                $xor(b[9], $andn(b[5], b[6])),
                $xor(b[10], $andn(b[11], b[12])),
                $xor(b[11], $andn(b[12], b[13])),
                $xor(b[12], $andn(b[13], b[14])),
                $xor(b[13], $andn(b[14], b[10])),
                $xor(b[14], $andn(b[10], b[11])),
                $xor(b[15], $andn(b[16], b[17])),
                $xor(b[16], $andn(b[17], b[18])),
                $xor(b[17], $andn(b[18], b[19])),
                $xor(b[18], $andn(b[19], b[15])),
                $xor(b[19], $andn(b[15], b[16])),
                $xor(b[20], $andn(b[21], b[22])),
                $xor(b[21], $andn(b[22], b[23])),
                $xor(b[22], $andn(b[23], b[24])),
                $xor(b[23], $andn(b[24], b[20])),
                $xor(b[24], $andn(b[20], b[21])),
            ];
            a[0] = $xor(a[0], $splat(rc));
        }
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use keccak_rounds;

macro_rules! rotl {
    ($x:expr, $n:literal) => {
        $x.rotate_left($n)
    };
}

/// Applies Keccak-f[1600] (24 rounds) to `state` in place.
pub(crate) fn keccak_f1600(state: &mut [u64; 25]) {
    keccak_f1600_with(KeccakScalarTier::get(), state);
}

pub(crate) fn keccak_f1600_with(tier: KeccakScalarTier, state: &mut [u64; 25]) {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        KeccakScalarTier::KeccakBmi1(t) => x86::permute_bmi1(t, state),
        KeccakScalarTier::SoftKeccakScalar(_) => keccak_rounds!(state, xor, andn, rotl, splat),
    }
}

/// Keccak-p[1600, 12] (RFC 9861 §2.2), `TurboSHAKE`'s permutation: the last
/// 12 rounds of Keccak-f[1600]. Portable code only: `TurboSHAKE` serves
/// HPKE's key schedule, not a hot path.
pub(crate) fn keccak_p1600_12(state: &mut [u64; 25]) {
    const LAST_12: [u64; 12] = match ROUND_CONSTANTS.last_chunk() {
        Some(constants) => *constants,
        None => [0; 12],
    };
    keccak_rounds!(state, LAST_12, xor, andn, rotl, splat);
}

const fn xor(a: u64, b: u64) -> u64 {
    a ^ b
}

const fn andn(a: u64, b: u64) -> u64 {
    !a & b
}

const fn splat(rc: u64) -> u64 {
    rc
}

#[cfg(test)]
mod tests {
    /// FIPS 202 Algorithm 5, `rc(t)`: an LFSR over GF(2) with
    /// x^8 + x^6 + x^5 + x^4 + 1.
    fn rc(t: u32) -> u64 {
        let mut r: u16 = 1;
        for _ in 0..t {
            r <<= 1;
            if r & 0x100 != 0 {
                r ^= 0x171;
            }
        }
        u64::from(r & 1)
    }

    /// FIPS 202 Algorithm 6 (ι step): `RC[2^j - 1] = rc(j + 7 i_r)`.
    #[test]
    fn round_constants_match_fips202() {
        for (round, &constant) in (0u32..).zip(super::ROUND_CONSTANTS.iter()) {
            let expected =
                (0..=6u32).fold(0u64, |acc, j| acc | rc(j + 7 * round) << ((1 << j) - 1));
            assert_eq!(constant, expected, "round {round}");
        }
    }

    /// Every one-state tier this build and CPU can run agrees with the
    /// portable one on random states.
    #[test]
    fn scalar_tiers_agree() {
        use super::{KeccakScalarTier, keccak_f1600_with};
        use crate::platform::cpu;
        let state: [u64; 25] = core::array::from_fn(|_| rand::random());
        let mut tiers = std::vec::Vec::new();
        tiers.extend(cpu::SoftKeccakScalar::get().map(KeccakScalarTier::SoftKeccakScalar));
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        tiers.extend(cpu::KeccakBmi1::get().map(KeccakScalarTier::KeccakBmi1));
        let outputs: std::vec::Vec<[u64; 25]> = tiers
            .into_iter()
            .map(|tier| {
                let mut s = state;
                keccak_f1600_with(tier, &mut s);
                s
            })
            .collect();
        assert!(outputs.windows(2).all(|w| w[0] == w[1]));
    }
}
