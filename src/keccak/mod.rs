//! Keccak-f\[1600\], the SHA-3 / SHAKE permutation (FIPS 202 §3.3, §3.4).
//!
//! The state is 25 lanes, `A[x, y]` at index `x + 5y`. Only XOR, AND, NOT and
//! fixed rotations: constant time by construction. [`parallel`] runs four or
//! eight states at once, in SIMD lanes where the CPU has them (two per
//! register with `AArch64`'s `FEAT_SHA3`), for the
//! independent hashes of ML-KEM, ML-DSA and SLH-DSA.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
pub(crate) mod parallel;
pub(crate) mod sp800_185;
pub(crate) mod sponge;
#[cfg(target_feature = "sse2")]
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

/// Keccak-p\[1600\] rounds on one state, `$state: &mut [u64; 25]`, a pair of
/// round constants for every two rounds, `$round_constants: &[[u64; 2]]`.
/// Each round reads one copy of the state, as rows (`A[x, y]` is `a[y][x]`),
/// and writes the other, and the next round's θ column parities come from
/// χ's output: about 18% fewer cycles than rounds in place on x86-64, whose
/// sixteen registers cannot hold the state. A macro, so that each kernel
/// compiles it with its own target features.
macro_rules! scalar_rounds {
    ($state:expr, $round_constants:expr) => {{
        let state: &mut [u64; 25] = $state;
        let mut a: [[u64; 5]; 5] = state.as_chunks().0.try_into().unwrap_or_default();
        let mut e: [[u64; 5]; 5];
        let mut c = $crate::keccak::parities(&a);
        for &[even, odd] in $round_constants {
            scalar_rounds!(@round a, e, c, even);
            scalar_rounds!(@round e, a, c, odd);
        }
        state
            .iter_mut()
            .zip(a.as_flattened())
            .for_each(|(s, &v)| *s = v);
    }};
    // One round from `$a` into `$e`, given `$a`'s column parities `$c`,
    // which become `$e`'s. Row `y` of `$e` is χ of
    // `B[y, 2x + 3y] = rot(A[x, y] ^ D[x], r[x, y])`: θ, ρ and π in one
    // fixed assignment per lane.
    (@round $a:ident, $e:ident, $c:ident, $rc:expr) => {{
        use $crate::keccak::{chi, lane, parities};
        let [c0, c1, c2, c3, c4] = $c;
        let [d0, d1, d2, d3, d4] = [
            c4 ^ c1.rotate_left(1),
            c0 ^ c2.rotate_left(1),
            c1 ^ c3.rotate_left(1),
            c2 ^ c4.rotate_left(1),
            c3 ^ c0.rotate_left(1),
        ];
        let [
            [a00, a01, a02, a03, a04],
            [a10, a11, a12, a13, a14],
            [a20, a21, a22, a23, a24],
            [a30, a31, a32, a33, a34],
            [a40, a41, a42, a43, a44],
        ] = $a;
        $e = [
            chi([
                lane(a00, d0, 0),
                lane(a11, d1, 44),
                lane(a22, d2, 43),
                lane(a33, d3, 21),
                lane(a44, d4, 14),
            ]),
            chi([
                lane(a03, d3, 28),
                lane(a14, d4, 20),
                lane(a20, d0, 3),
                lane(a31, d1, 45),
                lane(a42, d2, 61),
            ]),
            chi([
                lane(a01, d1, 1),
                lane(a12, d2, 6),
                lane(a23, d3, 25),
                lane(a34, d4, 8),
                lane(a40, d0, 18),
            ]),
            chi([
                lane(a04, d4, 27),
                lane(a10, d0, 36),
                lane(a21, d1, 10),
                lane(a32, d2, 15),
                lane(a43, d3, 56),
            ]),
            chi([
                lane(a02, d2, 62),
                lane(a13, d3, 55),
                lane(a24, d4, 39),
                lane(a30, d0, 41),
                lane(a41, d1, 2),
            ]),
        ];
        if let Some(first) = $e.as_flattened_mut().first_mut() {
            *first ^= $rc;
        }
        $c = parities(&$e);
    }};
}
#[cfg(target_feature = "sse2")]
use scalar_rounds;

/// θ's column parities `C[x]`, of a state as rows.
fn parities([r0, r1, r2, r3, r4]: &[[u64; 5]; 5]) -> [u64; 5] {
    core::array::from_fn(|x| {
        let column = |row: &[u64; 5]| row.get(x).copied().unwrap_or(0);
        column(r0) ^ column(r1) ^ column(r2) ^ column(r3) ^ column(r4)
    })
}

/// θ's `D[x]` added to a lane, then ρ's rotation by `r`.
const fn lane(v: u64, d: u64, r: u32) -> u64 {
    (v ^ d).rotate_left(r)
}

/// χ on one row.
const fn chi([b0, b1, b2, b3, b4]: [u64; 5]) -> [u64; 5] {
    [
        b0 ^ (!b1 & b2),
        b1 ^ (!b2 & b3),
        b2 ^ (!b3 & b4),
        b3 ^ (!b4 & b0),
        b4 ^ (!b0 & b1),
    ]
}

/// Applies Keccak-f\[1600\] (24 rounds) to `state` in place.
pub(crate) fn keccak_f1600(state: &mut [u64; 25]) {
    keccak_f1600_with(KeccakScalarTier::get(), state);
}

pub(crate) fn keccak_f1600_with(tier: KeccakScalarTier, state: &mut [u64; 25]) {
    match tier {
        #[cfg(target_feature = "sse2")]
        KeccakScalarTier::KeccakBmi2(t) => x86::permute_bmi2(t, state),
        KeccakScalarTier::SoftKeccakScalar(_) => {
            scalar_rounds!(state, ROUND_CONSTANTS.as_chunks().0);
        }
    }
}

/// Keccak-p[1600, 12] (RFC 9861 §2.2), `TurboSHAKE`'s permutation: the last
/// 12 rounds of Keccak-f\[1600\]. Portable code only: `TurboSHAKE` serves
/// HPKE's key schedule, not a hot path.
pub(crate) fn keccak_p1600_12(state: &mut [u64; 25]) {
    let last_12 = ROUND_CONSTANTS
        .last_chunk::<12>()
        .map_or(&[][..], |c| c.as_chunks().0);
    scalar_rounds!(state, last_12);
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
        let state: [u64; 25] = core::array::from_fn(|_| rand::random());
        let outputs: std::vec::Vec<[u64; 25]> = KeccakScalarTier::available()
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
