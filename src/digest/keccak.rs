//! Keccak-f[1600], the SHA-3 / SHAKE permutation (FIPS 202 §3.3, §3.4).
//!
//! The state is 25 lanes, `A[x, y]` at index `x + 5y`. Only XOR, AND, NOT and
//! fixed rotations: constant time by construction.

/// FIPS 202 §3.2.5 round constants; a test regenerates them with Algorithm 5.
const ROUND_CONSTANTS: [u64; 24] = [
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

/// ρ and π as one walk from lane (1, 0): each step moves the current lane to
/// `PI[i]`, rotated by `RHO[i]` (FIPS 202 Algorithms 2 and 3).
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Applies Keccak-f[1600] (24 rounds) to `state` in place.
pub(super) fn keccak_f1600(state: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        // θ: column parities, then C[x - 1] ^ rot(C[x + 1], 1) into column x.
        let mut c = [0u64; 5];
        for row in state.as_chunks::<5>().0 {
            for (parity, lane) in c.iter_mut().zip(row) {
                *parity ^= lane;
            }
        }
        let d = [
            c[4] ^ c[1].rotate_left(1),
            c[0] ^ c[2].rotate_left(1),
            c[1] ^ c[3].rotate_left(1),
            c[2] ^ c[4].rotate_left(1),
            c[3] ^ c[0].rotate_left(1),
        ];
        for row in state.as_chunks_mut::<5>().0 {
            for (lane, d) in row.iter_mut().zip(d) {
                *lane ^= d;
            }
        }

        // ρ and π.
        let mut current = state[1];
        for (&to, &rotation) in PI.iter().zip(&RHO) {
            if let Some(lane) = state.get_mut(to) {
                let next = *lane;
                *lane = current.rotate_left(rotation);
                current = next;
            }
        }

        // χ: A[x] ^= !A[x + 1] & A[x + 2] within each row.
        for row in state.as_chunks_mut::<5>().0 {
            let [a0, a1, a2, a3, a4] = *row;
            *row = [
                a0 ^ (!a1 & a2),
                a1 ^ (!a2 & a3),
                a2 ^ (!a3 & a4),
                a3 ^ (!a4 & a0),
                a4 ^ (!a0 & a1),
            ];
        }

        // ι.
        state[0] ^= rc;
    }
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
}
