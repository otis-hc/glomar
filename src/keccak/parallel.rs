//! `N` Keccak sponges in lockstep (`N` is 4 or 8), over inputs and outputs
//! of equal lengths: the shape of ML-KEM's matrix sampling, ML-DSA's and
//! SLH-DSA's independent hashes. Each lane of a SIMD register holds one
//! state, so the states are kept lane-major; the strided copies between
//! states and lanes go through [`opaque`] to stay scalar (no gathers).

#[cfg(target_arch = "aarch64")]
use super::aarch64;
use super::keccak_f1600;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::x86;
use crate::platform::cpu::KeccakTier;
use crate::platform::ct::opaque;
use crate::platform::zeroize::overwrite;

/// `lanes[i][j]` is lane `i` of state `j`.
pub(crate) type Lanes<const N: usize> = [[u64; N]; 25];

/// Applies Keccak-f[1600] to each of the `N` states.
pub(crate) fn permute<const N: usize>(lanes: &mut Lanes<N>) {
    permute_with(KeccakTier::get(), lanes);
}

pub(crate) fn permute_with<const N: usize>(tier: KeccakTier, lanes: &mut Lanes<N>) {
    const { assert!(N == 4 || N == 8) };
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        KeccakTier::KeccakAvx512(t) => x86::permute_avx512(t, lanes),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        KeccakTier::KeccakAvx2(t) => x86::permute_avx2(t, lanes),
        #[cfg(target_arch = "aarch64")]
        KeccakTier::KeccakSha3(t) => aarch64::permute_sha3(t, lanes),
        KeccakTier::SoftKeccak(_) => {
            let mut state = [0; 25];
            for j in 0..N {
                for (s, row) in state.iter_mut().zip(lanes.iter()) {
                    *s = opaque(row.get(j).copied().unwrap_or(0));
                }
                keccak_f1600(&mut state);
                for (s, row) in state.iter().zip(lanes.iter_mut()) {
                    if let Some(lane) = row.get_mut(j) {
                        *lane = opaque(*s);
                    }
                }
            }
            overwrite(&mut state, [0; 25]);
        }
    }
}

/// `N` sponges absorbing; `RATE` is in bytes. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Sponge<const N: usize, const RATE: usize> {
    lanes: Lanes<N>,
    buffer: [[u8; RATE]; N],
    /// Bytes buffered in each state, always `< RATE`.
    len: usize,
}

impl<const N: usize, const RATE: usize> Sponge<N, RATE> {
    pub(crate) const fn new() -> Self {
        Self {
            lanes: [[0; N]; 25],
            buffer: [[0; RATE]; N],
            len: 0,
        }
    }

    /// Appends `inputs[j]` to sponge `j`. `false`, absorbing nothing, unless
    /// all inputs have the same length.
    pub(crate) fn update(&mut self, inputs: [&[u8]; N]) -> bool {
        let Some(total) = equal_len(inputs.iter().map(|i| i.len())) else {
            return false;
        };
        let mut done = 0;
        while done < total {
            let take = RATE.wrapping_sub(self.len).min(total.wrapping_sub(done));
            for (buffer, input) in self.buffer.iter_mut().zip(&inputs) {
                let dst = buffer.get_mut(self.len..).unwrap_or_default();
                let src = input.get(done..).unwrap_or_default();
                dst.iter_mut()
                    .zip(src)
                    .take(take)
                    .for_each(|(d, s)| *d = *s);
            }
            self.len = self.len.wrapping_add(take);
            done = done.wrapping_add(take);
            if self.len == RATE {
                self.absorb();
                self.len = 0;
            }
        }
        true
    }

    /// Pads each sponge with `suffix` and pad10*1 (FIPS 202 §5.1) and
    /// switches to squeezing.
    pub(crate) fn finish(mut self, suffix: u8) -> Squeeze<N, RATE> {
        let len = self.len;
        for buffer in &mut self.buffer {
            buffer.iter_mut().skip(len).for_each(|b| *b = 0);
            if let Some(byte) = buffer.get_mut(len) {
                *byte ^= suffix;
            }
            if let Some(byte) = buffer.last_mut() {
                *byte ^= 0x80;
            }
        }
        self.absorb();
        Squeeze::new(self.lanes)
    }

    fn absorb(&mut self) {
        for (j, buffer) in self.buffer.iter().enumerate() {
            for (row, bytes) in self.lanes.iter_mut().zip(buffer.as_chunks::<8>().0) {
                if let Some(lane) = row.get_mut(j) {
                    *lane = opaque(*lane ^ u64::from_le_bytes(*bytes));
                }
            }
        }
        permute(&mut self.lanes);
    }
}

impl<const N: usize, const RATE: usize> Drop for Sponge<N, RATE> {
    fn drop(&mut self) {
        overwrite(&mut self.lanes, [[0; N]; 25]);
        overwrite(&mut self.buffer, [[0; RATE]; N]);
    }
}

/// `N` sponges squeezing. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Squeeze<const N: usize, const RATE: usize> {
    lanes: Lanes<N>,
    block: [[u8; RATE]; N],
    used: usize,
}

impl<const N: usize, const RATE: usize> Squeeze<N, RATE> {
    fn new(lanes: Lanes<N>) -> Self {
        let mut squeeze = Self {
            lanes,
            block: [[0; RATE]; N],
            used: 0,
        };
        squeeze.extract();
        squeeze
    }

    fn extract(&mut self) {
        for (j, block) in self.block.iter_mut().enumerate() {
            for (bytes, row) in block.as_chunks_mut::<8>().0.iter_mut().zip(&self.lanes) {
                *bytes = opaque(row.get(j).copied().unwrap_or(0)).to_le_bytes();
            }
        }
        self.used = 0;
    }

    /// The next whole block of each sponge, in place, for callers that take
    /// nothing else from [`Self::squeeze`].
    pub(crate) fn next_blocks(&mut self) -> &[[u8; RATE]; N] {
        if self.used == RATE {
            permute(&mut self.lanes);
            self.extract();
        }
        self.used = RATE;
        &self.block
    }

    /// Fills `outputs[j]` from sponge `j`. `false`, writing nothing, unless
    /// all outputs have the same length.
    pub(crate) fn squeeze(&mut self, mut outputs: [&mut [u8]; N]) -> bool {
        let Some(total) = equal_len(outputs.iter().map(|o| o.len())) else {
            return false;
        };
        let mut done = 0;
        while done < total {
            if self.used == RATE {
                permute(&mut self.lanes);
                self.extract();
            }
            let take = RATE.wrapping_sub(self.used).min(total.wrapping_sub(done));
            for (output, block) in outputs.iter_mut().zip(&self.block) {
                let dst = output.get_mut(done..).unwrap_or_default();
                let src = block.get(self.used..).unwrap_or_default();
                dst.iter_mut()
                    .zip(src)
                    .take(take)
                    .for_each(|(d, s)| *d = *s);
            }
            self.used = self.used.wrapping_add(take);
            done = done.wrapping_add(take);
        }
        true
    }
}

impl<const N: usize, const RATE: usize> Drop for Squeeze<N, RATE> {
    fn drop(&mut self) {
        overwrite(&mut self.lanes, [[0; N]; 25]);
        overwrite(&mut self.block, [[0; RATE]; N]);
    }
}

/// The common length, if all are equal.
fn equal_len(mut lens: impl Iterator<Item = usize>) -> Option<usize> {
    let first = lens.next()?;
    lens.all(|len| len == first).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cpu;

    /// Every tier this build and CPU can run, on four and eight random
    /// states, agrees with the single-state permutation.
    #[test]
    fn tiers_match_single() {
        fn check<const N: usize>(tier: KeccakTier) {
            let mut lanes: Lanes<N> =
                core::array::from_fn(|_| core::array::from_fn(|_| rand::random()));
            let mut expected: [[u64; 25]; N] =
                core::array::from_fn(|j| core::array::from_fn(|i| lanes[i][j]));
            expected.iter_mut().for_each(keccak_f1600);
            permute_with(tier, &mut lanes);
            for (j, expected) in expected.iter().enumerate() {
                let state: [u64; 25] = core::array::from_fn(|i| lanes[i][j]);
                assert_eq!(&state, expected, "state {j} of {N}");
            }
        }
        let mut tiers = std::vec::Vec::new();
        tiers.extend(cpu::SoftKeccak::get().map(KeccakTier::SoftKeccak));
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            tiers.extend(cpu::KeccakAvx2::get().map(KeccakTier::KeccakAvx2));
            tiers.extend(cpu::KeccakAvx512::get().map(KeccakTier::KeccakAvx512));
        }
        #[cfg(target_arch = "aarch64")]
        tiers.extend(cpu::KeccakSha3::get().map(KeccakTier::KeccakSha3));
        for tier in tiers {
            check::<4>(tier);
            check::<8>(tier);
        }
    }
}
