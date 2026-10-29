//! Several SHAKE computations in lockstep, in SIMD lanes where the CPU has
//! them: four states in AVX2 registers, eight in AVX-512 ones.
//!
//! Each call takes one input (or output) per computation, all of the same
//! length, which is what ML-KEM, ML-DSA and SLH-DSA need. The outputs are
//! exactly those of [`super::XofContext`] run `N` times. Neither `ring` nor
//! `aws-lc-rs` has this.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::digest::{ParallelXofContext, SHAKE128};
//!
//! let mut xof = ParallelXofContext::<4>::new(&SHAKE128);
//! xof.update([b"seed0", b"seed1", b"seed2", b"seed3"])?;
//! let mut reader = xof.finish();
//! let mut out = [[0u8; 168]; 4];
//! let [a, b, c, d] = &mut out;
//! reader.squeeze([a, b, c, d])?;
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

use super::XofAlgorithm;
use super::xof::Rate;
use crate::error::Unspecified;
use crate::keccak::parallel::{Sponge, Squeeze};
use crate::keccak::sponge::{RATE_128, RATE_256, SHAKE_SUFFIX};
use core::fmt;

#[derive(Clone)]
enum Absorb<const N: usize> {
    Shake128(Sponge<N, RATE_128>),
    Shake256(Sponge<N, RATE_256>),
}

/// `N` SHAKE computations absorbing input; `N` is 4 or 8.
#[derive(Clone)]
pub struct ParallelXofContext<const N: usize> {
    algorithm: &'static XofAlgorithm,
    state: Absorb<N>,
}

impl<const N: usize> ParallelXofContext<N> {
    /// Starts `N` computations of `algorithm`. `N` must be 4 or 8, which is
    /// checked at compile time.
    #[must_use]
    pub const fn new(algorithm: &'static XofAlgorithm) -> Self {
        const { assert!(N == 4 || N == 8, "N must be 4 or 8") };
        let state = match algorithm.rate {
            Rate::Shake128 => Absorb::Shake128(Sponge::new()),
            Rate::Shake256 => Absorb::Shake256(Sponge::new()),
        };
        Self { algorithm, state }
    }

    /// Appends `inputs[j]` to computation `j`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`], absorbing nothing, if the inputs differ in length.
    pub fn update(&mut self, inputs: [&[u8]; N]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let ok = match &mut self.state {
            Absorb::Shake128(s) => s.update(inputs),
            Absorb::Shake256(s) => s.update(inputs),
        };
        ok.then_some(()).ok_or(Unspecified)
    }

    /// Ends the inputs and returns a reader for the `N` output streams.
    #[must_use]
    pub fn finish(self) -> ParallelXofReader<N> {
        let _dit = crate::platform::dit::enable();
        let state = match self.state {
            Absorb::Shake128(s) => Output::Shake128(s.finish(SHAKE_SUFFIX)),
            Absorb::Shake256(s) => Output::Shake256(s.finish(SHAKE_SUFFIX)),
        };
        ParallelXofReader {
            algorithm: self.algorithm,
            state,
        }
    }

    /// The algorithm in use.
    #[must_use]
    pub const fn algorithm(&self) -> &'static XofAlgorithm {
        self.algorithm
    }
}

impl<const N: usize> fmt::Debug for ParallelXofContext<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParallelXofContext")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Output<const N: usize> {
    Shake128(Squeeze<N, RATE_128>),
    Shake256(Squeeze<N, RATE_256>),
}

/// The `N` output streams of a finished [`ParallelXofContext`].
#[derive(Clone)]
pub struct ParallelXofReader<const N: usize> {
    algorithm: &'static XofAlgorithm,
    state: Output<N>,
}

impl<const N: usize> ParallelXofReader<N> {
    /// Fills `outputs[j]` with the next bytes of stream `j`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`], writing nothing, if the outputs differ in length.
    pub fn squeeze(&mut self, outputs: [&mut [u8]; N]) -> Result<(), Unspecified> {
        let _dit = crate::platform::dit::enable();
        let ok = match &mut self.state {
            Output::Shake128(s) => s.squeeze(outputs),
            Output::Shake256(s) => s.squeeze(outputs),
        };
        ok.then_some(()).ok_or(Unspecified)
    }

    /// The algorithm in use.
    #[must_use]
    pub const fn algorithm(&self) -> &'static XofAlgorithm {
        self.algorithm
    }
}

impl<const N: usize> fmt::Debug for ParallelXofReader<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParallelXofReader")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
