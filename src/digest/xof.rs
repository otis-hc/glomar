//! SHAKE extendable-output functions (FIPS 202 §6.2), cSHAKE (SP 800-185
//! §3), SHAKE with a function name and customization string, and
//! `TurboSHAKE` (RFC 9861), SHAKE with 12 rounds and a domain byte.

use crate::error::Unspecified;
use crate::keccak::sp800_185::{self, CSHAKE_SUFFIX};
use crate::keccak::sponge::{RATE_128, RATE_256, SHAKE_SUFFIX, Sponge, Squeeze};
use crate::platform::stack::{self, scrubbed};
use core::fmt;

/// An extendable-output function.
pub struct XofAlgorithm {
    name: &'static str,
    pub(crate) rate: Rate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rate {
    Shake128,
    Shake256,
}

impl PartialEq for XofAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        self.rate == other.rate
    }
}

impl Eq for XofAlgorithm {}

impl fmt::Debug for XofAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// SHAKE128 (FIPS 202): 128-bit security for outputs of at least 32 bytes.
pub static SHAKE128: XofAlgorithm = XofAlgorithm {
    name: "SHAKE128",
    rate: Rate::Shake128,
};

/// SHAKE256 (FIPS 202): 256-bit security for outputs of at least 64 bytes.
pub static SHAKE256: XofAlgorithm = XofAlgorithm {
    name: "SHAKE256",
    rate: Rate::Shake256,
};

#[derive(Clone)]
enum Absorb {
    Shake128(Sponge<RATE_128>),
    Shake256(Sponge<RATE_256>),
    TurboShake128(Sponge<RATE_128, 12>),
    TurboShake256(Sponge<RATE_256, 12>),
}

/// An in-progress SHAKE computation, absorbing input.
///
/// # Example
///
/// ```
/// use glomar::digest::{SHAKE128, XofContext};
///
/// let mut xof = XofContext::new(&SHAKE128);
/// xof.update(b"seed");
/// let mut reader = xof.finish();
/// let (mut a, mut b) = ([0u8; 16], [0u8; 48]);
/// reader.squeeze(&mut a);
/// reader.squeeze(&mut b); // continues the same output stream
/// ```
#[derive(Clone)]
pub struct XofContext {
    algorithm: &'static XofAlgorithm,
    state: Absorb,
    suffix: u8,
}

impl XofContext {
    /// Starts absorbing with `algorithm`.
    #[must_use]
    pub const fn new(algorithm: &'static XofAlgorithm) -> Self {
        let state = match algorithm.rate {
            Rate::Shake128 => Absorb::Shake128(Sponge::new()),
            Rate::Shake256 => Absorb::Shake256(Sponge::new()),
        };
        Self {
            algorithm,
            state,
            suffix: SHAKE_SUFFIX,
        }
    }

    /// Starts cSHAKE128 or cSHAKE256 (SP 800-185 §3), by `algorithm`'s
    /// strength, with NIST function name `function_name` (empty unless
    /// NIST defines the function) and customization string
    /// `customization`, which separates otherwise identical uses. With both
    /// empty, it is SHAKE.
    ///
    /// # Example
    ///
    /// ```
    /// use glomar::digest::{SHAKE128, XofContext};
    ///
    /// let mut xof = XofContext::new_cshake(&SHAKE128, b"", b"Email Signature");
    /// xof.update(&[0, 1, 2, 3]);
    /// let mut out = [0; 32];
    /// xof.finish().squeeze(&mut out);
    /// assert_eq!(out[..4], [0xc1, 0xc3, 0x69, 0x25]); // SP 800-185 sample 1
    /// ```
    #[must_use]
    pub fn new_cshake(
        algorithm: &'static XofAlgorithm,
        function_name: &[u8],
        customization: &[u8],
    ) -> Self {
        let _dit = crate::platform::dit::enable();
        let (n, s) = (function_name, customization);
        let state = match algorithm.rate {
            Rate::Shake128 => sp800_185::cshake(n, s).map(Absorb::Shake128),
            Rate::Shake256 => sp800_185::cshake(n, s).map(Absorb::Shake256),
        };
        state.map_or_else(
            || Self::new(algorithm),
            |state| Self {
                algorithm,
                state,
                suffix: CSHAKE_SUFFIX,
            },
        )
    }

    /// Starts `TurboSHAKE128` or `TurboSHAKE256` (RFC 9861), by `algorithm`'s
    /// strength, with domain separation byte `domain`: `0x1F` unless the
    /// protocol defines another. Not in `aws-lc-rs`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] unless `domain` is in `0x01..=0x7F` (RFC 9861 §2.1).
    ///
    /// # Example
    ///
    /// ```
    /// use glomar::digest::{SHAKE128, XofContext};
    ///
    /// let xof = XofContext::new_turboshake(&SHAKE128, 0x1f)?;
    /// let mut out = [0; 32];
    /// xof.finish().squeeze(&mut out);
    /// assert_eq!(out[..4], [0x1e, 0x41, 0x5f, 0x1c]); // RFC 9861 §5
    /// # Ok::<(), glomar::error::Unspecified>(())
    /// ```
    pub const fn new_turboshake(
        algorithm: &'static XofAlgorithm,
        domain: u8,
    ) -> Result<Self, Unspecified> {
        if !matches!(domain, 0x01..=0x7f) {
            return Err(Unspecified);
        }
        let state = match algorithm.rate {
            Rate::Shake128 => Absorb::TurboShake128(Sponge::new()),
            Rate::Shake256 => Absorb::TurboShake256(Sponge::new()),
        };
        Ok(Self {
            algorithm,
            state,
            suffix: domain,
        })
    }

    /// Appends `data` to the input.
    pub fn update(&mut self, data: &[u8]) {
        let _dit = crate::platform::dit::enable();
        match &mut self.state {
            Absorb::Shake128(s) => s.update(data),
            Absorb::Shake256(s) => s.update(data),
            Absorb::TurboShake128(s) => s.update(data),
            Absorb::TurboShake256(s) => s.update(data),
        }
    }

    /// Ends the input and returns a reader for the output stream.
    #[must_use]
    pub fn finish(self) -> XofReader {
        let _dit = crate::platform::dit::enable();
        let state = match self.state {
            Absorb::Shake128(s) => Output::Shake128(s.finish(self.suffix)),
            Absorb::Shake256(s) => Output::Shake256(s.finish(self.suffix)),
            Absorb::TurboShake128(s) => Output::TurboShake128(s.finish(self.suffix)),
            Absorb::TurboShake256(s) => Output::TurboShake256(s.finish(self.suffix)),
        };
        XofReader {
            algorithm: self.algorithm,
            state,
            keyed: false,
        }
    }

    /// The strength this was started with: [`SHAKE128`] or [`SHAKE256`],
    /// also for cSHAKE and `TurboSHAKE`, which it does not tell apart.
    #[must_use]
    pub const fn algorithm(&self) -> &'static XofAlgorithm {
        self.algorithm
    }
}

impl fmt::Debug for XofContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XofContext")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Output {
    Shake128(Squeeze<RATE_128>),
    Shake256(Squeeze<RATE_256>),
    TurboShake128(Squeeze<RATE_128, 12>),
    TurboShake256(Squeeze<RATE_256, 12>),
}

/// The output stream of a finished [`XofContext`].
#[derive(Clone)]
pub struct XofReader {
    algorithm: &'static XofAlgorithm,
    state: Output,
    /// KMACXOF's: the state is key-equivalent, so squeezes are scrubbed.
    keyed: bool,
}

impl XofReader {
    pub(crate) const fn shake128(
        algorithm: &'static XofAlgorithm,
        squeeze: Squeeze<RATE_128>,
    ) -> Self {
        Self {
            algorithm,
            state: Output::Shake128(squeeze),
            keyed: false,
        }
    }

    pub(crate) const fn shake256(
        algorithm: &'static XofAlgorithm,
        squeeze: Squeeze<RATE_256>,
    ) -> Self {
        Self {
            algorithm,
            state: Output::Shake256(squeeze),
            keyed: false,
        }
    }

    pub(crate) const fn keyed(mut self) -> Self {
        self.keyed = true;
        self
    }

    /// Fills `out` with the next bytes of output.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if self.keyed {
            scrubbed::<{ stack::SMALL_OP }, _>(|| self.squeeze_unscrubbed(out));
        } else {
            self.squeeze_unscrubbed(out);
        }
    }

    pub(crate) fn squeeze_unscrubbed(&mut self, out: &mut [u8]) {
        let _dit = crate::platform::dit::enable();
        match &mut self.state {
            Output::Shake128(s) => s.squeeze(out),
            Output::Shake256(s) => s.squeeze(out),
            Output::TurboShake128(s) => s.squeeze(out),
            Output::TurboShake256(s) => s.squeeze(out),
        }
    }

    /// The strength of the computation: [`SHAKE128`] or [`SHAKE256`], also
    /// for cSHAKE, `TurboSHAKE` and KMACXOF, which it does not tell apart.
    #[must_use]
    pub const fn algorithm(&self) -> &'static XofAlgorithm {
        self.algorithm
    }
}

impl fmt::Debug for XofReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XofReader")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}
