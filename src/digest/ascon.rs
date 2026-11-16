//! Ascon-XOF128 and Ascon-CXOF128 (SP 800-232 §5.2, §5.3).

use crate::ascon::hash::{MAX_CUSTOMIZATION_LEN, Sponge, Squeeze};
use crate::error::Unspecified;
use core::fmt;

/// An in-progress Ascon-XOF128 or Ascon-CXOF128 computation, absorbing
/// input. Both give 128-bit security for outputs of at least 32 bytes. Not
/// in `ring` or `aws-lc-rs`.
///
/// # Example
///
/// ```
/// use glomar::digest::AsconXofContext;
///
/// let mut xof = AsconXofContext::new_cxof128(b"my protocol v1")?;
/// xof.update(b"message");
/// let mut reader = xof.finish();
/// let (mut a, mut b) = ([0u8; 16], [0u8; 48]);
/// reader.squeeze(&mut a);
/// reader.squeeze(&mut b); // continues the same output stream
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
#[derive(Clone)]
pub struct AsconXofContext {
    sponge: Sponge,
    customized: bool,
}

impl AsconXofContext {
    /// Starts Ascon-XOF128 (§5.2).
    #[must_use]
    pub const fn new_xof128() -> Self {
        Self {
            sponge: Sponge::xof128(),
            customized: false,
        }
    }

    /// Starts Ascon-CXOF128 (§5.3) with customization string
    /// `customization`, which separates otherwise identical uses. An empty
    /// one is still not Ascon-XOF128.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `customization` is longer than 256 bytes.
    pub fn new_cxof128(customization: &[u8]) -> Result<Self, Unspecified> {
        let _dit = crate::platform::dit::enable();
        let sponge = Sponge::cxof128(customization).ok_or(Unspecified)?;
        Ok(Self {
            sponge,
            customized: true,
        })
    }

    /// The longest customization string [`Self::new_cxof128`] takes, in
    /// bytes.
    pub const MAX_CUSTOMIZATION_LEN: usize = MAX_CUSTOMIZATION_LEN;

    /// Appends `data` to the input.
    pub fn update(&mut self, data: &[u8]) {
        let _dit = crate::platform::dit::enable();
        self.sponge.update(data);
    }

    /// Ends the input and returns a reader for the output stream.
    #[must_use]
    pub fn finish(self) -> AsconXofReader {
        let _dit = crate::platform::dit::enable();
        AsconXofReader {
            squeeze: self.sponge.finish(),
            customized: self.customized,
        }
    }
}

/// The output stream of a finished [`AsconXofContext`].
#[derive(Clone)]
pub struct AsconXofReader {
    squeeze: Squeeze,
    customized: bool,
}

impl AsconXofReader {
    /// Fills `out` with the next bytes of output.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let _dit = crate::platform::dit::enable();
        self.squeeze.squeeze(out);
    }
}

/// The algorithm's name, written as is: `str`'s `Debug` escapes, which
/// panic-audit rejects.
struct Name(bool);

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0 {
            "Ascon-CXOF128"
        } else {
            "Ascon-XOF128"
        })
    }
}

impl fmt::Debug for AsconXofContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsconXofContext")
            .field("algorithm", &Name(self.customized))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for AsconXofReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsconXofReader")
            .field("algorithm", &Name(self.customized))
            .finish_non_exhaustive()
    }
}
