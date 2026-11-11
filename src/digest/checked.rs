//! SHA-1 with collision detection, as Git hashes objects.

use super::{Digest, SHA1_FOR_LEGACY_USE_ONLY};
use crate::error::Unspecified;
use crate::platform::array::copy;
use crate::sha1::dc::Sha1Dc;
use core::fmt;

/// SHA-1 that refuses input crafted for a known collision attack.
///
/// Each block is checked for the near-collisions of `SHAttered` and `SHA-mbles`
/// (Stevens and Shumow's detection, as in Git), at about twice the cost of
/// plain portable SHA-1. Other input hashes to plain SHA-1. Not in `ring`
/// or `aws-lc-rs`.
///
/// It finds attacks built on the known differential paths, not every
/// possible SHA-1 collision, and its checks branch on the message: hash
/// only public data with it, never keys.
///
/// # Example
///
/// ```
/// use glomar::digest;
///
/// let mut ctx = digest::Sha1CheckedContext::new();
/// ctx.update(b"blob 5\0hello");
/// let digest = ctx.finish()?;
/// assert_eq!(digest.as_ref(), digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b"blob 5\0hello").as_ref());
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
#[derive(Clone)]
pub struct Sha1CheckedContext(Sha1Dc);

impl Sha1CheckedContext {
    /// Starts hashing.
    #[must_use]
    pub const fn new() -> Self {
        Self(Sha1Dc::new())
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The SHA-1 digest, unless a block was part of a collision attack.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if a block was.
    pub fn finish(self) -> Result<Digest, Unspecified> {
        let (hash, collision) = self.0.finish();
        if collision {
            return Err(Unspecified);
        }
        let mut value = [0; super::MAX_OUTPUT_LEN];
        copy(&mut value, &hash);
        Ok(SHA1_FOR_LEGACY_USE_ONLY.digest(value))
    }
}

impl Default for Sha1CheckedContext {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha1CheckedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha1CheckedContext").finish_non_exhaustive()
    }
}

/// [`Sha1CheckedContext`] in one call.
///
/// # Errors
///
/// [`Unspecified`] if a block of `data` was part of a collision attack.
pub fn sha1_checked(data: &[u8]) -> Result<Digest, Unspecified> {
    let mut ctx = Sha1CheckedContext::new();
    ctx.update(data);
    ctx.finish()
}
