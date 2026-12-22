//! PBKDF2 (RFC 8018 §5.2, SP 800-132), including over HMAC-SHA-3.
//!
//! # Example
//!
//! ```
//! use core::num::NonZeroU32;
//! use glomar::pbkdf2;
//!
//! let iterations = NonZeroU32::new(600_000).unwrap();
//! # let iterations = NonZeroU32::new(1).unwrap();
//! let salt = b"per-user random salt";
//! let mut hash = [0; 32];
//! pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iterations, salt, b"password", &mut hash);
//!
//! pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iterations, salt, b"password", &hash)?;
//! assert!(pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iterations, salt, b"guess", &hash).is_err());
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::block::xor_into;
use crate::error::Unspecified;
use crate::platform::stack::{self, scrubbed};
use crate::platform::{ct, zeroize::Zeroize};
use crate::{digest, hmac};
use core::num::NonZeroU32;

/// A PBKDF2 algorithm: PBKDF2 with one HMAC as its PRF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Algorithm(hmac::Algorithm);

/// PBKDF2 with HMAC-SHA-1, for legacy protocols only.
pub static PBKDF2_HMAC_SHA1: Algorithm = Algorithm(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY);
/// PBKDF2 with HMAC-SHA-224. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA224: Algorithm = Algorithm(hmac::HMAC_SHA224);
/// PBKDF2 with HMAC-SHA-256.
pub static PBKDF2_HMAC_SHA256: Algorithm = Algorithm(hmac::HMAC_SHA256);
/// PBKDF2 with HMAC-SHA-384.
pub static PBKDF2_HMAC_SHA384: Algorithm = Algorithm(hmac::HMAC_SHA384);
/// PBKDF2 with HMAC-SHA-512.
pub static PBKDF2_HMAC_SHA512: Algorithm = Algorithm(hmac::HMAC_SHA512);
/// PBKDF2 with HMAC-SHA-512/224. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA512_224: Algorithm = Algorithm(hmac::HMAC_SHA512_224);
/// PBKDF2 with HMAC-SHA-512/256. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA512_256: Algorithm = Algorithm(hmac::HMAC_SHA512_256);
/// PBKDF2 with HMAC-SHA3-224. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA3_224: Algorithm = Algorithm(hmac::HMAC_SHA3_224);
/// PBKDF2 with HMAC-SHA3-256. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA3_256: Algorithm = Algorithm(hmac::HMAC_SHA3_256);
/// PBKDF2 with HMAC-SHA3-384. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA3_384: Algorithm = Algorithm(hmac::HMAC_SHA3_384);
/// PBKDF2 with HMAC-SHA3-512. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_SHA3_512: Algorithm = Algorithm(hmac::HMAC_SHA3_512);
/// PBKDF2 with HMAC-Streebog-256. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_STREEBOG_256: Algorithm = Algorithm(hmac::HMAC_STREEBOG_256);
/// PBKDF2 with HMAC-Streebog-512, as RFC 9337 (R 50.1.111-2016) encrypts
/// GOST private keys. Not in `ring` or `aws-lc-rs`.
pub static PBKDF2_HMAC_STREEBOG_512: Algorithm = Algorithm(hmac::HMAC_STREEBOG_512);

impl Algorithm {
    const fn hash_len(self) -> usize {
        self.0.tag_len()
    }

    /// Whether `len` bytes need at most `2^32 - 1` blocks (RFC 8018 §5.2
    /// step 1).
    fn fits(self, len: usize) -> bool {
        u32::try_from(len.div_ceil(self.hash_len().max(1))).is_ok()
    }
}

/// Fills `out` with the key derived from `secret` and `salt` in
/// `iterations` rounds.
///
/// An `out` longer than `(2^32 - 1) * HashLen` bytes (RFC 8018's limit,
/// over 80 GiB) is zeroed instead, where `ring` and `aws-lc-rs` panic.
pub fn derive(
    algorithm: Algorithm,
    iterations: NonZeroU32,
    salt: &[u8],
    secret: &[u8],
    out: &mut [u8],
) {
    scrubbed::<{ stack::KEY }, _>(|| {
        out.fill(0);
        if !algorithm.fits(out.len()) {
            return;
        }
        let secret = hmac::Key::unscrubbed(algorithm.0, secret);
        for (chunk, index) in out
            .chunks_mut(algorithm.hash_len().max(1))
            .zip(1..=u32::MAX)
        {
            derive_block(&secret, iterations, salt, index, chunk);
        }
    });
}

/// Checks in constant time that `previously_derived` is what [`derive()`]
/// gives for these inputs.
///
/// # Errors
///
/// [`Unspecified`] if it is not, or is empty or longer than [`derive()`]
/// can produce.
pub fn verify(
    algorithm: Algorithm,
    iterations: NonZeroU32,
    salt: &[u8],
    secret: &[u8],
    previously_derived: &[u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::KEY }, _>(|| {
        if previously_derived.is_empty() || !algorithm.fits(previously_derived.len()) {
            return Err(Unspecified);
        }
        let secret = hmac::Key::unscrubbed(algorithm.0, secret);
        let mut buf = [0; digest::MAX_OUTPUT_LEN];
        let mut differs = 0;
        for (expected, index) in previously_derived
            .chunks(algorithm.hash_len().max(1))
            .zip(1..=u32::MAX)
        {
            let derived = buf.get_mut(..expected.len()).unwrap_or_default();
            derived.fill(0);
            derive_block(&secret, iterations, salt, index, derived);
            differs |= ct::bytes_equal(derived, expected).bit() ^ 1;
        }
        buf.zeroize();
        if ct::Choice::is_zero(u64::from(differs)).declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    })
}

/// XORs block `index`, `U_1 ^ ... ^ U_c` (RFC 8018 §5.2 step 3), into the
/// zeroed `out`, which may be shorter than the block.
fn derive_block(
    secret: &hmac::Key,
    iterations: NonZeroU32,
    salt: &[u8],
    index: u32,
    out: &mut [u8],
) {
    let mut ctx = hmac::Context::start(secret);
    ctx.absorb(salt);
    ctx.absorb(&index.to_be_bytes());
    let mut u = ctx.finish();
    xor_into(out, u.as_ref());
    for _ in 1..iterations.get() {
        u = hmac::tag(secret, u.as_ref());
        xor_into(out, u.as_ref());
    }
    u.zeroize();
}

#[cfg(test)]
mod tests;
