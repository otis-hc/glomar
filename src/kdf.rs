//! NIST key derivation in `aws-lc-rs`'s API: KBKDF in counter mode with
//! HMAC (SP 800-108r1-upd1 §4.1), and the one-step KDF over a hash or HMAC
//! (SP 800-56C r2 §4.1).
//!
//! Each runs over SHA-224, SHA-256, SHA-384 or SHA-512, and, beyond
//! `aws-lc-rs`, SHA-512/224, SHA-512/256 and SHA3-224 to SHA3-512, which
//! both standards approve as well.
//!
//! Each derives `K(1) || K(2) || ...`, truncated to the output, where
//! `K(i)` is the PRF over the 32-bit big-endian counter `i` and the inputs.
//! Prefer HKDF ([`crate::hkdf`]) where a protocol leaves the choice open.
//!
//! # Example
//!
//! ```
//! use glomar::kdf::{self, KbkdfCtrHmacAlgorithmId};
//!
//! let algorithm = kdf::get_kbkdf_ctr_hmac_algorithm(KbkdfCtrHmacAlgorithmId::Sha256)
//!     .ok_or(glomar::error::Unspecified)?;
//! let mut key = [0; 32];
//! kdf::kbkdf_ctr_hmac(algorithm, b"key derivation key", b"label\0context", &mut key)?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use crate::{digest, hmac};
use core::fmt;

/// SP 800-56C r2's one-step KDF bounds each input, as `aws-lc-rs` does.
const SSKDF_MAX_INPUT_LEN: usize = 1 << 30;

macro_rules! family {
    ($(#[$doc:meta])* $alg:ident, $id:ident, $get:ident, $what:literal) => {
        #[doc = concat!("The hash of ", $what, ".")]
        #[non_exhaustive]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $id {
            /// SHA-224.
            Sha224,
            /// SHA-256.
            Sha256,
            /// SHA-384.
            Sha384,
            /// SHA-512.
            Sha512,
            /// SHA-512/224. Not in `aws-lc-rs`.
            Sha512_224,
            /// SHA-512/256. Not in `aws-lc-rs`.
            Sha512_256,
            /// SHA3-224. Not in `aws-lc-rs`.
            Sha3_224,
            /// SHA3-256. Not in `aws-lc-rs`.
            Sha3_256,
            /// SHA3-384. Not in `aws-lc-rs`.
            Sha3_384,
            /// SHA3-512. Not in `aws-lc-rs`.
            Sha3_512,
        }

        impl $id {
            const fn digest(self) -> &'static digest::Algorithm {
                match self {
                    Self::Sha224 => &digest::SHA224,
                    Self::Sha256 => &digest::SHA256,
                    Self::Sha384 => &digest::SHA384,
                    Self::Sha512 => &digest::SHA512,
                    Self::Sha512_224 => &digest::SHA512_224,
                    Self::Sha512_256 => &digest::SHA512_256,
                    Self::Sha3_224 => &digest::SHA3_224,
                    Self::Sha3_256 => &digest::SHA3_256,
                    Self::Sha3_384 => &digest::SHA3_384,
                    Self::Sha3_512 => &digest::SHA3_512,
                }
            }
        }

        $(#[$doc])*
        #[derive(PartialEq, Eq)]
        pub struct $alg {
            id: $id,
        }

        impl $alg {
            /// The algorithm's identifier.
            #[must_use]
            pub const fn id(&self) -> $id {
                self.id
            }
        }

        impl fmt::Debug for $alg {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.id, f)
            }
        }

        #[doc = concat!("The ", $what, " algorithm for `id`; always `Some`.")]
        #[must_use]
        pub const fn $get(id: $id) -> Option<&'static $alg> {
            Some(match id {
                $id::Sha224 => &$alg { id: $id::Sha224 },
                $id::Sha256 => &$alg { id: $id::Sha256 },
                $id::Sha384 => &$alg { id: $id::Sha384 },
                $id::Sha512 => &$alg { id: $id::Sha512 },
                $id::Sha512_224 => &$alg { id: $id::Sha512_224 },
                $id::Sha512_256 => &$alg { id: $id::Sha512_256 },
                $id::Sha3_224 => &$alg { id: $id::Sha3_224 },
                $id::Sha3_256 => &$alg { id: $id::Sha3_256 },
                $id::Sha3_384 => &$alg { id: $id::Sha3_384 },
                $id::Sha3_512 => &$alg { id: $id::Sha3_512 },
            })
        }
    };
}

family!(
    /// KBKDF in counter mode with HMAC.
    KbkdfCtrHmacAlgorithm,
    KbkdfCtrHmacAlgorithmId,
    get_kbkdf_ctr_hmac_algorithm,
    "KBKDF in counter mode with HMAC"
);
family!(
    /// The one-step KDF over a hash.
    SskdfDigestAlgorithm,
    SskdfDigestAlgorithmId,
    get_sskdf_digest_algorithm,
    "the one-step KDF over a hash"
);
family!(
    /// The one-step KDF over HMAC.
    SskdfHmacAlgorithm,
    SskdfHmacAlgorithmId,
    get_sskdf_hmac_algorithm,
    "the one-step KDF over HMAC"
);

/// KBKDF in counter mode (SP 800-108r1-upd1 §4.1) with HMAC keyed by
/// `secret`: `K(i) = HMAC(secret, [i]_32 || info)`. `info` is the fixed
/// input, typically `label || 0x00 || context || [L]_32`.
///
/// # Errors
///
/// [`Unspecified`] if `secret` or `output` is empty, or `output` needs more
/// than `2^32 - 1` blocks.
pub fn kbkdf_ctr_hmac(
    algorithm: &'static KbkdfCtrHmacAlgorithm,
    secret: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::KEY }, _>(|| {
        if secret.is_empty() {
            return Err(Unspecified);
        }
        let key = hmac::Key::unscrubbed(hmac::Algorithm::new(algorithm.id.digest()), secret);
        counter_mode(
            output,
            algorithm.id.digest().output_len(),
            |counter, out| {
                let mut ctx = hmac::Context::start(&key);
                ctx.absorb(&counter);
                ctx.absorb(info);
                let mut block = ctx.finish();
                copy(out, block.as_ref());
                block.zeroize();
            },
        )
    })
}

/// The one-step KDF (SP 800-56C r2 §4.1) with option 1, a hash:
/// `K(i) = H([i]_32 || secret || info)`.
///
/// # Errors
///
/// [`Unspecified`] if `secret` or `output` is empty, or any input is longer
/// than `2^30` bytes.
pub fn sskdf_digest(
    algorithm: &'static SskdfDigestAlgorithm,
    secret: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::SMALL_KEY }, _>(|| {
        check_sskdf(secret, info, output)?;
        let hash = algorithm.id.digest();
        counter_mode(output, hash.output_len(), |counter, out| {
            let mut ctx = digest::Context::new(hash);
            ctx.update(&counter);
            ctx.update(secret);
            ctx.update(info);
            let mut block = ctx.finish();
            copy(out, block.as_ref());
            block.zeroize();
        })
    })
}

/// The one-step KDF (SP 800-56C r2 §4.1) with option 2, HMAC keyed by
/// `salt`: `K(i) = HMAC(salt, [i]_32 || secret || info)`.
///
/// An empty salt is the default, a block of zero bytes, which HMAC pads an
/// empty key to.
///
/// # Errors
///
/// As [`sskdf_digest`].
pub fn sskdf_hmac(
    algorithm: &'static SskdfHmacAlgorithm,
    secret: &[u8],
    info: &[u8],
    salt: &[u8],
    output: &mut [u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::KEY }, _>(|| {
        check_sskdf(secret, info, output)?;
        let hash = algorithm.id.digest();
        let key = hmac::Key::unscrubbed(hmac::Algorithm::new(hash), salt);
        counter_mode(output, hash.output_len(), |counter, out| {
            let mut ctx = hmac::Context::start(&key);
            ctx.absorb(&counter);
            ctx.absorb(secret);
            ctx.absorb(info);
            let mut block = ctx.finish();
            copy(out, block.as_ref());
            block.zeroize();
        })
    })
}

fn check_sskdf(secret: &[u8], info: &[u8], output: &[u8]) -> Result<(), Unspecified> {
    let fits = |x: &[u8]| x.len() <= SSKDF_MAX_INPUT_LEN;
    if secret.is_empty() || !(fits(secret) && fits(info) && fits(output)) {
        Err(Unspecified)
    } else {
        Ok(())
    }
}

/// Fills `output` with `K(1) || K(2) || ...` of `block_len`-byte blocks,
/// `block([i]_32, out)` writing the start of `K(i)` to `out`.
fn counter_mode(
    output: &mut [u8],
    block_len: usize,
    mut block: impl FnMut([u8; 4], &mut [u8]),
) -> Result<(), Unspecified> {
    let block_len = block_len.max(1);
    let blocks = output.len().div_ceil(block_len);
    if output.is_empty() || u32::try_from(blocks).is_err() {
        return Err(Unspecified);
    }
    for (counter, out) in (1..=u32::MAX).zip(output.chunks_mut(block_len)) {
        block(counter.to_be_bytes(), out);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
