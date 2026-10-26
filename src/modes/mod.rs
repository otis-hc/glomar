//! Modes of operation over any [`crate::block::BlockCipher`], with no API
//! conventions: the public modules wrap these.
//!
//! An AEAD mode implements [`Aead`]; adding one to the public `aead` API is
//! then one line in its table.

pub(crate) mod ccm;
pub(crate) mod chacha20_poly1305;
pub(crate) mod cmac;
pub(crate) mod gcm;
pub(crate) mod gcm_siv;
pub(crate) mod kw;
pub(crate) mod ocb;
pub(crate) mod pkcs7;
pub(crate) mod siv;
pub(crate) mod sp800_38a;
pub(crate) mod xts;

use crate::block::Block;
use crate::platform::ct::Choice;

/// Authenticated encryption under one key.
///
/// Callers check nonce, tag and input lengths against the algorithm before
/// calling; implementations need not repeat it.
pub(crate) trait Aead: Sized {
    /// `None` if the key or tag length does not suit the mode.
    fn new(key: &[u8], tag_len: usize) -> Option<Self>;

    /// Encrypts `in_out` in place and returns the full tag, which the caller
    /// truncates. `None` if the nonce does not suit the mode.
    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block>;

    /// Decrypts `in_out` in place if `tag` (already of the algorithm's
    /// length) is valid; otherwise zeroes it. The verdict stays secret.
    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice;
}

/// The computed tag, cut to the given tag's length, compared in constant
/// time, then wiped: on failure it is the forgery the caller lacked.
fn tag_matches(mut computed: Block, tag: &[u8]) -> Choice {
    let ok = crate::platform::ct::bytes_equal(computed.get(..tag.len()).unwrap_or_default(), tag);
    crate::platform::zeroize::overwrite(&mut computed, [0; crate::block::BLOCK_LEN]);
    ok
}

/// Bit lengths for the GCM and GCM-SIV length blocks. Inputs are bounded
/// well below `2^61` bytes, so this cannot overflow.
fn bits(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX).wrapping_shl(3)
}
