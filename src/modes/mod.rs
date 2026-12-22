//! Modes of operation over any [`crate::block::BlockCipher`], with no API
//! conventions: the public modules wrap these.
//!
//! An AEAD mode implements [`Aead`]; adding one to the public `aead` API is
//! then one line in its table.

pub(crate) mod aegis;
pub(crate) mod ccm;
pub(crate) mod chacha20_poly1305;
pub(crate) mod cmac;
pub(crate) mod eax;
pub(crate) mod gcm;
pub(crate) mod gcm_siv;
pub(crate) mod kw;
pub(crate) mod mgm;
pub(crate) mod ocb;
pub(crate) mod pkcs7;
pub(crate) mod salsa20_poly1305;
pub(crate) mod siv;
pub(crate) mod sp800_38a;
pub(crate) mod xaes_gcm;
pub(crate) mod xts;

use crate::block::Block;
use crate::platform::array::copy;
use crate::platform::ct::Choice;

/// Authenticated encryption under one key.
///
/// Callers check nonce, tag and input lengths against the algorithm before
/// calling; implementations need not repeat it.
pub(crate) trait Aead: Sized {
    /// Whether [`Self::seal_split`] seals a non-empty `extra`.
    const SPLITS: bool = false;

    /// `None` if the key or tag length does not suit the mode.
    fn new(key: &[u8], tag_len: usize) -> Option<Self>;

    /// Encrypts `in_out` in place and returns the full tag, which the caller
    /// truncates. `None` if the nonce does not suit the mode.
    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block>;

    /// Decrypts `in_out` in place if `tag` (already of the algorithm's
    /// length) is valid; otherwise zeroes it. The verdict stays secret.
    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice;

    /// Seals `in_out || extra` as one message, each part in place. `None`
    /// for a non-empty `extra` unless [`Self::SPLITS`].
    fn seal_split(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        extra: &mut [u8],
    ) -> Option<Block> {
        if extra.is_empty() {
            self.seal(nonce, aad, in_out)
        } else {
            None
        }
    }
}

/// Runs `f` over `first || second` as one message: in pieces of whole
/// `B`-byte blocks but the last, so a mode can carry its state across them.
/// The block straddling the two goes through a wiped scratch buffer. `B` is
/// a power of two.
fn split_blocks<const B: usize>(first: &mut [u8], second: &mut [u8], mut f: impl FnMut(&mut [u8])) {
    if second.is_empty() {
        f(first);
        return;
    }
    let (head, rest) = first.split_at_mut(first.len() & !B.wrapping_sub(1));
    if !head.is_empty() {
        f(head);
    }
    if rest.is_empty() {
        f(second);
        return;
    }
    let take = B.saturating_sub(rest.len()).min(second.len());
    let (joined, tail) = second.split_at_mut(take);
    let mut scratch = [0u8; B];
    let used = scratch
        .get_mut(..rest.len().saturating_add(take))
        .unwrap_or_default();
    let (a, b) = used.split_at_mut(rest.len().min(used.len()));
    copy(a, rest);
    copy(b, joined);
    f(used);
    let (a, b) = used.split_at(rest.len().min(used.len()));
    copy(rest, a);
    copy(joined, b);
    crate::platform::zeroize::overwrite(&mut scratch, [0; B]);
    if !tail.is_empty() {
        f(tail);
    }
}

/// The computed tag, cut to the given tag's length, compared in constant
/// time, then wiped: on failure it is the forgery the caller lacked.
pub(crate) fn tag_matches(mut computed: Block, tag: &[u8]) -> Choice {
    let ok = crate::platform::ct::bytes_equal(computed.get(..tag.len()).unwrap_or_default(), tag);
    crate::platform::zeroize::overwrite(&mut computed, [0; crate::block::BLOCK_LEN]);
    // An empty tag would match an empty cut of any tag.
    if tag.is_empty() {
        Choice::from_bit(0)
    } else {
        ok
    }
}

#[cfg(test)]
#[test]
fn empty_tag_never_matches() {
    let computed: Block = rand::random();
    assert_eq!(tag_matches(computed, &[]).bit(), 0);
    assert_eq!(tag_matches(computed, &computed).bit(), 1);
}

/// Bit lengths for the GCM and GCM-SIV length blocks. Inputs are bounded
/// well below `2^61` bytes, so this cannot overflow.
fn bits(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX).wrapping_shl(3)
}
