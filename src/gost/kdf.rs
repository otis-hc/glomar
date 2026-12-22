//! `KDF_GOSTR3411_2012_256`, its tree (RFC 7836 §4.4, §4.5) and TLSTREE
//! (RFC 9189 §8.1).

use super::KEY_LEN;
use crate::error::Unspecified;
use crate::hmac;
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing};
use core::fmt;

/// `counter | label | 00 | seed | bits`, each integer in the given bytes,
/// under `key`.
fn block(key: &hmac::Key, counter: &[u8], label: &[u8], seed: &[u8], bits: &[u8]) -> hmac::Tag {
    let mut context = hmac::Context::start(key);
    for part in [counter, label, &[0], seed, bits] {
        context.absorb(part);
    }
    context.finish()
}

/// `KDF_GOSTR3411_2012_256` (RFC 7836 §4.5): a 256-bit key from `key`, of
/// any length, for the purpose `label` and `seed` name.
///
/// A protocol should fix the lengths of `label` and `seed`, which a zero
/// byte alone separates.
///
/// ```
/// let mut derived = [0; 32];
/// glomar::gost::kdf_256(&[7; 32], b"example", b"seed", &mut derived);
/// ```
pub fn kdf_256(key: &[u8], label: &[u8], seed: &[u8], out: &mut [u8; KEY_LEN]) {
    scrubbed::<{ stack::COMPOSED_OP }, _>(|| derive(key, label, seed, out));
}

/// [`kdf_256`], for callers already in [`scrubbed`].
fn derive(key: &[u8], label: &[u8], seed: &[u8], out: &mut [u8; KEY_LEN]) {
    let key = hmac::Key::unscrubbed(hmac::HMAC_STREEBOG_256, key);
    let mut tag = block(&key, &[1], label, seed, &[1, 0]);
    copy(out, tag.as_ref());
    tag.zeroize();
}

/// `KDF_TREE_GOSTR3411_2012_256` (RFC 7836 §4.4): fills `out` with keys
/// from `key`, of any length, for the purpose `label` and `seed` name, on a
/// counter of `counter_len` bytes, the standard's `R`.
///
/// The length of `out` is an input too: a longer output does not start with
/// a shorter one.
///
/// # Errors
///
/// [`Unspecified`] if `counter_len` is not 1 to 4, or `out` is empty or
/// longer than `2^(8 · counter_len) - 1` keys of 32 bytes.
pub fn kdf_tree_256(
    key: &[u8],
    label: &[u8],
    seed: &[u8],
    counter_len: usize,
    out: &mut [u8],
) -> Result<(), Unspecified> {
    let blocks = u32::try_from(out.len().div_ceil(KEY_LEN)).map_err(|_| Unspecified)?;
    let bits = u64::try_from(out.len())
        .map_err(|_| Unspecified)?
        .checked_mul(8)
        .ok_or(Unspecified)?
        .to_be_bytes();
    let leading = bits.iter().take_while(|&&b| b == 0).count();
    let bits = bits.get(leading..).unwrap_or_default();
    let skipped = match counter_len {
        1..=4 if !out.is_empty() => 4usize.wrapping_sub(counter_len),
        _ => return Err(Unspecified),
    };
    if blocks.to_be_bytes().iter().take(skipped).any(|&b| b != 0) {
        return Err(Unspecified);
    }
    scrubbed::<{ stack::COMPOSED_OP }, _>(|| {
        let key = hmac::Key::unscrubbed(hmac::HMAC_STREEBOG_256, key);
        for (chunk, i) in out.chunks_mut(KEY_LEN).zip(1..=u32::MAX) {
            let i = i.to_be_bytes();
            let counter = i.get(skipped..).unwrap_or_default();
            let mut tag = block(&key, counter, label, seed, bits);
            copy(chunk, tag.as_ref());
            tag.zeroize();
        }
    });
    Ok(())
}

/// Which records of a TLS connection share a key: the three masks of one
/// cipher suite's [`TlsTree`], and its last sequence number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TlsTreeParameters {
    name: &'static str,
    masks: [u64; 3],
    last: u64,
}

macro_rules! parameters {
    ($($(#[$doc:meta])* $name:ident: [$($mask:literal),+], $last:expr;)+) => {
        impl TlsTreeParameters {
            $($(#[$doc])* pub const $name: Self = Self {
                name: stringify!($name),
                masks: [$($mask),+],
                last: $last,
            };)+
        }
    };
}

parameters! {
    /// TLS 1.2's `TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC` (RFC 9189
    /// §8.1.1): 64 records to a key.
    KUZNYECHIK_CTR_OMAC:
        [0xffff_ffff_0000_0000, 0xffff_ffff_fff8_0000, 0xffff_ffff_ffff_ffc0], u64::MAX;
    /// TLS 1.2's `TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC`: 4096 records to
    /// a key, `2^32` to a connection.
    MAGMA_CTR_OMAC:
        [0xffff_ffc0_0000_0000, 0xffff_ffff_fe00_0000, 0xffff_ffff_ffff_f000], (1 << 32) - 1;
    /// TLS 1.3's `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L` (RFC 9367
    /// §4.1.2): 8192 records to a key.
    KUZNYECHIK_MGM_L:
        [0xf800_0000_0000_0000, 0xffff_fff0_0000_0000, 0xffff_ffff_ffff_e000], u64::MAX;
    /// TLS 1.3's `TLS_GOSTR341112_256_WITH_MAGMA_MGM_L`: 128 records to a
    /// key.
    MAGMA_MGM_L:
        [0xffe0_0000_0000_0000, 0xffff_ffff_c000_0000, 0xffff_ffff_ffff_ff80], u64::MAX;
    /// TLS 1.3's `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S`: 8 records to a
    /// key, `2^42` to a connection.
    KUZNYECHIK_MGM_S:
        [0xffff_ffff_e000_0000, 0xffff_ffff_ffff_0000, 0xffff_ffff_ffff_fff8], (1 << 42) - 1;
    /// TLS 1.3's `TLS_GOSTR341112_256_WITH_MAGMA_MGM_S`: a key to each
    /// record, `2^39` to a connection.
    MAGMA_MGM_S:
        [0xffff_ffff_fc00_0000, 0xffff_ffff_ffff_e000, 0xffff_ffff_ffff_ffff], (1 << 39) - 1;
}

impl fmt::Debug for TlsTreeParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// `TLSTREE` (RFC 9189 §8.1): record keys from one direction's traffic key,
/// by sequence number.
///
/// It keeps the keys on the path to the last one asked for, so records in
/// order cost a derivation only when their key changes. Wiped on drop (best
/// effort).
///
/// ```
/// use glomar::gost::{TlsTree, TlsTreeParameters};
///
/// let mut tree = TlsTree::new(TlsTreeParameters::KUZNYECHIK_MGM_S, &[7; 32]);
/// let first = *tree.key(0)?;
/// assert_eq!(&first, tree.key(7)?);
/// assert_ne!(&first, tree.key(8)?);
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
#[derive(Clone)]
pub struct TlsTree {
    parameters: TlsTreeParameters,
    root: Zeroizing<[u8; KEY_LEN]>,
    /// The key of each level for `sequence`, if there is one.
    levels: Zeroizing<[[u8; KEY_LEN]; 3]>,
    sequence: Option<u64>,
}

impl TlsTree {
    /// The key tree of the traffic key `root`.
    #[must_use]
    pub const fn new(parameters: TlsTreeParameters, root: &[u8; KEY_LEN]) -> Self {
        Self {
            parameters,
            root: Zeroizing(*root),
            levels: Zeroizing([[0; KEY_LEN]; 3]),
            sequence: None,
        }
    }

    /// Whether the records `a` and `b` have the same key, so that a caller
    /// may keep what it expanded from it.
    #[must_use]
    pub const fn same_key(&self, a: u64, b: u64) -> bool {
        (a ^ b) & self.last_mask() == 0
    }

    /// The key of record `sequence`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `sequence` is past the cipher suite's last (its
    /// `SNMAX`).
    pub fn key(&mut self, sequence: u64) -> Result<&[u8; KEY_LEN], Unspecified> {
        if sequence > self.parameters.last {
            return Err(Unspecified);
        }
        let changed = self.sequence.map(|last| last ^ sequence);
        // The masks widen: once one level changes, so do those below it.
        if changed.is_none_or(|bits| bits & self.last_mask() != 0) {
            self.sequence = Some(sequence);
            scrubbed::<{ stack::COMPOSED_OP }, _>(|| self.descend(changed, sequence));
        }
        let [.., key] = &*self.levels;
        Ok(key)
    }

    const fn last_mask(&self) -> u64 {
        let [.., mask] = self.parameters.masks;
        mask
    }

    /// Derives the levels whose masks cover a bit of `changed`, or all.
    fn descend(&mut self, changed: Option<u64>, sequence: u64) {
        let labels = [b"level1", b"level2", b"level3"];
        let mut parent = &*self.root;
        for ((key, label), mask) in self
            .levels
            .iter_mut()
            .zip(labels)
            .zip(self.parameters.masks)
        {
            if changed.is_none_or(|bits| bits & mask != 0) {
                derive(parent, label, &(sequence & mask).to_be_bytes(), key);
            }
            parent = key;
        }
    }
}

impl fmt::Debug for TlsTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTree")
            .field("parameters", &self.parameters)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
