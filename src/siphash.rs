//! SipHash-2-4 (Aumasson and Bernstein, 2012), a pseudorandom function with
//! a 128-bit key and a 64-bit output. Neither `ring` nor `aws-lc-rs` has it.
//!
//! It suits short inputs: hash-table keys, and obfuscation such as I2P
//! NTCP2's frame lengths and obfs4's. Its 64-bit tag is too short for a
//! general-purpose MAC; prefer [`hmac`](crate::hmac) there.
//!
//! # Example
//!
//! NTCP2's length mask, where each IV is the `SipHash` of the one before:
//!
//! ```
//! use glomar::hazmat::siphash;
//!
//! let key = siphash::Key::new(&[0x42; siphash::KEY_LEN])?; // k1 || k2, from the KDF
//! let iv = [0x24; siphash::TAG_LEN];
//! let next_iv = siphash::sign(&key, &iv);
//! let mask = &next_iv.as_ref()[..2];
//! # let _ = mask;
//! siphash::verify(&key, &iv, next_iv.as_ref())?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::error::Unspecified;
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;
use core::fmt;

/// The key length in bytes: `k0` then `k1`, each little-endian.
pub const KEY_LEN: usize = 16;

/// The tag length in bytes: the 64-bit output, little-endian.
pub const TAG_LEN: usize = 8;

/// A `SipHash` key. Wiped on drop (best effort).
pub struct Key([u64; 2]);

impl Key {
    /// A key from its [`KEY_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key_value` is not [`KEY_LEN`] bytes.
    pub fn new(key_value: &[u8]) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::SMALL_KEY }, _>(|| {
            let (halves, []) = key_value.as_chunks::<8>() else {
                return Err(Unspecified);
            };
            match halves {
                [k0, k1] => Ok(Self([u64::from_le_bytes(*k0), u64::from_le_bytes(*k1)])),
                _ => Err(Unspecified),
            }
        })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        overwrite(&mut self.0, [0; 2]);
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

/// A `SipHash` output.
#[derive(Clone, Copy)]
pub struct Tag([u8; TAG_LEN]);

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tag")
            .field(&crate::platform::hex::Hex(&self.0))
            .finish()
    }
}

/// SipHash-2-4 of `data` under `key`.
#[must_use]
pub fn sign(key: &Key, data: &[u8]) -> Tag {
    scrubbed::<{ stack::SMALL_OP }, _>(|| Tag(siphash24(&key.0, data).to_le_bytes()))
}

/// Checks `tag` against `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Unspecified`] if `tag` is not the full, correct tag.
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Unspecified> {
    scrubbed::<{ stack::SMALL_OP }, _>(|| {
        let mut expected = siphash24(&key.0, data).to_le_bytes();
        let ok = ct::bytes_equal(&expected, tag);
        overwrite(&mut expected, [0; TAG_LEN]);
        if ok.declassify() {
            Ok(())
        } else {
            Err(Unspecified)
        }
    })
}

/// The paper's §2: two `SipRound`s per 8-byte word, the last word holding
/// the length mod 256 in its top byte, then four `SipRound`s.
fn siphash24(&[k0, k1]: &[u64; 2], data: &[u8]) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (words, tail) = data.as_chunks::<8>();
    let mut last = [0; 8];
    last.iter_mut().zip(tail).for_each(|(dst, &src)| *dst = src);
    let [.., top] = &mut last;
    [*top, ..] = data.len().to_le_bytes();
    for word in words.iter().chain([&last]) {
        let m = u64::from_le_bytes(*word);
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
    }
    v[2] ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v);
    }
    let out = v[0] ^ v[1] ^ v[2] ^ v[3];
    overwrite(&mut v, [0; 4]);
    out
}

const fn sip_round([v0, v1, v2, v3]: &mut [u64; 4]) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The paper's Appendix A: key `00 01 .. 0f`, message `00 01 .. 0e`.
    #[test]
    fn paper_vector() {
        let key = Key::new(&core::array::from_fn::<u8, 16, _>(|i| i.to_le_bytes()[0])).unwrap();
        let msg: [u8; 15] = core::array::from_fn(|i| i.to_le_bytes()[0]);
        assert_eq!(sign(&key, &msg).0, 0xa129_ca61_49be_45e5_u64.to_le_bytes());
    }

    /// Against `core`'s deprecated `SipHasher`, which is SipHash-2-4, on
    /// random keys and every length up to three words.
    #[test]
    fn matches_core() {
        use core::hash::Hasher;
        for len in 0..=24 {
            let key: [u8; 16] = rand::random();
            let data: std::vec::Vec<u8> = (0..len).map(|_| rand::random()).collect();
            let (k0, k1) = (
                u64::from_le_bytes(key[..8].try_into().unwrap()),
                u64::from_le_bytes(key[8..].try_into().unwrap()),
            );
            #[allow(deprecated, reason = "the only SipHash-2-4 at hand")]
            let mut oracle = core::hash::SipHasher::new_with_keys(k0, k1);
            oracle.write(&data);
            let key = Key::new(&key).unwrap();
            let tag = sign(&key, &data);
            assert_eq!(tag.0, oracle.finish().to_le_bytes(), "{len}");
            assert!(verify(&key, &data, &tag.0).is_ok());
            assert!(verify(&key, &data, &tag.0[..7]).is_err());
        }
    }
}
