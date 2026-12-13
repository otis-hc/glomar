//! TLS 1.2 CBC records (RFC 5246 §6.2.3.2): HMAC over the record, then CBC
//! with an explicit IV, for the legacy `_CBC_SHA`, `_CBC_SHA256` and
//! `_CBC_SHA384` suites only. Not in `ring` or `aws-lc-rs`.
//!
//! # Security
//!
//! **Legacy.** MAC-then-encrypt is why these suites fell: an opener that
//! shows which check failed, or takes longer for one than the other, is a
//! decryption oracle (Vaudenay 2002, Lucky Thirteen 2013). So
//! [`OpeningKey::open_in_place`] takes time that depends only on the
//! record's length: it checks the padding under masks, runs the HMAC's
//! compression function over the most data the record could hold while
//! keeping the state at the real end (as `BoringSSL`'s
//! `EVP_tls_cbc_digest_record` does), and reads the received MAC with a
//! masked scan. Every failure is the same [`Unspecified`].
//!
//! Prefer an AEAD suite. [`DES_EDE3_CBC_SHA`]'s 64-bit blocks also wear out
//! after a few gigabytes (Sweet32).
//!
//! # Example
//!
//! ```
//! use glomar::{rand, tls_cbc};
//!
//! let alg = &tls_cbc::AES_128_CBC_SHA256;
//! let (mac_key, enc_key) = ([1; 32], [2; 16]);
//! let sealer = tls_cbc::SealingKey::new(alg, &mac_key, &enc_key)?;
//! let opener = tls_cbc::OpeningKey::new(alg, &mac_key, &enc_key)?;
//!
//! let header = tls_cbc::Header { seq: 0, content_type: 23, version: 0x0303 };
//! let mut record = vec![0; sealer.sealed_len(5)];
//! sealer.seal(&rand::SystemRandom::new(), header, b"hello", &mut record)?;
//! assert_eq!(opener.open_in_place(header, &mut record)?, b"hello");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::cipher::{
    self, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use crate::error::Unspecified;
use crate::hmac;
use crate::platform::ct::{self, Choice};
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, Zeroizing, overwrite};
use crate::rand::SecureRandom;
use crate::{sha1, sha2};
use core::fmt;

/// The longest MAC, HMAC-SHA-384's.
const MAX_MAC_LEN: usize = 48;
/// `seq_num || type || version || length`.
const HEADER_LEN: usize = 13;
/// The longest padding, with its length byte.
const MAX_PADDING: usize = 256;

/// A cipher and MAC pairing.
pub struct Algorithm {
    cipher: &'static cipher::Algorithm,
    mac: Mac,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mac {
    Sha1,
    Sha256,
    Sha384,
}

impl Mac {
    const fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    const fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha384 => hmac::HMAC_SHA384,
        }
    }
}

impl Algorithm {
    /// The MAC key length in bytes, the MAC's length (RFC 5246 §6.3).
    #[must_use]
    pub const fn mac_key_len(&self) -> usize {
        self.mac.len()
    }

    /// The cipher key length in bytes.
    #[must_use]
    pub const fn enc_key_len(&self) -> usize {
        self.cipher.key_len()
    }

    /// The explicit IV's length, the cipher's block: 16, or 8 for Triple DES.
    #[must_use]
    pub const fn record_iv_len(&self) -> usize {
        self.cipher.block_len()
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Algorithm")
            .field("cipher", self.cipher.id())
            .field("mac", &self.mac)
            .finish()
    }
}

macro_rules! algorithms {
    ($($(#[$doc:meta])* $name:ident: $cipher:ident, $mac:ident;)*) => {$(
        $(#[$doc])*
        pub static $name: Algorithm = Algorithm { cipher: &cipher::$cipher, mac: Mac::$mac };
    )*};
}

algorithms! {
    /// AES-128-CBC with HMAC-SHA-1, as in `TLS_*_WITH_AES_128_CBC_SHA`
    /// (RFC 5246).
    AES_128_CBC_SHA: AES_128, Sha1;
    /// AES-256-CBC with HMAC-SHA-1, as in `TLS_*_WITH_AES_256_CBC_SHA`.
    AES_256_CBC_SHA: AES_256, Sha1;
    /// AES-128-CBC with HMAC-SHA-256, as in `TLS_*_WITH_AES_128_CBC_SHA256`.
    AES_128_CBC_SHA256: AES_128, Sha256;
    /// AES-256-CBC with HMAC-SHA-256, as in `TLS_*_WITH_AES_256_CBC_SHA256`.
    AES_256_CBC_SHA256: AES_256, Sha256;
    /// Camellia-128-CBC with HMAC-SHA-1 (RFC 5932).
    CAMELLIA_128_CBC_SHA: CAMELLIA_128, Sha1;
    /// Camellia-256-CBC with HMAC-SHA-1 (RFC 5932).
    CAMELLIA_256_CBC_SHA: CAMELLIA_256, Sha1;
    /// Camellia-128-CBC with HMAC-SHA-256 (RFC 5932).
    CAMELLIA_128_CBC_SHA256: CAMELLIA_128, Sha256;
    /// Camellia-256-CBC with HMAC-SHA-256 (RFC 5932).
    CAMELLIA_256_CBC_SHA256: CAMELLIA_256, Sha256;
    /// AES-256-CBC with HMAC-SHA-384, as in `TLS_*_WITH_AES_256_CBC_SHA384`
    /// (RFC 5289).
    AES_256_CBC_SHA384: AES_256, Sha384;
    /// Camellia-256-CBC with HMAC-SHA-384 (RFC 6367).
    CAMELLIA_256_CBC_SHA384: CAMELLIA_256, Sha384;
    /// ARIA-128-CBC with HMAC-SHA-256 (RFC 6209).
    ARIA_128_CBC_SHA256: ARIA_128, Sha256;
    /// ARIA-256-CBC with HMAC-SHA-384 (RFC 6209).
    ARIA_256_CBC_SHA384: ARIA_256, Sha384;
    /// SEED-CBC with HMAC-SHA-1 (RFC 4162).
    SEED_CBC_SHA: SEED, Sha1;
    /// Triple DES (3TDEA) in CBC with HMAC-SHA-1, as in
    /// `TLS_*_WITH_3DES_EDE_CBC_SHA`: see the module's security note.
    DES_EDE3_CBC_SHA: DES_EDE3_FOR_LEGACY_USE_ONLY, Sha1;
}

/// What the MAC covers besides the fragment (RFC 5246 §6.2.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The record's sequence number.
    pub seq: u64,
    /// `ContentType`.
    pub content_type: u8,
    /// `ProtocolVersion`, e.g. `0x0303` for TLS 1.2.
    pub version: u16,
}

impl Header {
    /// The MAC's prefix for a `len`-byte fragment.
    fn bytes(self, len: u64) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        let [_, _, _, _, _, _, len_hi, len_lo] = len.to_be_bytes();
        let [v_hi, v_lo] = self.version.to_be_bytes();
        let parts = self.seq.to_be_bytes().into_iter();
        let parts = parts.chain([self.content_type, v_hi, v_lo, len_hi, len_lo]);
        out.iter_mut().zip(parts).for_each(|(o, p)| *o = p);
        out
    }
}

/// The MAC key, raw: the opener's constant-time HMAC needs its pads.
struct MacKey {
    bytes: Zeroizing<[u8; MAX_MAC_LEN]>,
    len: usize,
}

impl MacKey {
    fn new(algorithm: &Algorithm, key: &[u8]) -> Result<Self, Unspecified> {
        let len = algorithm.mac_key_len();
        if key.len() != len {
            return Err(Unspecified);
        }
        let mut bytes = Zeroizing([0; MAX_MAC_LEN]);
        bytes.iter_mut().zip(key).for_each(|(b, &k)| *b = k);
        Ok(Self { bytes, len })
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// A key for sealing one direction's records.
pub struct SealingKey {
    algorithm: &'static Algorithm,
    mac: hmac::Key,
    cipher: EncryptingKey,
}

impl SealingKey {
    /// A key from the key block's `MAC_write_key` and `write_key`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for a wrong key length, or a Triple DES key whose
    /// parts are equal.
    pub fn new(
        algorithm: &'static Algorithm,
        mac_key: &[u8],
        enc_key: &[u8],
    ) -> Result<Self, Unspecified> {
        if mac_key.len() != algorithm.mac_key_len() {
            return Err(Unspecified);
        }
        scrubbed::<{ stack::CIPHER_KEY }, _>(|| {
            Ok(Self {
                algorithm,
                mac: hmac::Key::new(algorithm.mac.hmac(), mac_key),
                cipher: EncryptingKey::cbc(UnboundCipherKey::new(algorithm.cipher, enc_key)?)?,
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// The length of a sealed `plaintext_len`-byte fragment: the explicit
    /// IV, then the fragment, MAC and padding in whole blocks.
    #[must_use]
    pub const fn sealed_len(&self, plaintext_len: usize) -> usize {
        let block = self.algorithm.record_iv_len();
        let unpadded = plaintext_len
            .saturating_add(self.algorithm.mac.len())
            .saturating_add(1);
        block.saturating_add(round_up(unpadded, block))
    }

    /// Seals `plaintext` into `out`, which must be [`Self::sealed_len`]
    /// bytes, with an IV from `rng`. The padding is the shortest.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `out` has the wrong length, `plaintext` exceeds
    /// 65535 bytes, or `rng` fails.
    pub fn seal(
        &self,
        rng: &dyn SecureRandom,
        header: Header,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), Unspecified> {
        let len = u16::try_from(plaintext.len()).map_err(|_| Unspecified)?;
        if out.len() != self.sealed_len(plaintext.len()) {
            return Err(Unspecified);
        }
        scrubbed::<{ stack::OP }, _>(|| {
            let iv_len = self.algorithm.record_iv_len();
            let (iv, body) = out.split_at_mut_checked(iv_len).ok_or(Unspecified)?;
            rng.fill(iv)?;
            let (fragment, rest) = body
                .split_at_mut_checked(plaintext.len())
                .ok_or(Unspecified)?;
            fragment.copy_from_slice(plaintext);

            let mut ctx = hmac::Context::with_key(&self.mac);
            ctx.update(&header.bytes(u64::from(len)));
            ctx.update(plaintext);
            let tag = ctx.sign();
            let (mac, padding) = rest
                .split_at_mut_checked(self.algorithm.mac.len())
                .ok_or(Unspecified)?;
            mac.iter_mut().zip(tag.as_ref()).for_each(|(m, &t)| *m = t);
            // Each padding byte, and the length byte, is the padding's length.
            let pad = u8::try_from(padding.len().wrapping_sub(1)).map_err(|_| Unspecified)?;
            padding.fill(pad);

            let context = match iv_len {
                16 => EncryptionContext::Iv128(array::<16>(iv)?.into()),
                _ => EncryptionContext::Iv64(array::<8>(iv)?.into()),
            };
            self.cipher.less_safe_encrypt(body, context).map(drop)
        })
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A key for opening one direction's records.
pub struct OpeningKey {
    algorithm: &'static Algorithm,
    mac: MacKey,
    cipher: DecryptingKey,
}

impl OpeningKey {
    /// A key from the key block's `MAC_write_key` and `write_key`.
    ///
    /// # Errors
    ///
    /// As [`SealingKey::new`].
    pub fn new(
        algorithm: &'static Algorithm,
        mac_key: &[u8],
        enc_key: &[u8],
    ) -> Result<Self, Unspecified> {
        scrubbed::<{ stack::CIPHER_KEY }, _>(|| {
            Ok(Self {
                algorithm,
                mac: MacKey::new(algorithm, mac_key)?,
                cipher: DecryptingKey::cbc(UnboundCipherKey::new(algorithm.cipher, enc_key)?)?,
            })
        })
    }

    /// The algorithm of this key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }

    /// Opens `record`, the explicit IV then the ciphertext, in place, and
    /// returns the fragment within it. Takes the same time for every record
    /// of a given length, valid or not.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for a bad MAC or padding, or a length that is not a
    /// whole number of blocks holding at least a MAC and a padding byte.
    pub fn open_in_place<'a>(
        &self,
        header: Header,
        record: &'a mut [u8],
    ) -> Result<&'a mut [u8], Unspecified> {
        let iv_len = self.algorithm.record_iv_len();
        let mac_len = self.algorithm.mac.len();
        let (iv, body) = record.split_at_mut_checked(iv_len).ok_or(Unspecified)?;
        let min_len = round_up(mac_len.wrapping_add(1), iv_len);
        if body.len() < min_len || round_up(body.len(), iv_len) != body.len() {
            return Err(Unspecified);
        }
        let context = match iv_len {
            16 => DecryptionContext::Iv128(array::<16>(iv)?.into()),
            _ => DecryptionContext::Iv64(array::<8>(iv)?.into()),
        };
        self.cipher.decrypt(body, context)?;

        let len = scrubbed::<{ stack::OP }, _>(|| self.check(header, body)).ok_or(Unspecified)?;
        body.get_mut(..len).ok_or(Unspecified)
    }

    /// The fragment's length if the padding and MAC of the decrypted `body`
    /// are good, in constant time but for the verdict.
    fn check(&self, header: Header, body: &[u8]) -> Option<usize> {
        let mac_len = self.algorithm.mac.len();
        let body_len = wide(body.len());
        // The fragment's longest and shortest possible lengths, both public.
        let max = body.len().wrapping_sub(mac_len).wrapping_sub(1);
        let min = body.len().saturating_sub(MAX_PADDING.wrapping_add(mac_len));

        let pad_byte = body.last().copied().unwrap_or_default();
        let pad = u64::from(pad_byte);
        let mut good = lt(
            pad.wrapping_add(1).wrapping_add(wide(mac_len)),
            body_len.wrapping_add(1),
        );
        for (i, &b) in body.iter().rev().take(MAX_PADDING).enumerate() {
            let in_padding = lt(wide(i), pad.wrapping_add(1));
            let mismatch = Choice::from_bit(Choice::equal(b, pad_byte).bit() ^ 1);
            good = and(good, Choice::from_bit(and(in_padding, mismatch).bit() ^ 1));
        }
        // A bad padding counts as none, so the MAC still runs over `max`.
        let pad = pad & u64::from(good.mask());
        let len = body_len
            .wrapping_sub(pad)
            .wrapping_sub(1)
            .wrapping_sub(wide(mac_len));

        let message = Message {
            header: header.bytes(len),
            fragment: body.get(..max).unwrap_or_default(),
            min,
            len,
        };
        let mut expected = Zeroizing([0u8; MAX_MAC_LEN]);
        let expected_mac = expected.get_mut(..mac_len).unwrap_or_default();
        let key = self.mac.as_slice();
        match self.algorithm.mac {
            Mac::Sha1 => ct_hmac(sha1::compress_blocks, sha1::IV, key, &message, expected_mac),
            Mac::Sha256 => ct_hmac(
                sha2::compress256_blocks,
                sha2::SHA256_IV,
                key,
                &message,
                expected_mac,
            ),
            Mac::Sha384 => ct_hmac(
                sha2::compress512_blocks,
                sha2::SHA384_IV,
                key,
                &message,
                expected_mac,
            ),
        }

        // The MAC at the secret `len`, one masked pass per possible start.
        let mut received = Zeroizing([0u8; MAX_MAC_LEN]);
        for start in min..=max {
            let here = Choice::is_zero(wide(start) ^ len).mask();
            let mac = body.get(start..).unwrap_or_default();
            for (r, &m) in received.iter_mut().zip(mac).take(mac_len) {
                *r |= m & here;
            }
        }

        let mac_ok = ct::bytes_equal(
            expected.get(..mac_len).unwrap_or_default(),
            received.get(..mac_len).unwrap_or_default(),
        );
        if !and(good, mac_ok).declassify() {
            return None;
        }
        let mut len = len;
        ct::declassify(&mut len);
        usize::try_from(len).ok()
    }
}

impl fmt::Debug for OpeningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningKey")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// `x` rounded up to a multiple of `block`, a power of two.
const fn round_up(x: usize, block: usize) -> usize {
    let mask = block.wrapping_sub(1);
    x.saturating_add(mask) & !mask
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Unspecified> {
    bytes.try_into().map_err(|_| Unspecified)
}

/// Lossless: `usize` is at most 64 bits on every target.
fn wide(x: usize) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}

/// The inner hash's input after the ipad block: `header || fragment[..len]`
/// for a secret `len` in `min..=fragment.len()`.
struct Message<'a> {
    header: [u8; HEADER_LEN],
    fragment: &'a [u8],
    min: usize,
    len: u64,
}

/// 1 if `a < b`, for `a` and `b` below `2^63`.
fn lt(a: u64, b: u64) -> Choice {
    let [low, ..] = (a.wrapping_sub(b) >> 63).to_le_bytes();
    Choice::from_bit(low)
}

fn and(a: Choice, b: Choice) -> Choice {
    Choice::from_bit(a.bit() & b.bit())
}

/// A Merkle–Damgård state word: SHA-1's and SHA-256's `u32`, SHA-384's
/// `u64`.
trait Word: Copy + Default + core::ops::BitAnd<Output = Self> + core::ops::BitOrAssign {
    const BYTES: usize;
    /// All ones if `choice` is set, else zero.
    fn mask(choice: Choice) -> Self;
    /// The word big-endian into `out`, as far as it reaches.
    fn put_be(self, out: &mut [u8]);
}

impl Word for u32 {
    const BYTES: usize = 4;
    fn mask(choice: Choice) -> Self {
        0u32.wrapping_sub(Self::from(choice.bit()))
    }
    fn put_be(self, out: &mut [u8]) {
        out.iter_mut()
            .zip(self.to_be_bytes())
            .for_each(|(o, b)| *o = b);
    }
}

impl Word for u64 {
    const BYTES: usize = 8;
    fn mask(choice: Choice) -> Self {
        0u64.wrapping_sub(Self::from(choice.bit()))
    }
    fn put_be(self, out: &mut [u8]) {
        out.iter_mut()
            .zip(self.to_be_bytes())
            .for_each(|(o, b)| *o = b);
    }
}

/// The state big-endian into `out`, truncated to its length (SHA-384).
fn put_state<W: Word>(state: &[W], mut out: &mut [u8]) {
    for &w in state {
        let mid = out.len().min(W::BYTES);
        let (chunk, rest) = core::mem::take(&mut out).split_at_mut(mid);
        w.put_be(chunk);
        out = rest;
    }
}

/// HMAC (RFC 2104) of `message` into `out`, `out.len()` being the hash's
/// output length. The blocks every possible `len` fills are hashed as they
/// are; the rest, up to the longest `len`'s last block, are built under
/// masks, with the end marker and length where the real `len` puts them,
/// and all compressed, keeping the state after its last block. So the work
/// depends only on `min` and the fragment's length.
///
/// `B` is the block; its length field is `B / 8` bytes (FIPS 180-4 §5.1),
/// of which the low 8 hold the bit count.
fn ct_hmac<W: Word, const N: usize, const B: usize>(
    compress: fn(&mut [W; N], &[[u8; B]]),
    iv: [W; N],
    key: &[u8],
    message: &Message<'_>,
    out: &mut [u8],
) {
    let Message {
        header,
        fragment,
        min,
        len,
    } = *message;
    let shift = B.trailing_zeros();
    let len_field = B >> 3;
    let pad = |byte: u8| {
        let mut block = [byte; B];
        block.iter_mut().zip(key).for_each(|(b, &k)| *b ^= k);
        block
    };
    let mut ipad = pad(0x36);
    let mut inner = iv;
    compress(&mut inner, &[ipad]);
    ipad.zeroize();

    // Offsets past the ipad block: the message is `header || fragment`.
    let byte_at = |at: usize| {
        let byte = at
            .checked_sub(HEADER_LEN)
            .map_or_else(|| header.get(at), |i| fragment.get(i));
        byte.copied().unwrap_or_default()
    };
    let end = wide(HEADER_LEN).wrapping_add(len);
    let last = end.wrapping_add(wide(len_field)) >> shift;
    let bits = wide(B).wrapping_add(end).wrapping_mul(8).to_be_bytes();

    let public = HEADER_LEN.wrapping_add(min) >> shift;
    let blocks = HEADER_LEN
        .wrapping_add(fragment.len())
        .wrapping_add(len_field)
        >> shift;
    let mut block = [0u8; B];
    for i in 0..public {
        for (j, b) in block.iter_mut().enumerate() {
            *b = byte_at(i.wrapping_mul(B).wrapping_add(j));
        }
        compress(&mut inner, &[block]);
    }
    let mut state = [W::default(); N];
    for i in public..=blocks {
        for (j, b) in block.iter_mut().enumerate() {
            let at = i.wrapping_mul(B).wrapping_add(j);
            let data = lt(wide(at), end).mask();
            let marker = Choice::is_zero(wide(at) ^ end).mask();
            *b = (byte_at(at) & data) | (0x80 & marker);
        }
        let is_last = Choice::is_zero(wide(i) ^ last);
        for (b, &l) in block.iter_mut().skip(B.saturating_sub(8)).zip(&bits) {
            *b |= l & is_last.mask();
        }
        compress(&mut inner, &[block]);
        let keep = W::mask(is_last);
        for (s, &w) in state.iter_mut().zip(&inner) {
            *s |= w & keep;
        }
    }
    block.zeroize();
    overwrite(&mut inner, [W::default(); N]);

    // The outer hash: one block for the opad, one for the inner digest and
    // its padding (at most 48 + 17 bytes).
    let mut opad = pad(0x5c);
    let mut outer = iv;
    compress(&mut outer, &[opad]);
    opad.zeroize();
    let digest_len = out.len();
    let mut last_block = [0u8; B];
    put_state(&state, last_block.get_mut(..digest_len).unwrap_or_default());
    if let Some(b) = last_block.get_mut(digest_len) {
        *b = 0x80;
    }
    let outer_bits = wide(B.wrapping_add(digest_len)).wrapping_mul(8);
    let tail = last_block.iter_mut().skip(B.saturating_sub(8));
    tail.zip(outer_bits.to_be_bytes()).for_each(|(b, l)| *b = l);
    compress(&mut outer, &[last_block]);
    last_block.zeroize();
    overwrite(&mut state, [W::default(); N]);

    put_state(&outer, out);
    overwrite(&mut outer, [W::default(); N]);
}

#[cfg(test)]
mod tests;
