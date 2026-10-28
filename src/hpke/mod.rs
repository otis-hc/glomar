//! Hybrid Public Key Encryption: HPKE (RFC 9180, draft-ietf-hpke-hpke-05)
//! in base and PSK modes, with the post-quantum KEMs and SHA-3 KDFs of
//! draft-ietf-hpke-pq-05.
//!
//! Every [`Kem`], [`Kdf`] and [`Aead`] combines into a [`Suite`]:
//!
//! - [`Kem`]: DHKEM with P-256, P-384, P-521, X25519 and X448 (RFC 9180);
//!   ML-KEM-512, ML-KEM-768 and ML-KEM-1024, and the hybrids MLKEM768-P256,
//!   MLKEM1024-P384 and MLKEM768-X25519 (X-Wing) (draft-ietf-hpke-pq-05).
//! - [`Kdf`]: HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512 (RFC 9180);
//!   SHAKE128, SHAKE256, `TurboSHAKE128` and `TurboSHAKE256`, single-stage
//!   (draft-ietf-hpke-pq-05).
//! - [`Aead`]: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and export-only.
//!
//! The authenticated modes are left out: draft-ietf-hpke-hpke-05 drops them,
//! and no post-quantum KEM has them. So is `DeriveKeyPair`.
//!
//! Keys, `enc` and secrets live in fixed-size buffers, so no allocator is
//! needed. Errors are [`Unspecified`], so a failure reveals nothing.
//!
//! # Example
//!
//! ```
//! use tachyon_crypto::hpke::{Aead, Kdf, Kem, Suite};
//!
//! let suite = Suite::new(Kem::MlKem768X25519, Kdf::HkdfSha256, Aead::Aes128Gcm);
//! let (public_key, private_key) = suite.generate_key_pair()?;
//!
//! let (enc, mut sender) = suite.setup_sender(public_key.as_ref(), b"info", None)?;
//! let mut message = b"hello".to_vec();
//! sender.seal_in_place_append_tag(b"aad", &mut message)?;
//!
//! let mut recipient =
//!     suite.setup_recipient(enc.as_ref(), private_key.as_ref(), b"info", None)?;
//! assert_eq!(recipient.open_in_place(b"aad", &mut message)?, b"hello");
//!
//! let (mut ours, mut theirs) = ([0; 32], [0; 32]);
//! sender.export(b"context", &mut ours)?;
//! recipient.export(b"context", &mut theirs)?;
//! assert_eq!(ours, theirs);
//! # Ok::<(), tachyon_crypto::error::Unspecified>(())
//! ```

mod kem;
mod key_schedule;
#[cfg(test)]
mod tests;

use crate::aead;
use crate::error::Unspecified;
use crate::platform::hex::Hex;
use crate::platform::zeroize::Zeroize;
use crate::weierstrass::MAX_POINT_LEN;
use crate::{digest, field};
use core::fmt;

const MAX_PUBLIC_KEY_LEN: usize = crate::kem::MAX_EK_LEN;
const MAX_ENC_LEN: usize = crate::kem::MAX_CT_LEN;
/// A P-521 scalar; ML-KEM's seed is 64 bytes, the hybrids' 32.
const MAX_PRIVATE_KEY_LEN: usize = field::MAX_LEN;
/// `Nh`, and DHKEM's `Nsecret`.
const MAX_NH: usize = digest::MAX_OUTPUT_LEN;

const _: () = assert!(MAX_PUBLIC_KEY_LEN >= MAX_POINT_LEN && MAX_ENC_LEN >= MAX_POINT_LEN);
const _: () = assert!(MAX_PRIVATE_KEY_LEN >= crate::kem::MAX_SEED_LEN);

/// An HPKE KEM, by its IANA name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kem {
    /// `DHKEM(P-256, HKDF-SHA256)`, `0x0010` (RFC 9180).
    DhKemP256,
    /// `DHKEM(P-384, HKDF-SHA384)`, `0x0011` (RFC 9180).
    DhKemP384,
    /// `DHKEM(P-521, HKDF-SHA512)`, `0x0012` (RFC 9180).
    DhKemP521,
    /// `DHKEM(X25519, HKDF-SHA256)`, `0x0020` (RFC 9180).
    DhKemX25519,
    /// `DHKEM(X448, HKDF-SHA512)`, `0x0021` (RFC 9180).
    DhKemX448,
    /// `ML-KEM-512`, `0x0040` (draft-ietf-hpke-pq-05): prefer ML-KEM-768 or
    /// a hybrid, as that draft advises.
    MlKem512,
    /// `ML-KEM-768`, `0x0041` (draft-ietf-hpke-pq-05).
    MlKem768,
    /// `ML-KEM-1024`, `0x0042` (draft-ietf-hpke-pq-05).
    MlKem1024,
    /// `MLKEM768-P256`, `0x0050` (draft-ietf-hpke-pq-05).
    MlKem768P256,
    /// `MLKEM1024-P384`, `0x0051` (draft-ietf-hpke-pq-05).
    MlKem1024P384,
    /// `MLKEM768-X25519`, X-Wing, `0x647a` (draft-ietf-hpke-pq-05).
    MlKem768X25519,
}

/// An HPKE KDF, by its IANA name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kdf {
    /// `HKDF-SHA256`, `0x0001` (RFC 9180).
    HkdfSha256,
    /// `HKDF-SHA384`, `0x0002` (RFC 9180).
    HkdfSha384,
    /// `HKDF-SHA512`, `0x0003` (RFC 9180).
    HkdfSha512,
    /// `SHAKE128`, `0x0010` (draft-ietf-hpke-pq-05).
    Shake128,
    /// `SHAKE256`, `0x0011` (draft-ietf-hpke-pq-05).
    Shake256,
    /// `TurboSHAKE128`, `0x0012` (draft-ietf-hpke-pq-05, RFC 9861).
    TurboShake128,
    /// `TurboSHAKE256`, `0x0013` (draft-ietf-hpke-pq-05, RFC 9861).
    TurboShake256,
}

/// An HPKE AEAD, by its IANA name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Aead {
    /// `AES-128-GCM`, `0x0001` (RFC 9180).
    Aes128Gcm,
    /// `AES-256-GCM`, `0x0002` (RFC 9180).
    Aes256Gcm,
    /// `ChaCha20Poly1305`, `0x0003` (RFC 9180).
    ChaCha20Poly1305,
    /// `Export-only`, `0xffff` (RFC 9180): its contexts only export.
    ExportOnly,
}

impl Kem {
    /// Every KEM.
    pub const ALL: [Self; 11] = [
        Self::DhKemP256,
        Self::DhKemP384,
        Self::DhKemP521,
        Self::DhKemX25519,
        Self::DhKemX448,
        Self::MlKem512,
        Self::MlKem768,
        Self::MlKem1024,
        Self::MlKem768P256,
        Self::MlKem1024P384,
        Self::MlKem768X25519,
    ];

    /// The KEM with the IANA identifier `id`, if tachyon has it.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kem| kem.id() == id)
    }
}

impl Kdf {
    /// Every KDF.
    pub const ALL: [Self; 7] = [
        Self::HkdfSha256,
        Self::HkdfSha384,
        Self::HkdfSha512,
        Self::Shake128,
        Self::Shake256,
        Self::TurboShake128,
        Self::TurboShake256,
    ];

    /// The KDF with the IANA identifier `id`, if tachyon has it.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kdf| kdf.id() == id)
    }
}

impl Aead {
    /// Every AEAD, export-only last.
    pub const ALL: [Self; 4] = [
        Self::Aes128Gcm,
        Self::Aes256Gcm,
        Self::ChaCha20Poly1305,
        Self::ExportOnly,
    ];

    /// The AEAD with the IANA identifier `id`, if tachyon has it.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|aead| aead.id() == id)
    }

    /// The IANA HPKE AEAD identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
            Self::ExportOnly => 0xffff,
        }
    }

    const fn algorithm(self) -> Option<&'static aead::Algorithm> {
        match self {
            Self::Aes128Gcm => Some(&aead::AES_128_GCM),
            Self::Aes256Gcm => Some(&aead::AES_256_GCM),
            Self::ChaCha20Poly1305 => Some(&aead::CHACHA20_POLY1305),
            Self::ExportOnly => None,
        }
    }
}

/// An HPKE suite: any [`Kem`], [`Kdf`] and [`Aead`].
///
/// A post-quantum KEM's private key is its seed, its public key its
/// encapsulation key (draft-ietf-hpke-pq-05).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    kem: Kem,
    kdf: Kdf,
    aead: Aead,
}

impl Suite {
    /// The suite of `kem`, `kdf` and `aead`.
    #[must_use]
    pub const fn new(kem: Kem, kdf: Kdf, aead: Aead) -> Self {
        Self { kem, kdf, aead }
    }

    /// The suite's KEM.
    #[must_use]
    pub const fn kem(self) -> Kem {
        self.kem
    }

    /// The suite's KDF.
    #[must_use]
    pub const fn kdf(self) -> Kdf {
        self.kdf
    }

    /// The suite's AEAD.
    #[must_use]
    pub const fn aead(self) -> Aead {
        self.aead
    }

    /// A fresh key pair for the suite's KEM.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the random number generator fails.
    pub fn generate_key_pair(self) -> Result<(PublicKey, PrivateKey), Unspecified> {
        self.kem.generate_key_pair()
    }

    /// `SetupBaseS` or, with `psk`, `SetupPSKS`: encapsulates a secret to
    /// `recipient`'s public key. Send the returned `enc` to the recipient.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `recipient` is not a valid public key, the random
    /// number generator fails, or (single-stage KDFs) `info` or the PSK is
    /// longer than 65535 bytes.
    pub fn setup_sender(
        self,
        recipient: &[u8],
        info: &[u8],
        psk: Option<Psk<'_>>,
    ) -> Result<(EncapsulatedKey, SenderContext), Unspecified> {
        let (shared_secret, enc) = self.kem.encap(recipient)?;
        let context = key_schedule::key_schedule(self, shared_secret.as_ref(), info, psk)?;
        Ok((enc, SenderContext(context)))
    }

    /// `SetupBaseR` or, with `psk`, `SetupPSKR`: decapsulates the sender's
    /// `enc` with `private_key`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `enc` or `private_key` is malformed, or as
    /// [`Self::setup_sender`]. A wrong PSK, or a forged ML-KEM `enc`, is
    /// only caught when a message fails to open.
    pub fn setup_recipient(
        self,
        enc: &[u8],
        private_key: &[u8],
        info: &[u8],
        psk: Option<Psk<'_>>,
    ) -> Result<RecipientContext, Unspecified> {
        let shared_secret = self.kem.decap(enc, private_key)?;
        let context = key_schedule::key_schedule(self, shared_secret.as_ref(), info, psk)?;
        Ok(RecipientContext(context))
    }

    /// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
    const fn suite_id(self) -> [u8; 10] {
        let [kem0, kem1] = self.kem.id().to_be_bytes();
        let [kdf0, kdf1] = self.kdf.id().to_be_bytes();
        let [aead0, aead1] = self.aead.id().to_be_bytes();
        [b'H', b'P', b'K', b'E', kem0, kem1, kdf0, kdf1, aead0, aead1]
    }
}

/// A pre-shared key and its identifier, for PSK mode.
#[derive(Clone, Copy)]
pub struct Psk<'a> {
    key: &'a [u8],
    id: &'a [u8],
}

impl<'a> Psk<'a> {
    /// The PSK `key`, known to both parties as `id`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `key` is shorter than 32 bytes (RFC 9180 §5.1.2
    /// asks for 32 bytes of entropy), or `id` is empty.
    pub const fn new(key: &'a [u8], id: &'a [u8]) -> Result<Self, Unspecified> {
        if key.len() < 32 || id.is_empty() {
            return Err(Unspecified);
        }
        Ok(Self { key, id })
    }
}

impl fmt::Debug for Psk<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Psk")
            .field("id", &Hex(self.id))
            .finish_non_exhaustive()
    }
}

/// Up to `N` bytes. Wiped on drop (best effort).
#[derive(Clone)]
struct Bytes<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Bytes<N> {
    /// `len` zero bytes.
    const fn zeroed(len: usize) -> Result<Self, Unspecified> {
        if len > N {
            return Err(Unspecified);
        }
        Ok(Self { bytes: [0; N], len })
    }

    fn from_slice(bytes: &[u8]) -> Result<Self, Unspecified> {
        let mut copy = Self::zeroed(bytes.len())?;
        copy.as_mut().copy_from_slice(bytes);
        Ok(copy)
    }
}

impl<const N: usize> AsRef<[u8]> for Bytes<N> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl<const N: usize> AsMut<[u8]> for Bytes<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }
}

impl<const N: usize> Drop for Bytes<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

macro_rules! byte_strings {
    ($($(#[$doc:meta])* $name:ident($max:ident), secret: $secret:literal;)+) => {$(
        $(#[$doc])*
        pub struct $name(Bytes<$max>);

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.0.as_ref()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut debug = f.debug_tuple(stringify!($name));
                if $secret {
                    debug.finish_non_exhaustive()
                } else {
                    debug.field(&Hex(self.as_ref())).finish()
                }
            }
        }
    )+};
}

byte_strings! {
    /// A recipient's public key, serialized (`SerializePublicKey`).
    PublicKey(MAX_PUBLIC_KEY_LEN), secret: false;
    /// A recipient's private key, serialized (`SerializePrivateKey`). Wiped
    /// on drop (best effort).
    PrivateKey(MAX_PRIVATE_KEY_LEN), secret: true;
    /// The encapsulated key, `enc`, that the sender sends the recipient.
    EncapsulatedKey(MAX_ENC_LEN), secret: false;
}

/// The sender's encryption context (RFC 9180 §5.2): seals messages in
/// order, and exports secrets.
pub struct SenderContext(Context);

impl SenderContext {
    /// Encrypts `in_out` in place and appends the tag, under the next
    /// sequence number.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] for an export-only suite, once the sequence numbers
    /// are spent, or if `in_out` is longer than the AEAD allows.
    pub fn seal_in_place_append_tag<InOut>(
        &mut self,
        aad: &[u8],
        in_out: &mut InOut,
    ) -> Result<(), Unspecified>
    where
        InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
    {
        let nonce = self.0.nonce()?;
        self.0
            .key()?
            .seal_in_place_append_tag(nonce, aead::Aad::from(aad), in_out)?;
        self.0.advance();
        Ok(())
    }

    /// Encrypts `in_out` in place and returns the tag, under the next
    /// sequence number.
    ///
    /// # Errors
    ///
    /// As [`Self::seal_in_place_append_tag`].
    pub fn seal_in_place_separate_tag(
        &mut self,
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<aead::Tag, Unspecified> {
        let nonce = self.0.nonce()?;
        let tag = self
            .0
            .key()?
            .seal_in_place_separate_tag(nonce, aead::Aad::from(aad), in_out)?;
        self.0.advance();
        Ok(tag)
    }

    /// `Context.Export`: fills `out` with a secret bound to
    /// `exporter_context`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `out` is longer than the KDF can derive.
    pub fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        self.0.export(exporter_context, out)
    }
}

impl fmt::Debug for SenderContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SenderContext").field(&self.0).finish()
    }
}

/// The recipient's encryption context (RFC 9180 §5.2): opens messages in
/// order, and exports secrets.
pub struct RecipientContext(Context);

impl RecipientContext {
    /// Authenticates and decrypts `in_out` (ciphertext then tag) in place
    /// under the next sequence number, returning the plaintext. A message
    /// that fails to open does not use the sequence number up.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if authentication fails (`in_out` is then zeroed),
    /// for an export-only suite, or once the sequence numbers are spent.
    pub fn open_in_place<'in_out>(
        &mut self,
        aad: &[u8],
        in_out: &'in_out mut [u8],
    ) -> Result<&'in_out mut [u8], Unspecified> {
        let nonce = self.0.nonce()?;
        let plaintext = self
            .0
            .key()?
            .open_in_place(nonce, aead::Aad::from(aad), in_out)?;
        self.0.advance();
        Ok(plaintext)
    }

    /// As [`SenderContext::export`].
    ///
    /// # Errors
    ///
    /// As [`SenderContext::export`].
    pub fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        self.0.export(exporter_context, out)
    }
}

impl fmt::Debug for RecipientContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RecipientContext").field(&self.0).finish()
    }
}

/// RFC 9180 §5.2. Wiped on drop (best effort).
struct Context {
    suite: Suite,
    /// `None` for export-only.
    key: Option<aead::LessSafeKey>,
    base_nonce: [u8; aead::NONCE_LEN],
    seq: u64,
    exporter_secret: Bytes<MAX_NH>,
}

impl Context {
    fn key(&self) -> Result<&aead::LessSafeKey, Unspecified> {
        self.key.as_ref().ok_or(Unspecified)
    }

    /// `base_nonce XOR I2OSP(seq, Nn)`. `u64::MAX` is never used, so
    /// [`Self::advance`] cannot wrap.
    fn nonce(&self) -> Result<aead::Nonce, Unspecified> {
        if self.seq == u64::MAX {
            return Err(Unspecified);
        }
        let mut nonce = self.base_nonce;
        for (byte, seq) in nonce.iter_mut().rev().zip(self.seq.to_le_bytes()) {
            *byte ^= seq;
        }
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }

    const fn advance(&mut self) {
        self.seq = self.seq.saturating_add(1);
    }

    fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        key_schedule::export(
            self.suite,
            self.exporter_secret.as_ref(),
            exporter_context,
            out,
        )
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        self.base_nonce.zeroize();
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("suite", &self.suite)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}
