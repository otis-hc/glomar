//! HPKE (RFC 9180, draft-ietf-hpke-hpke-05) in base mode, for Encrypted
//! Client Hello.
//!
//! Every registered KEM, KDF and AEAD tachyon can build, in every
//! combination: [`ALL_SUPPORTED_SUITES`], or one [`Suite`] at a time.
//!
//! - [`Kem`]: DHKEM with P-256, P-384, P-521, X25519 and X448 (RFC 9180);
//!   ML-KEM-512, ML-KEM-768 and ML-KEM-1024, and the hybrids MLKEM768-P256,
//!   MLKEM1024-P384 and MLKEM768-X25519 (X-Wing) (draft-ietf-hpke-pq-05).
//! - [`Kdf`]: HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512 (RFC 9180);
//!   SHAKE128, SHAKE256, `TurboSHAKE128` and `TurboSHAKE256`, single-stage
//!   (draft-ietf-hpke-pq-05).
//! - [`Aead`]: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
//!
//! # Example
//!
//! ```
//! use rustls::crypto::hpke::Hpke as _;
//! use tachyon_rustls::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128 as SUITE;
//!
//! let (public_key, private_key) = SUITE.generate_key_pair()?;
//! let (enc, ciphertext) = SUITE.seal(b"info", b"aad", b"hello", &public_key)?;
//! let plaintext = SUITE.open(&enc, b"info", b"aad", &ciphertext, &private_key)?;
//! assert_eq!(plaintext, b"hello");
//! # Ok::<(), rustls::Error>(())
//! ```

mod kem;
mod key_schedule;

use std::fmt;

use rustls::Error;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
// rustls exports HPKE's codepoints only from its unstable `internal` module.
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use tachyon_crypto::aead;
use zeroize::Zeroizing;

use key_schedule::{invalid_key, key_schedule};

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

/// An HPKE AEAD, by its IANA name. Export-only (`0xffff`) is left out, as
/// rustls's HPKE API has no exporter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Aead {
    /// `AES-128-GCM`, `0x0001` (RFC 9180).
    Aes128Gcm,
    /// `AES-256-GCM`, `0x0002` (RFC 9180).
    Aes256Gcm,
    /// `ChaCha20Poly1305`, `0x0003` (RFC 9180).
    ChaCha20Poly1305,
}

impl Aead {
    const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
        }
    }

    const fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

/// An HPKE suite in base mode: any [`Kem`], [`Kdf`] and [`Aead`].
///
/// A post-quantum KEM's private key is its seed, its public key its
/// encapsulation key (draft-ietf-hpke-pq-05).
///
/// # Example
///
/// ```
/// use rustls::crypto::hpke::Hpke as _;
/// use tachyon_rustls::hpke::{Aead, Kdf, Kem, Suite};
///
/// static SUITE: Suite = Suite::new(Kem::MlKem768X25519, Kdf::HkdfSha256, Aead::Aes128Gcm);
///
/// let (public_key, private_key) = SUITE.generate_key_pair()?;
/// let (enc, ciphertext) = SUITE.seal(b"info", b"aad", b"hello", &public_key)?;
/// let plaintext = SUITE.open(&enc, b"info", b"aad", &ciphertext, &private_key)?;
/// assert_eq!(plaintext, b"hello");
/// # Ok::<(), rustls::Error>(())
/// ```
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

    fn key_schedule(self, shared_secret: &[u8], info: &[u8]) -> Result<Context, Error> {
        let suite_id = [
            &b"HPKE"[..],
            &self.kem.id().to_be_bytes(),
            &self.kdf.id().to_be_bytes(),
            &self.aead.id().to_be_bytes(),
        ]
        .concat();
        let algorithm = self.aead.algorithm();
        let mut key = Zeroizing::new(vec![0; algorithm.key_len()]);
        let mut base_nonce = Zeroizing::new([0; aead::NONCE_LEN]);
        key_schedule(
            self.kdf,
            &suite_id,
            shared_secret,
            info,
            &mut key,
            base_nonce.as_mut(),
        )?;
        Ok(Context {
            key: aead::UnboundKey::new(algorithm, &key)
                .map(aead::LessSafeKey::new)
                .map_err(|_| invalid_key())?,
            base_nonce,
            seq: 0,
        })
    }
}

impl Hpke for Suite {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), Error> {
        let (shared_secret, enc) = self.kem.encap(&pub_key.0)?;
        let context = self.key_schedule(&shared_secret, info)?;
        Ok((EncapsulatedSecret(enc), Box::new(Sealer(context))))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        self.setup_opener(enc, info, secret_key)?
            .open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, Error> {
        let shared_secret = self.kem.decap(&enc.0, secret_key.secret_bytes())?;
        Ok(Box::new(Opener(self.key_schedule(&shared_secret, info)?)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        self.kem.generate_key_pair()
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::from(self.kem.id()),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::from(self.kdf.id()),
                aead_id: HpkeAead::from(self.aead.id()),
            },
        }
    }
}

const KEMS: [Kem; 11] = [
    Kem::DhKemP256,
    Kem::DhKemP384,
    Kem::DhKemP521,
    Kem::DhKemX25519,
    Kem::DhKemX448,
    Kem::MlKem512,
    Kem::MlKem768,
    Kem::MlKem1024,
    Kem::MlKem768P256,
    Kem::MlKem1024P384,
    Kem::MlKem768X25519,
];

const KDFS: [Kdf; 7] = [
    Kdf::HkdfSha256,
    Kdf::HkdfSha384,
    Kdf::HkdfSha512,
    Kdf::Shake128,
    Kdf::Shake256,
    Kdf::TurboShake128,
    Kdf::TurboShake256,
];

const AEADS: [Aead; 3] = [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305];

const SUITE_COUNT: usize = KEMS.len() * KDFS.len() * AEADS.len();

/// Every combination, by KEM, then KDF, then AEAD: an odometer over the
/// three lists, without indexing.
static SUITES: [Suite; SUITE_COUNT] = {
    let mut suites = [Suite::new(Kem::DhKemP256, Kdf::HkdfSha256, Aead::Aes128Gcm); SUITE_COUNT];
    let mut slots: &mut [Suite] = &mut suites;
    let (mut kems, mut kdfs, mut aeads): (&[Kem], &[Kdf], &[Aead]) = (&KEMS, &KDFS, &AEADS);
    while let (
        [slot, more_slots @ ..],
        [kem, more_kems @ ..],
        [kdf, more_kdfs @ ..],
        [aead, more_aeads @ ..],
    ) = (slots, kems, kdfs, aeads)
    {
        *slot = Suite::new(*kem, *kdf, *aead);
        slots = more_slots;
        (kems, kdfs, aeads) = match (more_aeads, more_kdfs) {
            ([_, ..], _) => (kems, kdfs, more_aeads),
            ([], [_, ..]) => (kems, more_kdfs, AEADS.as_slice()),
            ([], []) => (more_kems, KDFS.as_slice(), AEADS.as_slice()),
        };
    }
    suites
};

/// Every suite: each [`Kem`] with each [`Kdf`] and each [`Aead`], so any
/// ECH configuration that tachyon can serve is matched. The server's
/// configuration, not this order, picks the suite.
pub static ALL_SUPPORTED_SUITES: &[&dyn Hpke] = &{
    let mut all = [DH_KEM_P256_HKDF_SHA256_AES_128; SUITE_COUNT];
    let mut slots: &mut [&dyn Hpke] = &mut all;
    let mut suites: &[Suite] = &SUITES;
    while let ([slot, more_slots @ ..], [suite, more_suites @ ..]) = (slots, suites) {
        *slot = suite;
        (slots, suites) = (more_slots, more_suites);
    }
    all
};

/// The suites rustls's AWS-LC provider names: each DHKEM with its own KDF.
macro_rules! named {
    ($name:ident, $kem:ident, $kdf:ident, $aead:ident) => {
        #[doc = concat!("`", stringify!($name), "`, as in rustls's AWS-LC provider.")]
        pub static $name: &dyn Hpke = &Suite::new(Kem::$kem, Kdf::$kdf, Aead::$aead);
    };
}

named!(
    DH_KEM_P256_HKDF_SHA256_AES_128,
    DhKemP256,
    HkdfSha256,
    Aes128Gcm
);
named!(
    DH_KEM_P256_HKDF_SHA256_AES_256,
    DhKemP256,
    HkdfSha256,
    Aes256Gcm
);
named!(
    DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
    DhKemP256,
    HkdfSha256,
    ChaCha20Poly1305
);
named!(
    DH_KEM_P384_HKDF_SHA384_AES_128,
    DhKemP384,
    HkdfSha384,
    Aes128Gcm
);
named!(
    DH_KEM_P384_HKDF_SHA384_AES_256,
    DhKemP384,
    HkdfSha384,
    Aes256Gcm
);
named!(
    DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305,
    DhKemP384,
    HkdfSha384,
    ChaCha20Poly1305
);
named!(
    DH_KEM_P521_HKDF_SHA512_AES_128,
    DhKemP521,
    HkdfSha512,
    Aes128Gcm
);
named!(
    DH_KEM_P521_HKDF_SHA512_AES_256,
    DhKemP521,
    HkdfSha512,
    Aes256Gcm
);
named!(
    DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305,
    DhKemP521,
    HkdfSha512,
    ChaCha20Poly1305
);
named!(
    DH_KEM_X25519_HKDF_SHA256_AES_128,
    DhKemX25519,
    HkdfSha256,
    Aes128Gcm
);
named!(
    DH_KEM_X25519_HKDF_SHA256_AES_256,
    DhKemX25519,
    HkdfSha256,
    Aes256Gcm
);
named!(
    DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
    DhKemX25519,
    HkdfSha256,
    ChaCha20Poly1305
);
named!(
    DH_KEM_X448_HKDF_SHA512_AES_128,
    DhKemX448,
    HkdfSha512,
    Aes128Gcm
);
named!(
    DH_KEM_X448_HKDF_SHA512_AES_256,
    DhKemX448,
    HkdfSha512,
    Aes256Gcm
);
named!(
    DH_KEM_X448_HKDF_SHA512_CHACHA20_POLY1305,
    DhKemX448,
    HkdfSha512,
    ChaCha20Poly1305
);

/// RFC 9180 section 5.2.
struct Context {
    key: aead::LessSafeKey,
    base_nonce: Zeroizing<[u8; aead::NONCE_LEN]>,
    seq: u64,
}

impl Context {
    /// `base_nonce XOR I2OSP(seq, Nn)`.
    fn nonce(&self) -> aead::Nonce {
        let mut nonce = *self.base_nonce;
        for (byte, seq) in nonce
            .iter_mut()
            .rev()
            .zip(self.seq.to_be_bytes().iter().rev())
        {
            *byte ^= seq;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }

    /// A sequence number never repeats; at the end the context is spent.
    fn advance(&mut self) -> Result<(), Error> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::General("HPKE sequence number overflow".into()))?;
        Ok(())
    }
}

struct Sealer(Context);

impl HpkeSealer for Sealer {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = self.0.nonce();
        self.0.advance()?;
        let mut sealed = plaintext.to_vec();
        self.0
            .key
            .seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut sealed)
            .map_err(|_| Error::EncryptError)?;
        Ok(sealed)
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer").finish_non_exhaustive()
    }
}

struct Opener(Context);

impl HpkeOpener for Opener {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut plain = ciphertext.to_vec();
        let plain_len = self
            .0
            .key
            .open_in_place(self.0.nonce(), aead::Aad::from(aad), &mut plain)
            .map_err(|_| Error::DecryptError)?
            .len();
        // Only a successful open uses up the sequence number.
        self.0.advance()?;
        plain.truncate(plain_len);
        Ok(plain)
    }
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opener").finish_non_exhaustive()
    }
}
