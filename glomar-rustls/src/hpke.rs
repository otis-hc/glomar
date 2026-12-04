//! [`glomar::hpke`] in base mode, as rustls's HPKE, for Encrypted
//! Client Hello.
//!
//! Every [`Kem`] and [`Kdf`] with AES-128-GCM, AES-256-GCM and
//! ChaCha20-Poly1305, in every combination: [`ALL_SUPPORTED_SUITES`], 231
//! suites for `rustls::client::EchConfig`, so any ECH configuration glomar
//! can serve matches. [`Suite::new`] builds one at a time. The 15 suites
//! rustls's AWS-LC provider names keep their names, such as
//! [`DH_KEM_X25519_HKDF_SHA256_AES_128`].
//!
//! | | Algorithms | Specification |
//! |---|---|---|
//! | KEM | DHKEM with P-256, P-384, P-521, X25519, X448 | RFC 9180 |
//! | KEM | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | draft-ietf-hpke-pq-05 |
//! | KEM | MLKEM768-P256, MLKEM1024-P384, MLKEM768-X25519 (X-Wing) | draft-ietf-hpke-pq-05 |
//! | KDF | HKDF-SHA256, HKDF-SHA384, HKDF-SHA512 | RFC 9180 |
//! | KDF | SHAKE128, SHAKE256, `TurboSHAKE128`, `TurboSHAKE256` (single-stage) | draft-ietf-hpke-pq-05, draft-ietf-hpke-hpke-05 |
//! | AEAD | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | RFC 9180 |
//!
//! A post-quantum KEM's private key is its seed, 64 bytes for ML-KEM and 32
//! for the hybrids, per draft-ietf-hpke-pq. ML-KEM-512 is there for
//! completeness; the draft advises ML-KEM-768 or a hybrid instead.
//!
//! Export-only suites and PSK mode are left out because rustls's HPKE API
//! uses neither. For those, use [`glomar::hpke`] directly.
//!
//! Tested against RFC 9180 and draft-ietf-hpke-pq-05 vectors, and against
//! rustls's AWS-LC HPKE where it has the suite.
//!
//! # Example
//!
//! ```
//! use rustls::crypto::hpke::Hpke as _;
//! use glomar_rustls::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128 as SUITE;
//!
//! let (public_key, private_key) = SUITE.generate_key_pair()?;
//! let (enc, ciphertext) = SUITE.seal(b"info", b"aad", b"hello", &public_key)?;
//! let plaintext = SUITE.open(&enc, b"info", b"aad", &ciphertext, &private_key)?;
//! assert_eq!(plaintext, b"hello");
//! # Ok::<(), rustls::Error>(())
//! ```

use rustls::Error;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
// rustls exports HPKE's codepoints only from its unstable `internal` module.
use glomar::hpke::{self, RecipientContext, SenderContext};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;

pub use glomar::hpke::{Aead, Kdf, Kem};
use glomar::zeroize::Zeroizing;

/// An HPKE suite in base mode: any [`Kem`], [`Kdf`] and [`Aead`] but
/// export-only.
///
/// # Example
///
/// ```
/// use rustls::crypto::hpke::Hpke as _;
/// use glomar_rustls::hpke::{Aead, Kdf, Kem, Suite};
///
/// static SUITE: Suite =
///     Suite::new(Kem::MlKem768X25519, Kdf::HkdfSha256, Aead::Aes128Gcm).unwrap();
///
/// let (public_key, private_key) = SUITE.generate_key_pair()?;
/// let (enc, ciphertext) = SUITE.seal(b"info", b"aad", b"hello", &public_key)?;
/// let plaintext = SUITE.open(&enc, b"info", b"aad", &ciphertext, &private_key)?;
/// assert_eq!(plaintext, b"hello");
///
/// // rustls's HPKE has no exporter.
/// assert!(Suite::new(Kem::MlKem768X25519, Kdf::HkdfSha256, Aead::ExportOnly).is_none());
/// # Ok::<(), rustls::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite(hpke::Suite);

impl Suite {
    /// The suite of `kem`, `kdf` and `aead`, or `None` if `aead` is
    /// export-only.
    #[must_use]
    pub const fn new(kem: Kem, kdf: Kdf, aead: Aead) -> Option<Self> {
        if seals(aead) {
            Some(Self(hpke::Suite::new(kem, kdf, aead)))
        } else {
            None
        }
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
        let (enc, context) = self
            .0
            .setup_sender(&pub_key.0, info, None)
            .map_err(|_| setup_failed())?;
        Ok((
            EncapsulatedSecret(enc.as_ref().to_vec()),
            Box::new(Sealer(context)),
        ))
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
        let context = self
            .0
            .setup_recipient(&enc.0, secret_key.secret_bytes(), info, None)
            .map_err(|_| setup_failed())?;
        Ok(Box::new(Opener(context)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let (public_key, private_key) = self.0.generate_key_pair().map_err(|_| GetRandomFailed)?;
        Ok((
            HpkePublicKey(public_key.as_ref().to_vec()),
            HpkePrivateKey::from(private_key.as_ref().to_vec()),
        ))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::from(self.0.kem().id()),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::from(self.0.kdf().id()),
                aead_id: HpkeAead::from(self.0.aead().id()),
            },
        }
    }
}

fn setup_failed() -> Error {
    Error::General("HPKE setup failed".into())
}

/// Whether `aead` seals: every one but export-only, which rustls's HPKE
/// cannot use.
const fn seals(aead: Aead) -> bool {
    !matches!(aead, Aead::ExportOnly)
}

const AEAD_COUNT: usize = {
    let (mut count, mut rest): (usize, &[Aead]) = (0, &Aead::ALL);
    while let [aead, more @ ..] = rest {
        if seals(*aead) {
            count = count.saturating_add(1);
        }
        rest = more;
    }
    count
};

/// Every [`Aead`] that [`seals`], in [`Aead::ALL`]'s order.
const AEADS: [Aead; AEAD_COUNT] = {
    let mut aeads = [Aead::Aes128Gcm; AEAD_COUNT];
    let mut slots: &mut [Aead] = &mut aeads;
    let mut rest: &[Aead] = &Aead::ALL;
    while let [slot, more_slots @ ..] = slots {
        while let [aead, more @ ..] = rest {
            rest = more;
            if seals(*aead) {
                *slot = *aead;
                break;
            }
        }
        slots = more_slots;
    }
    aeads
};

const SUITE_COUNT: usize = Kem::ALL.len() * Kdf::ALL.len() * AEADS.len();

/// Every combination, by KEM, then KDF, then AEAD: an odometer over the
/// three lists, without indexing.
static SUITES: [Suite; SUITE_COUNT] = {
    let first = hpke::Suite::new(Kem::DhKemP256, Kdf::HkdfSha256, Aead::Aes128Gcm);
    let mut suites = [Suite(first); SUITE_COUNT];
    let mut slots: &mut [Suite] = &mut suites;
    let (mut kems, mut kdfs, mut aeads): (&[Kem], &[Kdf], &[Aead]) = (&Kem::ALL, &Kdf::ALL, &AEADS);
    while let (
        [slot, more_slots @ ..],
        [kem, more_kems @ ..],
        [kdf, more_kdfs @ ..],
        [aead, more_aeads @ ..],
    ) = (slots, kems, kdfs, aeads)
    {
        *slot = Suite(hpke::Suite::new(*kem, *kdf, *aead));
        slots = more_slots;
        (kems, kdfs, aeads) = match (more_aeads, more_kdfs) {
            ([_, ..], _) => (kems, kdfs, more_aeads),
            ([], [_, ..]) => (kems, more_kdfs, AEADS.as_slice()),
            ([], []) => (more_kems, Kdf::ALL.as_slice(), AEADS.as_slice()),
        };
    }
    suites
};

/// Every suite: each [`Kem`] with each [`Kdf`] and each [`Aead`] but
/// export-only, so any ECH configuration that glomar can serve is matched.
/// The server's configuration, not this order, picks the suite.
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
    ($($name:ident: $kem:ident, $kdf:ident, $aead:ident;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`, as in rustls's AWS-LC provider.")]
        pub static $name: &dyn Hpke = &{
            assert!(seals(Aead::$aead));
            Suite(hpke::Suite::new(Kem::$kem, Kdf::$kdf, Aead::$aead))
        };
    )+};
}

named! {
    DH_KEM_P256_HKDF_SHA256_AES_128: DhKemP256, HkdfSha256, Aes128Gcm;
    DH_KEM_P256_HKDF_SHA256_AES_256: DhKemP256, HkdfSha256, Aes256Gcm;
    DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305: DhKemP256, HkdfSha256, ChaCha20Poly1305;
    DH_KEM_P384_HKDF_SHA384_AES_128: DhKemP384, HkdfSha384, Aes128Gcm;
    DH_KEM_P384_HKDF_SHA384_AES_256: DhKemP384, HkdfSha384, Aes256Gcm;
    DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305: DhKemP384, HkdfSha384, ChaCha20Poly1305;
    DH_KEM_P521_HKDF_SHA512_AES_128: DhKemP521, HkdfSha512, Aes128Gcm;
    DH_KEM_P521_HKDF_SHA512_AES_256: DhKemP521, HkdfSha512, Aes256Gcm;
    DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305: DhKemP521, HkdfSha512, ChaCha20Poly1305;
    DH_KEM_X25519_HKDF_SHA256_AES_128: DhKemX25519, HkdfSha256, Aes128Gcm;
    DH_KEM_X25519_HKDF_SHA256_AES_256: DhKemX25519, HkdfSha256, Aes256Gcm;
    DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305: DhKemX25519, HkdfSha256, ChaCha20Poly1305;
    DH_KEM_X448_HKDF_SHA512_AES_128: DhKemX448, HkdfSha512, Aes128Gcm;
    DH_KEM_X448_HKDF_SHA512_AES_256: DhKemX448, HkdfSha512, Aes256Gcm;
    DH_KEM_X448_HKDF_SHA512_CHACHA20_POLY1305: DhKemX448, HkdfSha512, ChaCha20Poly1305;
}

#[derive(Debug)]
struct Sealer(SenderContext);

/// `N_t` of every sealing AEAD (RFC 9180 section 7.3).
const TAG_LEN: usize = 16;

impl HpkeSealer for Sealer {
    /// Room for the tag up front: growing the buffer would leave a copy of
    /// the plaintext, ECH's inner `ClientHello`, in freed memory.
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sealed =
            Zeroizing::new(Vec::with_capacity(plaintext.len().saturating_add(TAG_LEN)));
        sealed.extend_from_slice(plaintext);
        self.0
            .seal_in_place_append_tag(aad, &mut *sealed)
            .map_err(|_| Error::EncryptError)?;
        Ok(std::mem::take(&mut *sealed))
    }
}

#[derive(Debug)]
struct Opener(RecipientContext);

impl HpkeOpener for Opener {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut plain = ciphertext.to_vec();
        let plain_len = self
            .0
            .open_in_place(aad, &mut plain)
            .map_err(|_| Error::DecryptError)?
            .len();
        plain.truncate(plain_len);
        Ok(plain)
    }
}
