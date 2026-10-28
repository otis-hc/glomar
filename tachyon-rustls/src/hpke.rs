//! HPKE (RFC 9180) in base mode, for Encrypted Client Hello.
//!
//! Every DHKEM suite tachyon can build: P-256, P-384, P-521, X25519 and
//! X448, each with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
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

use std::fmt;

use rustls::Error;
use rustls::crypto::GetRandomFailed;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
// rustls exports HPKE's codepoints only from its unstable `internal` module.
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use tachyon_crypto::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use tachyon_crypto::hkdf::{self, KeyType as _};
use tachyon_crypto::{aead, agreement, hmac, rand};
use zeroize::Zeroizing;

/// Every suite, P-256 first, as in rustls's AWS-LC provider.
pub static ALL_SUPPORTED_SUITES: &[&dyn Hpke] = &[
    DH_KEM_P256_HKDF_SHA256_AES_128,
    DH_KEM_P256_HKDF_SHA256_AES_256,
    DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
    DH_KEM_P384_HKDF_SHA384_AES_128,
    DH_KEM_P384_HKDF_SHA384_AES_256,
    DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305,
    DH_KEM_P521_HKDF_SHA512_AES_128,
    DH_KEM_P521_HKDF_SHA512_AES_256,
    DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305,
    DH_KEM_X25519_HKDF_SHA256_AES_128,
    DH_KEM_X25519_HKDF_SHA256_AES_256,
    DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
    DH_KEM_X448_HKDF_SHA512_AES_128,
    DH_KEM_X448_HKDF_SHA512_AES_256,
    DH_KEM_X448_HKDF_SHA512_CHACHA20_POLY1305,
];

/// Each suite uses its KEM's KDF.
macro_rules! suite {
    ($name:ident, $kem:ident, $kdf:ident, $hpke_aead:ident, $aead:ident) => {
        #[doc = concat!("`", stringify!($name), "`.")]
        pub static $name: &dyn Hpke = &Suite {
            id: HpkeSuite {
                kem: $kem.id,
                sym: HpkeSymmetricCipherSuite {
                    kdf_id: HpkeKdf::$kdf,
                    aead_id: HpkeAead::$hpke_aead,
                },
            },
            kem: &$kem,
            kdf: &hkdf::$kdf,
            aead: &aead::$aead,
        };
    };
}

suite!(
    DH_KEM_P256_HKDF_SHA256_AES_128,
    DHKEM_P256,
    HKDF_SHA256,
    AES_128_GCM,
    AES_128_GCM
);
suite!(
    DH_KEM_P256_HKDF_SHA256_AES_256,
    DHKEM_P256,
    HKDF_SHA256,
    AES_256_GCM,
    AES_256_GCM
);
suite!(
    DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
    DHKEM_P256,
    HKDF_SHA256,
    CHACHA20_POLY_1305,
    CHACHA20_POLY1305
);
suite!(
    DH_KEM_P384_HKDF_SHA384_AES_128,
    DHKEM_P384,
    HKDF_SHA384,
    AES_128_GCM,
    AES_128_GCM
);
suite!(
    DH_KEM_P384_HKDF_SHA384_AES_256,
    DHKEM_P384,
    HKDF_SHA384,
    AES_256_GCM,
    AES_256_GCM
);
suite!(
    DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305,
    DHKEM_P384,
    HKDF_SHA384,
    CHACHA20_POLY_1305,
    CHACHA20_POLY1305
);
suite!(
    DH_KEM_P521_HKDF_SHA512_AES_128,
    DHKEM_P521,
    HKDF_SHA512,
    AES_128_GCM,
    AES_128_GCM
);
suite!(
    DH_KEM_P521_HKDF_SHA512_AES_256,
    DHKEM_P521,
    HKDF_SHA512,
    AES_256_GCM,
    AES_256_GCM
);
suite!(
    DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305,
    DHKEM_P521,
    HKDF_SHA512,
    CHACHA20_POLY_1305,
    CHACHA20_POLY1305
);
suite!(
    DH_KEM_X25519_HKDF_SHA256_AES_128,
    DHKEM_X25519,
    HKDF_SHA256,
    AES_128_GCM,
    AES_128_GCM
);
suite!(
    DH_KEM_X25519_HKDF_SHA256_AES_256,
    DHKEM_X25519,
    HKDF_SHA256,
    AES_256_GCM,
    AES_256_GCM
);
suite!(
    DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
    DHKEM_X25519,
    HKDF_SHA256,
    CHACHA20_POLY_1305,
    CHACHA20_POLY1305
);
suite!(
    DH_KEM_X448_HKDF_SHA512_AES_128,
    DHKEM_X448,
    HKDF_SHA512,
    AES_128_GCM,
    AES_128_GCM
);
suite!(
    DH_KEM_X448_HKDF_SHA512_AES_256,
    DHKEM_X448,
    HKDF_SHA512,
    AES_256_GCM,
    AES_256_GCM
);
suite!(
    DH_KEM_X448_HKDF_SHA512_CHACHA20_POLY1305,
    DHKEM_X448,
    HKDF_SHA512,
    CHACHA20_POLY_1305,
    CHACHA20_POLY1305
);

struct Suite {
    id: HpkeSuite,
    kem: &'static DhKem,
    kdf: &'static hkdf::Algorithm,
    aead: &'static aead::Algorithm,
}

impl Suite {
    /// RFC 9180 section 5.1, base mode: no PSK.
    fn key_schedule(&self, shared_secret: &[u8], info: &[u8]) -> Result<Context, Error> {
        const MODE_BASE: u8 = 0;
        let suite_id = [
            &b"HPKE"[..],
            &u16::from(self.id.kem).to_be_bytes(),
            &u16::from(self.id.sym.kdf_id).to_be_bytes(),
            &u16::from(self.id.sym.aead_id).to_be_bytes(),
        ]
        .concat();

        let no_salt = hmac::Key::new(self.kdf.hmac_algorithm(), &[]);
        let psk_id_hash = hmac::sign(&no_salt, &labeled_ikm(&suite_id, b"psk_id_hash", &[]));
        let info_hash = hmac::sign(&no_salt, &labeled_ikm(&suite_id, b"info_hash", info));
        let context = [&[MODE_BASE][..], psk_id_hash.as_ref(), info_hash.as_ref()].concat();

        let secret = hkdf::Salt::new(*self.kdf, shared_secret).extract(&labeled_ikm(
            &suite_id,
            b"secret",
            &[],
        ));
        let mut key = Zeroizing::new(vec![0; self.aead.key_len()]);
        labeled_expand(&secret, &suite_id, b"key", &context, &mut key)?;
        let mut base_nonce = Zeroizing::new([0; aead::NONCE_LEN]);
        labeled_expand(
            &secret,
            &suite_id,
            b"base_nonce",
            &context,
            base_nonce.as_mut(),
        )?;

        Ok(Context {
            key: aead::UnboundKey::new(self.aead, &key)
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
        self.id
    }
}

impl fmt::Debug for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.id.fmt(f)
    }
}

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

/// DHKEM (RFC 9180 section 4.1). Its shared secret is as long as its KDF's
/// hash, and keys are serialized as tachyon's agreement module takes them.
struct DhKem {
    id: HpkeKem,
    alg: &'static agreement::Algorithm,
    kdf: &'static hkdf::Algorithm,
    /// For X25519 and X448 a private key is any random string of this
    /// length (RFC 7748 section 5); ECDH scalars are drawn by tachyon.
    random_private_key_len: Option<usize>,
}

static DHKEM_P256: DhKem = DhKem {
    id: HpkeKem::DHKEM_P256_HKDF_SHA256,
    alg: &agreement::ECDH_P256,
    kdf: &hkdf::HKDF_SHA256,
    random_private_key_len: None,
};

static DHKEM_P384: DhKem = DhKem {
    id: HpkeKem::DHKEM_P384_HKDF_SHA384,
    alg: &agreement::ECDH_P384,
    kdf: &hkdf::HKDF_SHA384,
    random_private_key_len: None,
};

static DHKEM_P521: DhKem = DhKem {
    id: HpkeKem::DHKEM_P521_HKDF_SHA512,
    alg: &agreement::ECDH_P521,
    kdf: &hkdf::HKDF_SHA512,
    random_private_key_len: None,
};

static DHKEM_X25519: DhKem = DhKem {
    id: HpkeKem::DHKEM_X25519_HKDF_SHA256,
    alg: &agreement::X25519,
    kdf: &hkdf::HKDF_SHA256,
    random_private_key_len: Some(32),
};

static DHKEM_X448: DhKem = DhKem {
    id: HpkeKem::DHKEM_X448_HKDF_SHA512,
    alg: &agreement::X448,
    kdf: &hkdf::HKDF_SHA512,
    random_private_key_len: Some(56),
};

impl DhKem {
    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let private_key = if let Some(len) = self.random_private_key_len {
            let mut bytes = Zeroizing::new(vec![0; len]);
            rand::fill(&mut bytes).map_err(|_| GetRandomFailed)?;
            bytes
        } else {
            let key = agreement::PrivateKey::generate(self.alg).map_err(|_| GetRandomFailed)?;
            let bytes: EcPrivateKeyBin<'_> = key.as_be_bytes().map_err(|_| invalid_key())?;
            Zeroizing::new(bytes.as_ref().to_vec())
        };
        let public_key = agreement::PrivateKey::from_private_key(self.alg, &private_key)
            .ok()
            .and_then(|key| key.compute_public_key().ok())
            .ok_or_else(invalid_key)?;
        Ok((
            HpkePublicKey(public_key.as_ref().to_vec()),
            HpkePrivateKey::from(private_key.to_vec()),
        ))
    }

    /// Returns the shared secret and `enc`.
    fn encap(&self, recipient: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
        let ephemeral = agreement::PrivateKey::generate(self.alg).map_err(|_| GetRandomFailed)?;
        let enc = ephemeral
            .compute_public_key()
            .map_err(|_| invalid_key())?
            .as_ref()
            .to_vec();
        let kem_context = [&enc[..], recipient].concat();
        let shared_secret = self.agree(&ephemeral, recipient, &kem_context)?;
        Ok((shared_secret, enc))
    }

    fn decap(&self, enc: &[u8], recipient: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let recipient = agreement::PrivateKey::from_private_key(self.alg, recipient)
            .map_err(|_| invalid_key())?;
        let recipient_public = recipient.compute_public_key().map_err(|_| invalid_key())?;
        let kem_context = [enc, recipient_public.as_ref()].concat();
        self.agree(&recipient, enc, &kem_context)
    }

    /// `ExtractAndExpand(DH(private_key, peer), kem_context)`. tachyon rejects
    /// peer points off the curve and all-zero X25519 and X448 secrets
    /// (RFC 9180 section 7.1.4).
    fn agree(
        &self,
        private_key: &agreement::PrivateKey,
        peer: &[u8],
        kem_context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let suite_id = [&b"KEM"[..], &u16::from(self.id).to_be_bytes()].concat();
        let peer = agreement::UnparsedPublicKey::new(self.alg, peer);
        agreement::agree(private_key, peer, invalid_key(), |dh| {
            let eae_prk =
                hkdf::Salt::new(*self.kdf, &[]).extract(&labeled_ikm(&suite_id, b"eae_prk", dh));
            let mut shared_secret = Zeroizing::new(vec![0; self.kdf.len()]);
            labeled_expand(
                &eae_prk,
                &suite_id,
                b"shared_secret",
                kem_context,
                &mut shared_secret,
            )?;
            Ok(shared_secret)
        })
    }
}

/// `LabeledExtract`'s input keying material (RFC 9180 section 4).
fn labeled_ikm(suite_id: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([&b"HPKE-v1"[..], suite_id, label, ikm].concat())
}

/// `LabeledExpand` into `out` (RFC 9180 section 4).
fn labeled_expand(
    prk: &hkdf::Prk,
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    let len = u16::try_from(out.len()).map_err(|_| invalid_key())?;
    let info = [&len.to_be_bytes()[..], b"HPKE-v1", suite_id, label, info];
    prk.expand(&info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| invalid_key())
}

fn invalid_key() -> Error {
    Error::General("invalid HPKE key".into())
}
