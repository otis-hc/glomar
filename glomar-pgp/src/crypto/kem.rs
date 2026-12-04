//! The ML-KEM + ECDH composite KEMs (RFC 9980 §4,
//! draft-ietf-openpgp-nist-bp-comp-05 §5).

use glomar::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use glomar::zeroize::Zeroizing;

use crate::crypto::aes_kw;
use crate::crypto::ec::{Montgomery, Prime};
use crate::errors::{Error, Result};

/// RFC 9980 §4.2.1's `domSep`.
const DOM_SEP: &[u8; 21] = b"OpenPGPCompositeKDFv1";

/// HKDF with an empty salt, filling `out`.
pub(crate) fn hkdf(
    alg: glomar::hkdf::Algorithm,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    struct Len(usize);
    impl glomar::hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    glomar::hkdf::Salt::new(alg, &[])
        .extract(ikm)
        .expand(&[info], Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| format_err!("HKDF failed"))
}

/// The ECDH half of a composite.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ecdh {
    Montgomery(Montgomery),
    Prime(Prime),
}

impl Ecdh {
    fn encapsulate(self, public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        match self {
            Self::Montgomery(m) => m.encapsulate(public),
            Self::Prime(p) => p.encapsulate(public),
        }
    }

    fn decapsulate(self, secret: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Montgomery(m) => m.agree(secret, ciphertext),
            Self::Prime(p) => p.agree(secret, ciphertext),
        }
    }

    pub(crate) fn public(self, secret: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Montgomery(m) => m.public(secret),
            Self::Prime(p) => p.public_point(secret),
        }
    }

    pub(crate) fn generate<R: rand_core::RngCore + ?Sized>(
        self,
        rng: &mut R,
    ) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Montgomery(m) => {
                let mut secret = Zeroizing::new(vec![0; m.len()]);
                rng.fill_bytes(&mut secret);
                Ok(secret)
            }
            Self::Prime(p) => p.generate(rng),
        }
    }
}

/// One composite: its algorithm ID, ECDH and ML-KEM parameter set.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Composite {
    pub(crate) alg_id: u8,
    pub(crate) ecdh: Ecdh,
    pub(crate) ml_kem: &'static kem::Algorithm,
}

fn kem_err(e: impl std::fmt::Debug) -> Error {
    format_err!("ML-KEM: {e:?}")
}

impl Composite {
    /// RFC 9980 §4.2.1's `multiKeyCombine`.
    fn combine(
        &self,
        ml_kem_share: &[u8],
        ecdh_share: &[u8],
        ecdh_ct: &[u8],
        ecdh_public: &[u8],
    ) -> Zeroizing<[u8; 32]> {
        let mut ctx = glomar::digest::Context::new(&glomar::digest::SHA3_256);
        for part in [
            ml_kem_share,
            ecdh_share,
            ecdh_ct,
            ecdh_public,
            &[self.alg_id],
            DOM_SEP,
            &[21],
        ] {
            ctx.update(part);
        }
        let mut kek = Zeroizing::new([0; 32]);
        kek.copy_from_slice(ctx.finish().as_ref());
        kek
    }

    /// The ML-KEM encapsulation key of the 64-octet seed `d || z`.
    pub(crate) fn ml_kem_public(&self, seed: &[u8; 64]) -> Result<Vec<u8>> {
        let key = DecapsulationKey::from_seed(self.ml_kem, seed).map_err(kem_err)?;
        let public = key.encapsulation_key().map_err(kem_err)?;
        Ok(public.key_bytes().map_err(kem_err)?.as_ref().to_vec())
    }

    /// Wraps `session_key`: the ECDH ciphertext, the ML-KEM ciphertext and
    /// the wrapped key.
    pub(crate) fn encrypt(
        &self,
        ecdh_public: &[u8],
        ml_kem_public: &[u8],
        session_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let (ecdh_ct, ecdh_share) = self.ecdh.encapsulate(ecdh_public)?;
        let public = EncapsulationKey::new(self.ml_kem, ml_kem_public).map_err(kem_err)?;
        let (ml_kem_ct, ml_kem_share) = public.encapsulate().map_err(kem_err)?;
        let kek = self.combine(ml_kem_share.as_ref(), &ecdh_share, &ecdh_ct, ecdh_public);
        let wrapped = aes_kw::wrap(kek.as_slice(), session_key)?;
        Ok((ecdh_ct, ml_kem_ct.as_ref().to_vec(), wrapped))
    }

    /// Unwraps the session key.
    pub(crate) fn decrypt(
        &self,
        ecdh_secret: &[u8],
        ecdh_public: &[u8],
        ml_kem_seed: &[u8; 64],
        ecdh_ct: &[u8],
        ml_kem_ct: &[u8],
        wrapped: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let ecdh_share = self.ecdh.decapsulate(ecdh_secret, ecdh_ct)?;
        let key = DecapsulationKey::from_seed(self.ml_kem, ml_kem_seed).map_err(kem_err)?;
        let ml_kem_share = key
            .decapsulate(Ciphertext::from(ml_kem_ct))
            .map_err(kem_err)?;
        let kek = self.combine(ml_kem_share.as_ref(), &ecdh_share, ecdh_ct, ecdh_public);
        Ok(aes_kw::unwrap(kek.as_slice(), wrapped)?)
    }
}

/// Defines a composite KEM module's secret key and functions.
macro_rules! composite_kem {
    (
        composite: $composite:expr,
        ecdh_len: $ecdh_len:literal,
        ml_kem_ct_len: $ct_len:literal,
        public: $public:ident { $ecdh_field:ident, $ml_kem_field:ident },
        ecdh_ct_type: $ct_ty:ty,
    ) => {
        use std::io::Write;

        use glomar::zeroize::Zeroizing;

        use crate::secret::Secret;

        use crate::crypto::Decryptor;
        use crate::crypto::kem::Composite;
        use crate::errors::Result;
        use crate::ser::Serialize;
        use crate::types::$public;

        const COMPOSITE: Composite = $composite;

        /// The length of the ECDH secret.
        pub const ECDH_KEY_LEN: usize = $ecdh_len;
        /// The length of the ML-KEM seed `d || z`.
        pub const ML_KEM_KEY_LEN: usize = 64;

        /// The ECDH secret and the ML-KEM seed `d || z`, with their public
        /// keys.
        #[derive(Clone, PartialEq, Eq)]
        pub struct SecretKey {
            ecdh: Secret<[u8; $ecdh_len]>,
            seed: Secret<[u8; 64]>,
            public: $public,
        }

        // Every secret field is `Zeroizing`.
        impl zeroize::ZeroizeOnDrop for SecretKey {}

        impl std::fmt::Debug for SecretKey {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(module_path!(), "::SecretKey(***)"))
            }
        }

        impl SecretKey {
            /// A fresh key from `rng`.
            ///
            /// # Errors
            ///
            /// If `rng` gives no valid ECDH secret.
            pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
                mut rng: R,
            ) -> Result<Self> {
                let secret = COMPOSITE.ecdh.generate(&mut rng)?;
                let ecdh: [u8; $ecdh_len] = secret
                    .as_slice()
                    .try_into()
                    .map_err(|_| format_err!("ECDH secret"))?;
                let ecdh = Zeroizing::new(ecdh);
                let mut seed = Zeroizing::new([0; 64]);
                rng.fill_bytes(seed.as_mut());
                Self::try_from_bytes(*ecdh, *seed)
            }

            /// The key from the ECDH secret and the ML-KEM seed.
            ///
            /// # Errors
            ///
            /// For an invalid ECDH secret.
            pub fn try_from_bytes(ecdh: [u8; $ecdh_len], seed: [u8; 64]) -> Result<Self> {
                let (ecdh, seed) = (Zeroizing::new(ecdh), Zeroizing::new(seed));
                let mut bytes = COMPOSITE.ecdh.public(ecdh.as_slice())?;
                bytes.extend_from_slice(&COMPOSITE.ml_kem_public(&seed)?);
                let public = $public::parse(&mut crate::parsing::Reader::from_slice(&bytes))?;
                Ok(Self {
                    ecdh: ecdh.into(),
                    seed: seed.into(),
                    public,
                })
            }

            /// The ECDH secret, ML-KEM `d` and ML-KEM `z`.
            #[must_use]
            pub fn as_bytes(&self) -> (&[u8; $ecdh_len], &[u8; 32], &[u8; 32]) {
                let (d, z) = self.seed.split_at(32);
                let none = &[0; 32];
                (
                    &self.ecdh,
                    d.try_into().unwrap_or(none),
                    z.try_into().unwrap_or(none),
                )
            }
        }

        impl From<&SecretKey> for $public {
            fn from(key: &SecretKey) -> Self {
                key.public.clone()
            }
        }

        impl Serialize for SecretKey {
            fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
                w.write_all(self.ecdh.as_slice())?;
                Ok(w.write_all(self.seed.as_slice())?)
            }

            fn write_len(&self) -> usize {
                $ecdh_len + 64
            }
        }

        /// The PKESK fields of an encryption.
        #[derive(Debug)]
        pub struct EncryptionFields<'a> {
            /// The ECDH ciphertext: the ephemeral public key.
            pub ecdh_ciphertext: $ct_ty,
            /// The ML-KEM ciphertext.
            pub ml_kem_ciphertext: &'a [u8; $ct_len],
            /// The wrapped session key.
            pub encrypted_session_key: &'a [u8],
        }

        impl Decryptor for SecretKey {
            type EncryptionFields<'a> = EncryptionFields<'a>;

            fn decrypt(&self, data: EncryptionFields<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
                COMPOSITE.decrypt(
                    self.ecdh.as_slice(),
                    self.public.$ecdh_field.as_slice(),
                    &self.seed,
                    data.ecdh_ciphertext.as_ref(),
                    data.ml_kem_ciphertext.as_slice(),
                    data.encrypted_session_key,
                )
            }
        }

        /// Wraps `session_key` to `public`: the ECDH ciphertext, the ML-KEM
        /// ciphertext and the wrapped key. Ephemeral keys come from glomar's
        /// generator.
        ///
        /// # Errors
        ///
        /// For invalid public keys or a session key of the wrong length.
        pub fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
            _rng: R,
            public: &$public,
            session_key: &[u8],
        ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
            COMPOSITE.encrypt(
                public.$ecdh_field.as_slice(),
                public.$ml_kem_field.as_slice(),
                session_key,
            )
        }
    };
}

pub(crate) use composite_kem;
