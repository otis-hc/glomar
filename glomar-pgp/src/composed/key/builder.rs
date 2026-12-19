//! Key generation parameters, with rPGP's `derive_builder` builders.

use super::KeyDetails;
use crate::composed::{SignedPublicSubKey, SignedSecretKey, SignedSecretSubKey};
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::crypto::{
    ecdh, ecdsa, ed448, ed25519, eddsa_legacy, ml_dsa65_brainpool_p384, ml_dsa65_ed25519,
    ml_dsa65_p384, ml_dsa87_brainpool_p512, ml_dsa87_ed448, ml_dsa87_p521,
    ml_kem768_brainpool_p384, ml_kem768_p384, ml_kem768_x25519, ml_kem1024_brainpool_p512,
    ml_kem1024_p521, ml_kem1024_x448, rsa, slh_dsa_shake128f, slh_dsa_shake128s, slh_dsa_shake256s,
    x448, x25519,
};
use crate::errors::Result;
use crate::packet::{self, Features, KeyFlags, PubKeyInner, UserAttribute, UserId};
use crate::types::{
    CompressionAlgorithm, KeyVersion, PacketHeaderVersion, Password, PlainSecretParams,
    PublicParams, S2kParams, SecretParams, Timestamp,
};

/// What a key may encrypt.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionCaps {
    /// Nothing.
    #[default]
    None,
    /// Communications.
    Communication,
    /// Storage.
    Storage,
    /// Both.
    All,
}

impl EncryptionCaps {
    const fn is_communication(self) -> bool {
        matches!(self, Self::Communication | Self::All)
    }

    const fn is_storage(self) -> bool {
        matches!(self, Self::Storage | Self::All)
    }
}

/// The algorithm and parameters of a key to generate (glomar: no DSA, as
/// glomar does not generate its domain parameters, and the
/// draft-ietf-openpgp-nist-bp-comp composites besides RFC 9980's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyType {
    /// RSA of 3072, 4096 or 8192 bits.
    Rsa(u32),
    /// ECDH over a curve.
    ECDH(ECCCurve),
    /// EdDSA over Curve25519 in the legacy format.
    Ed25519Legacy,
    /// ECDSA over a curve.
    ECDSA(ECCCurve),
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
    /// X25519.
    X25519,
    /// X448.
    X448,
    /// ML-KEM-768 with X25519.
    MlKem768X25519,
    /// ML-KEM-1024 with X448.
    MlKem1024X448,
    /// ML-KEM-768 with ECDH over P-384.
    MlKem768P384,
    /// ML-KEM-768 with ECDH over brainpoolP384r1.
    MlKem768BrainpoolP384,
    /// ML-KEM-1024 with ECDH over P-521.
    MlKem1024P521,
    /// ML-KEM-1024 with ECDH over brainpoolP512r1.
    MlKem1024BrainpoolP512,
    /// ML-DSA-65 with Ed25519.
    MlDsa65Ed25519,
    /// ML-DSA-87 with Ed448.
    MlDsa87Ed448,
    /// ML-DSA-65 with ECDSA over P-384.
    MlDsa65P384,
    /// ML-DSA-65 with ECDSA over brainpoolP384r1.
    MlDsa65BrainpoolP384,
    /// ML-DSA-87 with ECDSA over P-521.
    MlDsa87P521,
    /// ML-DSA-87 with ECDSA over brainpoolP512r1.
    MlDsa87BrainpoolP512,
    /// SLH-DSA-SHAKE-128s.
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f.
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-256s.
    SlhDsaShake256s,
}

impl KeyType {
    /// The algorithm.
    #[must_use]
    pub const fn to_alg(&self) -> PublicKeyAlgorithm {
        use PublicKeyAlgorithm as A;
        match self {
            Self::Rsa(_) => A::RSA,
            Self::ECDH(_) => A::ECDH,
            Self::Ed25519Legacy => A::EdDSALegacy,
            Self::ECDSA(_) => A::ECDSA,
            Self::Ed25519 => A::Ed25519,
            Self::Ed448 => A::Ed448,
            Self::X25519 => A::X25519,
            Self::X448 => A::X448,
            Self::MlKem768X25519 => A::MlKem768X25519,
            Self::MlKem1024X448 => A::MlKem1024X448,
            Self::MlKem768P384 => A::MlKem768P384,
            Self::MlKem768BrainpoolP384 => A::MlKem768BrainpoolP384,
            Self::MlKem1024P521 => A::MlKem1024P521,
            Self::MlKem1024BrainpoolP512 => A::MlKem1024BrainpoolP512,
            Self::MlDsa65Ed25519 => A::MlDsa65Ed25519,
            Self::MlDsa87Ed448 => A::MlDsa87Ed448,
            Self::MlDsa65P384 => A::MlDsa65P384,
            Self::MlDsa65BrainpoolP384 => A::MlDsa65BrainpoolP384,
            Self::MlDsa87P521 => A::MlDsa87P521,
            Self::MlDsa87BrainpoolP512 => A::MlDsa87BrainpoolP512,
            Self::SlhDsaShake128s => A::SlhDsaShake128s,
            Self::SlhDsaShake128f => A::SlhDsaShake128f,
            Self::SlhDsaShake256s => A::SlhDsaShake256s,
        }
    }

    /// Whether it signs.
    #[must_use]
    pub const fn can_sign(&self) -> bool {
        !matches!(
            self,
            Self::ECDH(_)
                | Self::X25519
                | Self::X448
                | Self::MlKem768X25519
                | Self::MlKem1024X448
                | Self::MlKem768P384
                | Self::MlKem768BrainpoolP384
                | Self::MlKem1024P521
                | Self::MlKem1024BrainpoolP512
        )
    }

    /// Whether it encrypts.
    #[must_use]
    pub const fn can_encrypt(&self) -> bool {
        matches!(
            self,
            Self::Rsa(_)
                | Self::ECDH(_)
                | Self::X25519
                | Self::X448
                | Self::MlKem768X25519
                | Self::MlKem1024X448
                | Self::MlKem768P384
                | Self::MlKem768BrainpoolP384
                | Self::MlKem1024P521
                | Self::MlKem1024BrainpoolP512
        )
    }

    /// A fresh key; the seeds come from `rng` (RSA primes from glomar's
    /// generator).
    ///
    /// # Errors
    ///
    /// For unsupported curves and RSA sizes.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        mut rng: R,
    ) -> Result<(PublicParams, SecretParams)> {
        macro_rules! fixed {
            ($module:ident, $variant:ident) => {{
                let secret = $module::SecretKey::generate(&mut rng)?;
                (
                    PublicParams::$variant((&secret).into()),
                    PlainSecretParams::$variant(secret),
                )
            }};
        }
        let (public, secret) = match self {
            Self::Rsa(bits) => {
                let secret = rsa::SecretKey::generate(&mut rng, usize::try_from(*bits)?)?;
                (
                    PublicParams::RSA((&secret).into()),
                    PlainSecretParams::RSA(secret),
                )
            }
            Self::ECDH(curve) => {
                let secret = ecdh::SecretKey::generate(&mut rng, curve)?;
                (
                    PublicParams::ECDH((&secret).try_into()?),
                    PlainSecretParams::ECDH(secret),
                )
            }
            Self::Ed25519Legacy => {
                let secret = ed25519::SecretKey::generate(&mut rng, ed25519::Mode::EdDSALegacy);
                let public = PublicParams::EdDSALegacy((&secret).into());
                (
                    public,
                    PlainSecretParams::EdDSALegacy(eddsa_legacy::SecretKey::Ed25519(secret)),
                )
            }
            Self::ECDSA(curve) => {
                let secret = ecdsa::SecretKey::generate(&mut rng, curve)?;
                (
                    PublicParams::ECDSA((&secret).try_into()?),
                    PlainSecretParams::ECDSA(secret),
                )
            }
            Self::Ed25519 => {
                let secret = ed25519::SecretKey::generate(&mut rng, ed25519::Mode::Ed25519);
                (
                    PublicParams::Ed25519((&secret).into()),
                    PlainSecretParams::Ed25519(secret),
                )
            }
            Self::Ed448 => {
                let secret = ed448::SecretKey::generate(&mut rng);
                (
                    PublicParams::Ed448((&secret).into()),
                    PlainSecretParams::Ed448(secret),
                )
            }
            Self::X25519 => {
                let secret = x25519::SecretKey::generate(&mut rng);
                (
                    PublicParams::X25519((&secret).into()),
                    PlainSecretParams::X25519(secret),
                )
            }
            Self::X448 => {
                let secret = x448::SecretKey::generate(&mut rng);
                (
                    PublicParams::X448((&secret).into()),
                    PlainSecretParams::X448(secret),
                )
            }
            Self::MlKem768X25519 => fixed!(ml_kem768_x25519, MlKem768X25519),
            Self::MlKem1024X448 => fixed!(ml_kem1024_x448, MlKem1024X448),
            Self::MlKem768P384 => fixed!(ml_kem768_p384, MlKem768P384),
            Self::MlKem768BrainpoolP384 => fixed!(ml_kem768_brainpool_p384, MlKem768BrainpoolP384),
            Self::MlKem1024P521 => fixed!(ml_kem1024_p521, MlKem1024P521),
            Self::MlKem1024BrainpoolP512 => {
                fixed!(ml_kem1024_brainpool_p512, MlKem1024BrainpoolP512)
            }
            Self::MlDsa65Ed25519 => fixed!(ml_dsa65_ed25519, MlDsa65Ed25519),
            Self::MlDsa87Ed448 => fixed!(ml_dsa87_ed448, MlDsa87Ed448),
            Self::MlDsa65P384 => fixed!(ml_dsa65_p384, MlDsa65P384),
            Self::MlDsa65BrainpoolP384 => fixed!(ml_dsa65_brainpool_p384, MlDsa65BrainpoolP384),
            Self::MlDsa87P521 => fixed!(ml_dsa87_p521, MlDsa87P521),
            Self::MlDsa87BrainpoolP512 => fixed!(ml_dsa87_brainpool_p512, MlDsa87BrainpoolP512),
            Self::SlhDsaShake128s => fixed!(slh_dsa_shake128s, SlhDsaShake128s),
            Self::SlhDsaShake128f => fixed!(slh_dsa_shake128f, SlhDsaShake128f),
            Self::SlhDsaShake256s => fixed!(slh_dsa_shake256s, SlhDsaShake256s),
        };
        Ok((public, SecretParams::Plain(secret)))
    }
}

/// `derive_builder`'s errors.
macro_rules! builder_error {
    ($name:ident) => {
        /// Why a builder failed.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            /// A required field is unset.
            UninitializedField(&'static str),
            /// The values are inconsistent.
            ValidationError(String),
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self::ValidationError(s)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    Self::UninitializedField(field) => write!(f, "`{field}` must be initialized"),
                    Self::ValidationError(error) => f.write_str(error),
                }
            }
        }

        impl std::error::Error for $name {}
    };
}

builder_error!(SecretKeyParamsBuilderError);
builder_error!(SubkeyParamsBuilderError);

/// A builder struct of optional fields with by-reference setters.
macro_rules! params {
    (
        $(#[$meta:meta])* $name:ident, $(#[$bmeta:meta])* $builder:ident, $error:ident {
            required { $($(#[$rmeta:meta])* $req:ident: $rty:ty,)* }
            $($(#[$fmeta:meta])* $field:ident: $ty:ty = $default:expr,)*
        }
        custom { $($(#[$cmeta:meta])* $cfield:ident: $cty:ty,)* }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            $($req: $rty,)*
            $($field: $ty,)*
            $($cfield: $cty,)*
        }

        $(#[$bmeta])*
        #[derive(Debug, Clone, Default)]
        pub struct $builder {
            $($req: Option<$rty>,)*
            $($field: Option<$ty>,)*
            $($cfield: Option<$cty>,)*
        }

        impl $builder {
            $(
                $(#[$rmeta])*
                pub fn $req(&mut self, value: $rty) -> &mut Self {
                    self.$req = Some(value);
                    self
                }
            )*
            $(
                $(#[$fmeta])*
                #[allow(clippy::missing_const_for_fn, reason = "not const for every field type")]
                pub fn $field(&mut self, value: $ty) -> &mut Self {
                    self.$field = Some(value);
                    self
                }
            )*

            /// The parameters.
            ///
            /// # Errors
            ///
            /// If a required field is unset, or the values are inconsistent.
            pub fn build(&self) -> std::result::Result<$name, $error> {
                self.validate()?;
                Ok($name {
                    $($req: self.$req.clone().ok_or($error::UninitializedField(stringify!($req)))?,)*
                    $($field: self.$field.clone().unwrap_or_else(|| $default),)*
                    $($cfield: self.$cfield.clone().unwrap_or_default(),)*
                })
            }
        }
    };
}

params! {
    /// How to generate a key.
    SecretKeyParams,
    /// Builds [`SecretKeyParams`] (glomar: the preferences are `Vec`s,
    /// not `SmallVec`s).
    SecretKeyParamsBuilder,
    SecretKeyParamsBuilderError {
        required {
            /// The algorithm.
            key_type: KeyType,
        }
        /// The key version, v4 by default.
        version: KeyVersion = KeyVersion::default(),
        /// Whether it may sign.
        can_sign: bool = false,
        /// Whether it may certify.
        can_certify: bool = false,
        /// What it may encrypt.
        can_encrypt: EncryptionCaps = EncryptionCaps::None,
        /// Whether it may authenticate.
        can_authenticate: bool = false,
        /// The creation time, now by default.
        created_at: Timestamp = Timestamp::now(),
        /// Whether SEIPDv1 is announced, by default yes.
        feature_seipd_v1: bool = true,
        /// Whether SEIPDv2 is announced.
        feature_seipd_v2: bool = false,
        /// The preferred ciphers.
        preferred_symmetric_algorithms: Vec<SymmetricKeyAlgorithm> = Vec::new(),
        /// The preferred hashes.
        preferred_hash_algorithms: Vec<HashAlgorithm> = Vec::new(),
        /// The preferred compression.
        preferred_compression_algorithms: Vec<CompressionAlgorithm> = Vec::new(),
        /// The preferred AEAD ciphersuites.
        preferred_aead_algorithms: Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)> = Vec::new(),
        /// The passphrase.
        passphrase: Option<String> = None,
        /// The passphrase protection, [`S2kParams::new_default`] by default.
        s2k: Option<S2kParams> = None,
        /// The packet header format.
        packet_version: PacketHeaderVersion = PacketHeaderVersion::default(),
        /// The User IDs besides the primary.
        user_ids: Vec<String> = Vec::new(),
        /// The User Attributes.
        user_attributes: Vec<UserAttribute> = Vec::new(),
        /// The subkeys.
        subkeys: Vec<SubkeyParams> = Vec::new(),
    }
    custom {
        primary_user_id: Option<String>,
    }
}

params! {
    /// How to generate a subkey.
    SubkeyParams,
    /// Builds [`SubkeyParams`].
    SubkeyParamsBuilder,
    SubkeyParamsBuilderError {
        required {
            /// The algorithm.
            key_type: KeyType,
        }
        /// The key version, v4 by default.
        version: KeyVersion = KeyVersion::default(),
        /// Whether it may sign.
        can_sign: bool = false,
        /// What it may encrypt.
        can_encrypt: EncryptionCaps = EncryptionCaps::None,
        /// Whether it may authenticate.
        can_authenticate: bool = false,
        /// The creation time, now by default.
        created_at: Timestamp = Timestamp::now(),
        /// The passphrase.
        passphrase: Option<String> = None,
        /// The passphrase protection, [`S2kParams::new_default`] by default.
        s2k: Option<S2kParams> = None,
        /// The packet header format.
        packet_version: PacketHeaderVersion = PacketHeaderVersion::default(),
    }
    custom {}
}

fn validate_keytype(
    key_type: Option<&KeyType>,
    can_sign: bool,
    can_encrypt: EncryptionCaps,
    can_authenticate: bool,
) -> std::result::Result<(), String> {
    let Some(key_type) = key_type else {
        return Ok(());
    };
    if can_sign && !key_type.can_sign() {
        return Err(format!(
            "KeyType {key_type:?} can not be used for signing keys"
        ));
    }
    if can_encrypt != EncryptionCaps::None && !key_type.can_encrypt() {
        return Err(format!(
            "KeyType {key_type:?} can not be used for encryption keys"
        ));
    }
    if can_authenticate && !key_type.can_sign() {
        return Err(format!(
            "KeyType {key_type:?} can not be used for authentication keys"
        ));
    }
    match key_type {
        KeyType::Rsa(size) if !matches!(size, 3072 | 4096 | 8192) => {
            Err("RSA generation requires 3072, 4096 or 8192 bits".into())
        }
        KeyType::ECDSA(curve)
            if !matches!(
                curve,
                ECCCurve::P256
                    | ECCCurve::P384
                    | ECCCurve::P521
                    | ECCCurve::Secp256k1
                    | ECCCurve::BrainpoolP256r1
                    | ECCCurve::BrainpoolP384r1
                    | ECCCurve::BrainpoolP512r1
            ) =>
        {
            Err(format!("Curve {} is not supported for ECDSA", curve.name()))
        }
        _ => Ok(()),
    }
}

impl SecretKeyParamsBuilder {
    fn validate(&self) -> std::result::Result<(), String> {
        let v6 = self.version == Some(KeyVersion::V6);
        for sub in self.subkeys.iter().flatten() {
            if (sub.version == KeyVersion::V6) != v6 {
                return Err(format!(
                    "{:?} primary key may not be combined with {:?} subkey",
                    self.version, sub.version
                ));
            }
            validate_keytype(
                Some(&sub.key_type),
                sub.can_sign,
                sub.can_encrypt,
                sub.can_authenticate,
            )?;
        }
        validate_keytype(
            self.key_type.as_ref(),
            self.can_sign.unwrap_or(false),
            self.can_encrypt.unwrap_or_default(),
            self.can_authenticate.unwrap_or(false),
        )?;
        if self.version == Some(KeyVersion::V4) && self.primary_user_id.is_none() {
            return Err("V4 keys must have a primary User ID".into());
        }
        Ok(())
    }

    /// Adds a User ID.
    pub fn user_id<V: Into<String>>(&mut self, value: V) -> &mut Self {
        self.user_ids
            .get_or_insert_with(Vec::new)
            .push(value.into());
        self
    }

    /// Adds a subkey.
    pub fn subkey<V: Into<SubkeyParams>>(&mut self, value: V) -> &mut Self {
        self.subkeys.get_or_insert_with(Vec::new).push(value.into());
        self
    }

    /// Sets the primary User ID.
    pub fn primary_user_id(&mut self, value: String) -> &mut Self {
        self.primary_user_id = Some(Some(value));
        self
    }
}

impl SubkeyParamsBuilder {
    fn validate(&self) -> std::result::Result<(), String> {
        validate_keytype(
            self.key_type.as_ref(),
            self.can_sign.unwrap_or(false),
            self.can_encrypt.unwrap_or_default(),
            self.can_authenticate.unwrap_or(false),
        )
    }
}

fn flags(can_sign: bool, can_encrypt: EncryptionCaps, can_authenticate: bool) -> KeyFlags {
    let mut flags = KeyFlags::default();
    flags.set_sign(can_sign);
    flags.set_encrypt_comms(can_encrypt.is_communication());
    flags.set_encrypt_storage(can_encrypt.is_storage());
    flags.set_authentication(can_authenticate);
    flags
}

impl SecretKeyParams {
    /// Generates the key, its subkeys and their signatures; `rng` supplies
    /// the key seeds, salts and IVs.
    ///
    /// # Errors
    ///
    /// If generation or signing fails.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: R,
    ) -> Result<SignedSecretKey> {
        let (public_params, secret_params) = self.key_type.generate(&mut rng)?;
        let inner = PubKeyInner::new(
            self.version,
            self.key_type.to_alg(),
            self.created_at,
            None,
            public_params,
        )?;
        let primary_public = packet::PublicKey::from_inner(inner)?;
        let mut primary_key = packet::SecretKey::new(primary_public.clone(), secret_params)?;
        let key_pw = self
            .passphrase
            .clone()
            .map_or_else(Password::empty, Password::from);
        if self.passphrase.is_some() {
            let s2k = self
                .s2k
                .clone()
                .unwrap_or_else(|| S2kParams::new_default(&mut rng, self.version));
            primary_key.set_password_with_s2k(&key_pw, s2k)?;
        }

        let mut keyflags = flags(self.can_sign, self.can_encrypt, self.can_authenticate);
        keyflags.set_certify(self.can_certify);
        let mut features = Features::default();
        features.set_seipd_v1(self.feature_seipd_v1);
        features.set_seipd_v2(self.feature_seipd_v2);
        let primary_user_id = self
            .primary_user_id
            .map(|id| UserId::from_str(PacketHeaderVersion::default(), id))
            .transpose()?;
        let user_ids = self
            .user_ids
            .iter()
            .map(|id| UserId::from_str(PacketHeaderVersion::default(), id))
            .collect::<Result<Vec<_>>>()?;
        let details = KeyDetails::new(
            primary_user_id,
            user_ids,
            self.user_attributes,
            keyflags,
            features,
            self.preferred_symmetric_algorithms,
            self.preferred_hash_algorithms,
            self.preferred_compression_algorithms,
            self.preferred_aead_algorithms,
        )
        .sign(&mut rng, &primary_key, primary_key.public_key(), &key_pw)?;

        let secret_subkeys = self
            .subkeys
            .into_iter()
            .map(|sub| {
                let (public_params, secret_params) = sub.key_type.generate(&mut rng)?;
                let inner = PubKeyInner::new(
                    sub.version,
                    sub.key_type.to_alg(),
                    sub.created_at,
                    None,
                    public_params,
                )?;
                let mut key = packet::SecretSubkey::new(
                    packet::PublicSubkey::from_inner(inner)?,
                    secret_params,
                )?;
                let embedded = sub
                    .can_sign
                    .then(|| {
                        key.sign_primary_key_binding(&mut rng, &primary_public, &Password::empty())
                    })
                    .transpose()?;
                if let Some(passphrase) = &sub.passphrase {
                    let s2k = sub
                        .s2k
                        .clone()
                        .unwrap_or_else(|| S2kParams::new_default(&mut rng, sub.version));
                    key.set_password_with_s2k(&passphrase.as_str().into(), s2k)?;
                }
                let keyflags = flags(sub.can_sign, sub.can_encrypt, sub.can_authenticate);
                let binding = key.sign(
                    &mut rng,
                    &primary_key,
                    primary_key.public_key(),
                    &key_pw,
                    keyflags,
                    embedded,
                )?;
                Ok(SignedSecretSubKey {
                    key,
                    signatures: vec![binding],
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(SignedSecretKey {
            primary_key,
            details,
            public_subkeys: Vec::<SignedPublicSubKey>::new(),
            secret_subkeys,
        })
    }
}
