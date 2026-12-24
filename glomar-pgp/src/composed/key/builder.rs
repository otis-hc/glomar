//! Key generation parameters, with rPGP's `derive_builder` builders.

use super::KeyDetails;
use crate::composed::{SignedPublicSubKey, SignedSecretKey, SignedSecretSubKey};
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::crypto::{
    ecdh, ecdsa, ed448, ed25519, eddsa_legacy, kyber, ml_dsa65_brainpool_p384, ml_dsa65_ed25519,
    ml_dsa65_p384, ml_dsa87_brainpool_p512, ml_dsa87_ed448, ml_dsa87_p521,
    ml_kem768_brainpool_p384, ml_kem768_p384, ml_kem768_x25519, ml_kem1024_brainpool_p512,
    ml_kem1024_p521, ml_kem1024_x448, rsa, slh_dsa_shake128f, slh_dsa_shake128s, slh_dsa_shake256s,
    x448, x25519,
};
use crate::errors::Result;
use crate::packet::{self, Features, KeyFlags, PubKeyInner, UserAttribute, UserId};
use crate::types::{
    CompressionAlgorithm, Duration, Ed448PublicParams, EddsaLegacyPublicParams, KeyDetails as _,
    KeyVersion, PacketHeaderVersion, Password, PlainSecretParams, PublicParams, S2kParams,
    SecretParams, Timestamp,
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
    /// EdDSA over Ed448 as GnuPG's v5 keys use it. Not in rPGP.
    Ed448Legacy,
    /// LibrePGP's ML-KEM-768 with ECDH over a 256- or 384-bit curve, for v5
    /// keys. Not in rPGP.
    Kyber768(ECCCurve),
    /// LibrePGP's ML-KEM-1024 with ECDH over a curve, for v5 keys. Not in
    /// rPGP.
    Kyber1024(ECCCurve),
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
            Self::Ed25519Legacy | Self::Ed448Legacy => A::EdDSALegacy,
            Self::Kyber768(_) | Self::Kyber1024(_) => A::Kyber,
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
                | Self::Kyber768(_)
                | Self::Kyber1024(_)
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
                | Self::Kyber768(_)
                | Self::Kyber1024(_)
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

    /// Whether a key of `version` may use it.
    fn check_version(&self, version: KeyVersion) -> std::result::Result<(), String> {
        let v5_only = matches!(
            self,
            Self::Ed448Legacy | Self::Kyber768(_) | Self::Kyber1024(_)
        );
        let librepgp = v5_only
            || matches!(
                self,
                Self::Rsa(_) | Self::ECDH(_) | Self::ECDSA(_) | Self::Ed25519Legacy
            );
        match version {
            KeyVersion::V5 if librepgp => Ok(()),
            KeyVersion::V5 => Err(format!("LibrePGP's V5 keys do not support {self:?}")),
            _ if v5_only => Err(format!("{self:?} requires a V5 key")),
            _ => Ok(()),
        }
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
        macro_rules! pair {
            ($variant:ident, $secret:expr) => {{
                let secret = $secret;
                (
                    PublicParams::$variant((&secret).into()),
                    PlainSecretParams::$variant(secret),
                )
            }};
        }
        macro_rules! fixed {
            ($module:ident, $variant:ident) => {
                pair!($variant, $module::SecretKey::generate(&mut rng)?)
            };
        }
        let (public, secret) = match self {
            Self::Rsa(bits) => {
                let bits = usize::try_from(*bits)?;
                pair!(RSA, rsa::SecretKey::generate(&mut rng, bits)?)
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
            Self::Ed448Legacy => {
                let secret = ed448::SecretKey::generate(&mut rng);
                let public = Ed448PublicParams::from(&secret);
                (
                    PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed448 { key: public.key }),
                    PlainSecretParams::EdDSALegacy(eddsa_legacy::SecretKey::Ed448(secret)),
                )
            }
            Self::Kyber768(curve) => {
                let set = kyber::ParameterSet::MlKem768;
                pair!(Kyber, kyber::SecretKey::generate(&mut rng, curve, set)?)
            }
            Self::Kyber1024(curve) => {
                let set = kyber::ParameterSet::MlKem1024;
                pair!(Kyber, kyber::SecretKey::generate(&mut rng, curve, set)?)
            }
            Self::ECDSA(curve) => {
                let secret = ecdsa::SecretKey::generate(&mut rng, curve)?;
                (
                    PublicParams::ECDSA((&secret).try_into()?),
                    PlainSecretParams::ECDSA(secret),
                )
            }
            Self::Ed25519 => {
                let mode = ed25519::Mode::Ed25519;
                pair!(Ed25519, ed25519::SecretKey::generate(&mut rng, mode))
            }
            Self::Ed448 => pair!(Ed448, ed448::SecretKey::generate(&mut rng)),
            Self::X25519 => pair!(X25519, x25519::SecretKey::generate(&mut rng)),
            Self::X448 => pair!(X448, x448::SecretKey::generate(&mut rng)),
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
        /// How long after its creation the key expires, by default never.
        /// Not in rPGP.
        expiration: Option<Duration> = None,
        /// Whether SEIPDv1 is announced, by default yes.
        feature_seipd_v1: bool = true,
        /// Whether SEIPDv2 is announced, by default yes.
        feature_seipd_v2: bool = true,
        /// Whether LibrePGP's OCB packet and v5 keys are announced, by
        /// default no: GnuPG then encrypts in a packet only LibrePGP
        /// implementations read. Not in rPGP.
        feature_librepgp: bool = false,
        /// The preferred ciphers.
        preferred_symmetric_algorithms: Vec<SymmetricKeyAlgorithm> = vec![SymmetricKeyAlgorithm::AES256],
        /// The preferred hashes, SHA-512, SHA-384 and SHA-256 by default
        /// (glomar: not empty, for which GnuPG signs with SHA-1).
        preferred_hash_algorithms: Vec<HashAlgorithm> = vec![HashAlgorithm::Sha512, HashAlgorithm::Sha384, HashAlgorithm::Sha256],
        /// The preferred compression.
        preferred_compression_algorithms: Vec<CompressionAlgorithm> = Vec::new(),
        /// The preferred AEAD ciphersuites.
        preferred_aead_algorithms: Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)> = vec![(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)],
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
        /// How long after its creation the key expires, by default never.
        /// Not in rPGP.
        expiration: Option<Duration> = None,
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
        let version = self.version.unwrap_or_default();
        validate_version(version, self.packet_version, self.key_type.as_ref())?;
        if self.key_type.as_ref().is_some_and(|k| !k.can_sign()) {
            return Err("The primary key must be able to certify".into());
        }
        for sub in self.subkeys.iter().flatten() {
            sub.check_primary(version)?;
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
        if version != KeyVersion::V6 && self.primary_user_id.is_none() {
            return Err(format!("{version:?} keys must have a primary User ID"));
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

fn validate_version(
    version: KeyVersion,
    format: Option<PacketHeaderVersion>,
    key_type: Option<&KeyType>,
) -> std::result::Result<(), String> {
    if let Some(key_type) = key_type {
        key_type.check_version(version)?;
    }
    match version {
        KeyVersion::V6 if format == Some(PacketHeaderVersion::Old) => {
            Err("V6 keys require OpenPGP packet headers".into())
        }
        KeyVersion::V4 | KeyVersion::V5 | KeyVersion::V6 => Ok(()),
        _ => Err("Only V4, V5 and V6 keys can be generated".into()),
    }
}

impl SubkeyParamsBuilder {
    fn validate(&self) -> std::result::Result<(), String> {
        validate_version(
            self.version.unwrap_or_default(),
            self.packet_version,
            self.key_type.as_ref(),
        )?;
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
        let primary_public = packet::PublicKey::from_inner_with_format(inner, self.packet_version)?;
        let mut primary_key = packet::SecretKey::new(primary_public, secret_params)?;
        let protect = self.passphrase.is_some();
        let key_pw = self.passphrase.map_or_else(Password::empty, Password::from);
        if protect {
            let s2k = self
                .s2k
                .unwrap_or_else(|| S2kParams::new_default(&mut rng, self.version));
            primary_key.set_password_with_s2k(&key_pw, s2k)?;
        }

        let mut keyflags = flags(self.can_sign, self.can_encrypt, self.can_authenticate);
        keyflags.set_certify(self.can_certify);
        let mut features = Features::default();
        features.set_seipd_v1(self.feature_seipd_v1);
        features.set_seipd_v2(self.feature_seipd_v2);
        features.set_librepgp(self.feature_librepgp);
        let primary_user_id = self
            .primary_user_id
            .map(|id| UserId::from_str(self.packet_version, id))
            .transpose()?;
        let user_ids = self
            .user_ids
            .iter()
            .map(|id| UserId::from_str(self.packet_version, id))
            .collect::<Result<Vec<_>>>()?;
        let mut details = KeyDetails::new(
            primary_user_id,
            user_ids,
            self.user_attributes,
            keyflags,
            features,
            self.preferred_symmetric_algorithms,
            self.preferred_hash_algorithms,
            self.preferred_compression_algorithms,
            self.preferred_aead_algorithms,
        );
        details.expiration = self.expiration;
        let details = details.sign(&mut rng, &primary_key, primary_key.public_key(), &key_pw)?;

        let secret_subkeys = self
            .subkeys
            .into_iter()
            .map(|sub| sub.generate(&mut rng, &primary_key, &key_pw))
            .collect::<Result<Vec<_>>>()?;

        Ok(SignedSecretKey {
            primary_key,
            details,
            public_subkeys: Vec::<SignedPublicSubKey>::new(),
            secret_subkeys,
        })
    }
}

impl SubkeyParams {
    fn check_primary(&self, primary: KeyVersion) -> std::result::Result<(), String> {
        if self.version.fits_primary(primary) {
            return Ok(());
        }
        Err(format!(
            "{primary:?} primary key may not be combined with {:?} subkey",
            self.version
        ))
    }

    /// Generates the subkey and binds it to `primary`, unlocked by
    /// `primary_pw`.
    pub(crate) fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: R,
        primary: &packet::SecretKey,
        primary_pw: &Password,
    ) -> Result<SignedSecretSubKey> {
        self.check_primary(primary.version())
            .map_err(|e| format_err!("{e}"))?;
        let (public_params, secret_params) = self.key_type.generate(&mut rng)?;
        let inner = PubKeyInner::new(
            self.version,
            self.key_type.to_alg(),
            self.created_at,
            None,
            public_params,
        )?;
        let mut key = packet::SecretSubkey::new(
            packet::PublicSubkey::from_inner_with_format(inner, self.packet_version)?,
            secret_params,
        )?;
        let primary_public = primary.public_key();
        let embedded = self
            .can_sign
            .then(|| key.sign_primary_key_binding(&mut rng, primary_public, &Password::empty()))
            .transpose()?;
        if let Some(passphrase) = self.passphrase {
            let s2k = self
                .s2k
                .unwrap_or_else(|| S2kParams::new_default(&mut rng, self.version));
            key.set_password_with_s2k(&passphrase.into(), s2k)?;
        }
        let binding = packet::bind_subkey(
            &mut rng,
            primary,
            primary_public,
            primary_pw,
            flags(self.can_sign, self.can_encrypt, self.can_authenticate),
            self.expiration,
            embedded,
            key.public_key(),
        )?;
        Ok(SignedSecretSubKey {
            key,
            signatures: vec![binding],
        })
    }
}
