//! What keys can do, and the per-algorithm dispatch behind it.

use std::fmt::Debug;

use bytes::Bytes;
use glomar::zeroize::Zeroizing;

use crate::composed::PlainSessionKey;
use crate::crypto::checksum;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::crypto::{dsa, elgamal};
use crate::crypto::{
    ecdh, ecdsa, ed448, ed25519, kyber, ml_dsa65_brainpool_p384, ml_dsa65_ed25519, ml_dsa65_p384,
    ml_dsa87_brainpool_p512, ml_dsa87_ed448, ml_dsa87_p521, ml_kem768_brainpool_p384,
    ml_kem768_p384, ml_kem768_x25519, ml_kem1024_brainpool_p512, ml_kem1024_p521, ml_kem1024_x448,
    rsa, slh_dsa_shake128f, slh_dsa_shake128s, slh_dsa_shake256s, x448, x25519,
};
use crate::errors::Result;
use crate::types::{
    EcdhKdfType, EcdhPublicParams, EddsaLegacyPublicParams, EskType, Fingerprint, KeyId,
    KeyVersion, Password, PkeskBytes, PublicParams, SignatureBytes, Timestamp,
};

/// The public facts of a key.
pub trait KeyDetails: Debug {
    /// The key version.
    fn version(&self) -> KeyVersion;
    /// The fingerprint.
    fn fingerprint(&self) -> Fingerprint;
    /// The eight-octet key ID.
    fn legacy_key_id(&self) -> KeyId;
    /// The algorithm.
    fn algorithm(&self) -> PublicKeyAlgorithm;
    /// The creation time.
    fn created_at(&self) -> Timestamp;
    /// A v2 or v3 key's validity in days.
    fn legacy_v3_expiration_days(&self) -> Option<u16>;
    /// The public key material.
    fn public_params(&self) -> &PublicParams;
}

/// A key that signs.
pub trait SigningKey: KeyDetails {
    /// Signs the digest `data`, unlocking the key with `key_pw`.
    ///
    /// # Errors
    ///
    /// If the key cannot sign with `hash`, or does not unlock.
    fn sign(&self, key_pw: &Password, hash: HashAlgorithm, data: &[u8]) -> Result<SignatureBytes>;

    /// The hash this key signs with by default.
    fn hash_alg(&self) -> HashAlgorithm;
}

/// A key that verifies signatures.
pub trait VerifyingKey: KeyDetails {
    /// Verifies the signature `sig` of the digest `data`.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    fn verify(&self, hash: HashAlgorithm, data: &[u8], sig: &SignatureBytes) -> Result<()>;
}

/// A key that session keys are encrypted to.
pub trait EncryptionKey: KeyDetails {
    /// Encrypts `plain`: in v3, the cipher octet, then the session key and,
    /// except for X25519, X448 and ML-KEM, its checksum.
    ///
    /// # Errors
    ///
    /// If the algorithm cannot encrypt.
    fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> Result<PkeskBytes>;
}

/// A key that decrypts session keys.
pub trait DecryptionKey: KeyDetails {
    /// Decrypts `values`: the outer error if the key does not unlock, the
    /// inner one if decryption fails.
    ///
    /// # Errors
    ///
    /// If the key does not unlock with `key_pw`.
    fn decrypt(
        &self,
        key_pw: &Password,
        values: &PkeskBytes,
        typ: EskType,
    ) -> Result<Result<PlainSessionKey>>;
}

macro_rules! delegate_key_details {
    ($(impl$(<$t:ident: $bound:ident>)? for $ty:ty;)+) => {$(
        impl$(<$t: $bound>)? KeyDetails for $ty {
            fn version(&self) -> KeyVersion {
                (**self).version()
            }
            fn fingerprint(&self) -> Fingerprint {
                (**self).fingerprint()
            }
            fn legacy_key_id(&self) -> KeyId {
                (**self).legacy_key_id()
            }
            fn algorithm(&self) -> PublicKeyAlgorithm {
                (**self).algorithm()
            }
            fn created_at(&self) -> Timestamp {
                (**self).created_at()
            }
            fn legacy_v3_expiration_days(&self) -> Option<u16> {
                (**self).legacy_v3_expiration_days()
            }
            fn public_params(&self) -> &PublicParams {
                (**self).public_params()
            }
        }
    )+};
}

delegate_key_details! {
    impl<T: KeyDetails> for &T;
    impl for Box<&dyn SigningKey>;
}

impl SigningKey for Box<&dyn SigningKey> {
    fn sign(&self, key_pw: &Password, hash: HashAlgorithm, data: &[u8]) -> Result<SignatureBytes> {
        (**self).sign(key_pw, hash, data)
    }

    fn hash_alg(&self) -> HashAlgorithm {
        (**self).hash_alg()
    }
}

impl<T: VerifyingKey> VerifyingKey for &T {
    fn verify(&self, hash: HashAlgorithm, data: &[u8], sig: &SignatureBytes) -> Result<()> {
        (**self).verify(hash, data, sig)
    }
}

impl<T: EncryptionKey> EncryptionKey for &T {
    fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
        &self,
        rng: R,
        plain: &[u8],
        typ: EskType,
    ) -> Result<PkeskBytes> {
        (**self).encrypt(rng, plain, typ)
    }
}

impl<T: DecryptionKey> DecryptionKey for &T {
    fn decrypt(
        &self,
        key_pw: &Password,
        values: &PkeskBytes,
        typ: EskType,
    ) -> Result<Result<PlainSessionKey>> {
        (**self).decrypt(key_pw, values, typ)
    }
}

/// The hash of a key's fingerprint input (glomar: by algorithm, not by
/// RustCrypto digest type).
pub trait Imprint {
    /// The `hash` digest of the key packet's fingerprint input.
    ///
    /// # Errors
    ///
    /// For an unsupported hash.
    fn imprint(&self, hash: HashAlgorithm) -> Result<Vec<u8>>;
}

/// Verifies `sig` of the digest `hashed` with `params`.
pub(crate) fn verify(
    params: &PublicParams,
    hash: HashAlgorithm,
    hashed: &[u8],
    sig: &SignatureBytes,
) -> Result<()> {
    match params {
        PublicParams::RSA(p) => {
            let [s] = sig.mpis()? else {
                bail!("an RSA signature has one MPI")
            };
            rsa::verify(p, hash, hashed, s.as_bytes())
        }
        PublicParams::DSA(p) => dsa::verify(p, hash, hashed, sig.mpis()?),
        PublicParams::ECDSA(p) => ecdsa::verify(p, hash, hashed, sig.mpis()?),
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { key }) => {
            let [r, s] = sig.mpis()? else {
                bail!("an EdDSA signature has two MPIs")
            };
            let pad = |m: &crate::types::Mpi| {
                crate::util::left_pad(m.as_bytes(), 32)
                    .ok_or_else(|| format_err!("EdDSA signature value too long"))
            };
            ed25519::verify(key, hash, hashed, &[pad(r)?, pad(s)?].concat())
        }
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed448 { key }) => {
            let [r, s] = sig.mpis()? else {
                bail!("an EdDSA signature has two MPIs")
            };
            let pad = |m: &crate::types::Mpi| {
                crate::util::left_pad(m.as_bytes(), ed448::KEY_LEN)
                    .ok_or_else(|| format_err!("EdDSA signature value too long"))
            };
            ed448::verify(key, hash, hashed, &[pad(r)?, pad(s)?].concat())
        }
        PublicParams::Ed25519(p) => ed25519::verify(&p.key, hash, hashed, sig.native()?),
        PublicParams::Ed448(p) => ed448::verify(&p.key, hash, hashed, sig.native()?),
        PublicParams::MlDsa65Ed25519(p) => ml_dsa65_ed25519::verify(p, hash, hashed, sig.native()?),
        PublicParams::MlDsa87Ed448(p) => ml_dsa87_ed448::verify(p, hash, hashed, sig.native()?),
        PublicParams::MlDsa65P384(p) => ml_dsa65_p384::verify(p, hash, hashed, sig.native()?),
        PublicParams::MlDsa65BrainpoolP384(p) => {
            ml_dsa65_brainpool_p384::verify(p, hash, hashed, sig.native()?)
        }
        PublicParams::MlDsa87P521(p) => ml_dsa87_p521::verify(p, hash, hashed, sig.native()?),
        PublicParams::MlDsa87BrainpoolP512(p) => {
            ml_dsa87_brainpool_p512::verify(p, hash, hashed, sig.native()?)
        }
        PublicParams::SlhDsaShake128s(p) => {
            slh_dsa_shake128s::verify(p, hash, hashed, sig.native()?)
        }
        PublicParams::SlhDsaShake128f(p) => {
            slh_dsa_shake128f::verify(p, hash, hashed, sig.native()?)
        }
        PublicParams::SlhDsaShake256s(p) => {
            slh_dsa_shake256s::verify(p, hash, hashed, sig.native()?)
        }
        other => Err(unsupported_err!("verifying with {}", params_name(other))),
    }
}

const fn params_name(params: &PublicParams) -> &'static str {
    match params {
        PublicParams::DSA(_) => "DSA",
        PublicParams::Elgamal(_) => "ElGamal",
        PublicParams::ECDH(_) | PublicParams::X25519(_) | PublicParams::X448(_) => {
            "an encryption key"
        }
        PublicParams::Kyber(_)
        | PublicParams::MlKem768X25519(_)
        | PublicParams::MlKem1024X448(_)
        | PublicParams::MlKem768P384(_)
        | PublicParams::MlKem768BrainpoolP384(_)
        | PublicParams::MlKem1024P521(_)
        | PublicParams::MlKem1024BrainpoolP512(_) => "an ML-KEM key",
        _ => "this algorithm",
    }
}

/// `plain` split into the v3 cipher octet and the rest.
fn split_v3(plain: &[u8], typ: EskType) -> Result<(Option<SymmetricKeyAlgorithm>, &[u8])> {
    match typ {
        EskType::V6 => Ok((None, plain)),
        EskType::V3_4 => {
            let (&sym, rest) = plain
                .split_first()
                .ok_or_else(|| format_err!("empty session key"))?;
            let sym = SymmetricKeyAlgorithm::from(sym);
            ensure!(
                matches!(
                    sym,
                    SymmetricKeyAlgorithm::AES128
                        | SymmetricKeyAlgorithm::AES192
                        | SymmetricKeyAlgorithm::AES256
                ),
                "{sym:?} cannot be wrapped for this algorithm (RFC 9580 §5.1.6)"
            );
            Ok((Some(sym), rest))
        }
    }
}

/// Encrypts `plain` (see [`EncryptionKey::encrypt`]) to `params`, for the
/// recipient with fingerprint `fingerprint`.
pub(crate) fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
    mut rng: R,
    key: &impl KeyDetails,
    plain: &[u8],
    typ: EskType,
) -> Result<PkeskBytes> {
    let params = key.public_params();
    Ok(match params {
        PublicParams::RSA(p) => rsa::encrypt(&mut rng, p, plain)?,
        PublicParams::Elgamal(p) => elgamal::encrypt(&mut rng, p, plain)?,
        PublicParams::ECDH(p) => {
            if matches!(key.version(), KeyVersion::V5 | KeyVersion::V6) {
                ensure_kdf_defaults(p)?;
            }
            ecdh::encrypt(&mut rng, p, &ecdh_fingerprint(p, &key.fingerprint()), plain)?
        }
        PublicParams::X25519(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ephemeral, wrapped) = x25519::encrypt(&mut rng, &p.key, key)?;
            PkeskBytes::X25519 {
                ephemeral,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::X448(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ephemeral, wrapped) = x448::encrypt(&mut rng, p, key)?;
            PkeskBytes::X448 {
                ephemeral,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::Kyber(p) => {
            let (sym_alg, session_key) = split_v3(plain, typ)?;
            let sym_alg =
                sym_alg.ok_or_else(|| format_err!("Kyber keys need a v3 session key packet"))?;
            kyber::encrypt(p, key.fingerprint().as_bytes(), sym_alg, session_key)?
        }
        PublicParams::MlKem768X25519(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ecdh, ml_kem, wrapped) = ml_kem768_x25519::encrypt(&mut rng, p, key)?;
            PkeskBytes::MlKem768X25519 {
                ecdh_ciphertext: fixed(&ecdh)?,
                ml_kem_ciphertext: boxed(&ml_kem)?,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::MlKem1024X448(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ecdh, ml_kem, wrapped) = ml_kem1024_x448::encrypt(&mut rng, p, key)?;
            PkeskBytes::MlKem1024X448 {
                ecdh_ciphertext: fixed(&ecdh)?,
                ml_kem_ciphertext: boxed(&ml_kem)?,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::MlKem768P384(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ecdh, ml_kem, wrapped) = ml_kem768_p384::encrypt(&mut rng, p, key)?;
            PkeskBytes::MlKem768P384 {
                ecdh_ciphertext: boxed(&ecdh)?,
                ml_kem_ciphertext: boxed(&ml_kem)?,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::MlKem768BrainpoolP384(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ecdh, ml_kem, wrapped) = ml_kem768_brainpool_p384::encrypt(&mut rng, p, key)?;
            PkeskBytes::MlKem768BrainpoolP384 {
                ecdh_ciphertext: boxed(&ecdh)?,
                ml_kem_ciphertext: boxed(&ml_kem)?,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::MlKem1024P521(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ecdh, ml_kem, wrapped) = ml_kem1024_p521::encrypt(&mut rng, p, key)?;
            PkeskBytes::MlKem1024P521 {
                ecdh_ciphertext: boxed(&ecdh)?,
                ml_kem_ciphertext: boxed(&ml_kem)?,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        PublicParams::MlKem1024BrainpoolP512(p) => {
            let (sym_alg, key) = split_v3(plain, typ)?;
            let (ecdh, ml_kem, wrapped) = ml_kem1024_brainpool_p512::encrypt(&mut rng, p, key)?;
            PkeskBytes::MlKem1024BrainpoolP512 {
                ecdh_ciphertext: boxed(&ecdh)?,
                ml_kem_ciphertext: boxed(&ml_kem)?,
                session_key: Bytes::from(wrapped),
                sym_alg,
            }
        }
        other => return Err(unsupported_err!("encrypting to {}", params_name(other))),
    })
}

/// RFC 9580 §9.2 and draft-koch-librepgp-05 §13.5: v5 and v6 ECDH keys
/// must use their curve's KDF hash and key-wrap cipher.
fn ensure_kdf_defaults(params: &EcdhPublicParams) -> Result<()> {
    if matches!(
        params,
        EcdhPublicParams::Curve25519Legacy { .. } | EcdhPublicParams::Unsupported { .. }
    ) {
        return Ok(());
    }
    let (curve, (hash, alg_sym)) = (params.curve(), params.kdf());
    ensure!(
        curve.hash_algo()? == hash && curve.sym_algo()? == alg_sym,
        "KDF parameters {hash:?}, {alg_sym:?} are not allowed for {curve} in v5 and v6 keys"
    );
    Ok(())
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| format_err!("ciphertext length"))
}

fn boxed<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>> {
    let boxed: Box<[u8]> = bytes.to_vec().into_boxed_slice();
    boxed
        .try_into()
        .map_err(|_| format_err!("ciphertext length"))
}

/// The input of [`EncryptionKey::encrypt`] for `key`.
pub(crate) fn prepare_session_key(
    alg: Option<SymmetricKeyAlgorithm>,
    key: &[u8],
    params: &PublicParams,
) -> Zeroizing<Vec<u8>> {
    let mut data = Zeroizing::new(Vec::with_capacity(key.len().saturating_add(3)));
    if let Some(alg) = alg {
        data.push(alg.into());
    }
    data.extend_from_slice(key);
    if !wraps_bare_key(params) {
        data.extend_from_slice(&checksum::calculate_simple(key).to_be_bytes());
    }
    data
}

/// Whether the algorithm wraps the session key without a checksum.
const fn wraps_bare_key(params: &PublicParams) -> bool {
    matches!(
        params,
        PublicParams::X25519(_)
            | PublicParams::X448(_)
            | PublicParams::Kyber(_)
            | PublicParams::MlKem768X25519(_)
            | PublicParams::MlKem1024X448(_)
            | PublicParams::MlKem768P384(_)
            | PublicParams::MlKem768BrainpoolP384(_)
            | PublicParams::MlKem1024P521(_)
            | PublicParams::MlKem1024BrainpoolP512(_)
    )
}

/// The session key from the decrypted encoding `plain`: v3 starts with
/// the cipher octet, and all but the bare-key algorithms end with a
/// checksum. `sym_alg` is the v3 cipher of the bare-key formats.
pub(crate) fn decode_session_key(
    plain: &[u8],
    typ: EskType,
    params: &PublicParams,
    sym_alg: Option<SymmetricKeyAlgorithm>,
) -> Result<PlainSessionKey> {
    let (sym, rest) = match (typ, wraps_bare_key(params)) {
        (EskType::V6, _) => (None, plain),
        (EskType::V3_4, true) => (sym_alg, plain),
        (EskType::V3_4, false) => {
            let (&sym, rest) = plain
                .split_first()
                .ok_or_else(|| format_err!("empty session key"))?;
            (Some(SymmetricKeyAlgorithm::from(sym)), rest)
        }
    };
    let key = if wraps_bare_key(params) {
        rest
    } else {
        let (key, sum) = rest
            .split_last_chunk::<2>()
            .ok_or_else(|| format_err!("session key too short"))?;
        checksum::simple(*sum, key)?;
        key
    };
    let key = crate::composed::RawSessionKey::from(key);
    Ok(match sym {
        Some(sym_alg) => {
            ensure!(
                key.len() == sym_alg.key_size(),
                "session key of the wrong length for {sym_alg:?}"
            );
            PlainSessionKey::V3_4 { sym_alg, key }
        }
        None => PlainSessionKey::V6 { key },
    })
}

/// The fingerprint ECDH's KDF names for this key.
pub(crate) fn ecdh_fingerprint(params: &EcdhPublicParams, own: &Fingerprint) -> Vec<u8> {
    match params {
        EcdhPublicParams::Curve25519Legacy {
            ecdh_kdf_type:
                EcdhKdfType::Replaced {
                    replacement_fingerprint,
                },
            ..
        } => replacement_fingerprint.to_vec(),
        // draft-koch-librepgp-05 §13.5: the 20 leftmost octets.
        _ => match own {
            Fingerprint::V5(fp) => fp.get(..20).unwrap_or_default().to_vec(),
            _ => own.as_bytes().to_vec(),
        },
    }
}
