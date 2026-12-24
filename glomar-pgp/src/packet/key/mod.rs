//! Key packets (RFC 9580 §5.5, draft-koch-librepgp-05 §5.5 for v5).

mod public;
mod secret;

use std::io::Write;

pub use public::{PublicKey, PublicSubkey};
pub use secret::{SecretKey, SecretSubkey};

use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::errors::Result;
use crate::parsing::Reader;
use crate::ser::Serialize;
use crate::types::{
    EcdhPublicParams, Fingerprint, KeyDetails, KeyId, KeyVersion, PublicParams, SignatureBytes,
    Timestamp, VerifyingKey,
};
use crate::util::{write_be_u16, write_be_u32, write_u8};

/// The fields every key packet starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubKeyInner {
    version: KeyVersion,
    algorithm: PublicKeyAlgorithm,
    created_at: Timestamp,
    legacy_v3_expiration_days: Option<u16>,
    public_params: PublicParams,
}

impl PubKeyInner {
    /// The key fields.
    ///
    /// # Errors
    ///
    /// For combinations RFC 9580 and RFC 9980 forbid: v2 and v3 keys other
    /// than RSA, the legacy Curve25519 formats outside v4, and the v6-only
    /// algorithms outside v6.
    pub fn new(
        version: KeyVersion,
        algorithm: PublicKeyAlgorithm,
        created_at: Timestamp,
        legacy_v3_expiration_days: Option<u16>,
        public_params: PublicParams,
    ) -> Result<Self> {
        use PublicParams as P;
        ensure!(
            public_params.matches(algorithm),
            "{algorithm:?} doesn't match the key material"
        );
        let legacy = matches!(version, KeyVersion::V2 | KeyVersion::V3);
        if legacy {
            ensure!(
                matches!(
                    algorithm,
                    PublicKeyAlgorithm::RSA
                        | PublicKeyAlgorithm::RSAEncrypt
                        | PublicKeyAlgorithm::RSASign
                ),
                "invalid algorithm {algorithm:?} for key version {version:?}"
            );
            ensure!(
                legacy_v3_expiration_days.is_some(),
                "v2 and v3 keys carry a validity period"
            );
        }
        // RFC 9580 §5.5.5.5, §5.5.5.6; LibrePGP's v5 keys still use them.
        if version == KeyVersion::V6 {
            ensure!(
                !matches!(
                    public_params,
                    P::ECDH(
                        EcdhPublicParams::Curve25519Legacy { .. }
                            | EcdhPublicParams::Curve448Legacy { .. }
                    ) | P::EdDSALegacy(_)
                ),
                "the legacy EdDSA and ECDH formats are illegal for v6 keys"
            );
        }
        if !matches!(version, KeyVersion::V4 | KeyVersion::V6) {
            ensure!(
                !matches!(public_params, P::MlKem768X25519(_)),
                "ML-KEM-768+X25519 needs a v4 or v6 key"
            );
        }
        // The key derivation names a v5 fingerprint.
        ensure!(
            version == KeyVersion::V5 || !matches!(public_params, P::Kyber(_)),
            "LibrePGP's Kyber needs a v5 key"
        );
        if version != KeyVersion::V6 {
            ensure!(
                !matches!(
                    public_params,
                    P::MlKem1024X448(_)
                        | P::MlKem768P384(_)
                        | P::MlKem768BrainpoolP384(_)
                        | P::MlKem1024P521(_)
                        | P::MlKem1024BrainpoolP512(_)
                        | P::MlDsa65Ed25519(_)
                        | P::MlDsa87Ed448(_)
                        | P::MlDsa65P384(_)
                        | P::MlDsa65BrainpoolP384(_)
                        | P::MlDsa87P521(_)
                        | P::MlDsa87BrainpoolP512(_)
                        | P::SlhDsaShake128s(_)
                        | P::SlhDsaShake128f(_)
                        | P::SlhDsaShake256s(_)
                ),
                "{algorithm:?} is illegal for key version {}",
                u8::from(version)
            );
        }
        Ok(Self {
            version,
            algorithm,
            created_at,
            legacy_v3_expiration_days: if legacy {
                legacy_v3_expiration_days
            } else {
                None
            },
            public_params,
        })
    }

    pub(crate) fn parse(r: &mut Reader) -> Result<Self> {
        let version = KeyVersion::from(r.u8("key version")?);
        let created_at = Timestamp::from_secs(r.be_u32("key creation time")?);
        match version {
            KeyVersion::V2 | KeyVersion::V3 => {
                let expiration = r.be_u16("key validity")?;
                let alg = PublicKeyAlgorithm::from(r.u8("key algorithm")?);
                let params = PublicParams::parse(alg, None, r)?;
                Self::new(version, alg, created_at, Some(expiration), params)
            }
            KeyVersion::V4 => {
                let alg = PublicKeyAlgorithm::from(r.u8("key algorithm")?);
                let params = PublicParams::parse(alg, None, r)?;
                Self::new(version, alg, created_at, None, params)
            }
            KeyVersion::V5 | KeyVersion::V6 => {
                let alg = PublicKeyAlgorithm::from(r.u8("key algorithm")?);
                let len = usize::try_from(r.be_u32("key material length")?)?;
                ensure!(len > 0, "key length must not be 0");
                let params = PublicParams::parse(alg, Some(len), r)?;
                Self::new(version, alg, created_at, None, params)
            }
            KeyVersion::Other(v) => Err(unsupported_err!("key version {v}")),
        }
    }

    /// The material behind the fingerprint, after its prefix octet.
    fn fingerprint_input(&self) -> Result<Vec<u8>> {
        let body = self.to_bytes()?;
        let mut out = Vec::with_capacity(body.len().saturating_add(5));
        match self.version {
            KeyVersion::V4 => {
                write_u8(&mut out, 0x99)?;
                write_be_u16(&mut out, u16::try_from(body.len())?)?;
            }
            KeyVersion::V5 | KeyVersion::V6 => {
                write_u8(
                    &mut out,
                    if self.version == KeyVersion::V5 {
                        0x9a
                    } else {
                        0x9b
                    },
                )?;
                write_be_u32(&mut out, u32::try_from(body.len())?)?;
            }
            // RFC 4880 §12.2: the MPI bodies of `n` and `e`, without lengths.
            KeyVersion::V2 | KeyVersion::V3 => {
                let PublicParams::RSA(rsa) = &self.public_params else {
                    bail!("a {:?} key that is not RSA", self.version);
                };
                return Ok([rsa.n.as_bytes(), rsa.e.as_bytes()].concat());
            }
            KeyVersion::Other(v) => return Err(unsupported_err!("fingerprints of v{v} keys")),
        }
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// The digest `hash` of the fingerprint input.
    pub(crate) fn imprint(&self, hash: HashAlgorithm) -> Result<Vec<u8>> {
        Ok(hash.digest(&self.fingerprint_input()?)?)
    }

    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    pub(crate) const fn is_forwardee_key(&self) -> bool {
        matches!(
            self.public_params,
            PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy {
                ecdh_kdf_type: crate::types::EcdhKdfType::Replaced { .. },
                ..
            })
        )
    }
}

impl KeyDetails for PubKeyInner {
    fn version(&self) -> KeyVersion {
        self.version
    }

    /// The fingerprint; an empty [`Fingerprint::Unknown`] for a key of an
    /// unknown version, or a v2 or v3 key that is not RSA.
    fn fingerprint(&self) -> Fingerprint {
        let hash = match self.version {
            KeyVersion::V2 | KeyVersion::V3 => HashAlgorithm::Md5,
            KeyVersion::V4 => HashAlgorithm::Sha1,
            KeyVersion::V5 | KeyVersion::V6 => HashAlgorithm::Sha256,
            KeyVersion::Other(_) => return Fingerprint::Unknown(Box::default()),
        };
        self.imprint(hash)
            .and_then(|fp| Fingerprint::new(self.version, &fp))
            .unwrap_or_else(|_| Fingerprint::Unknown(Box::default()))
    }

    fn legacy_key_id(&self) -> KeyId {
        match (&self.version, &self.public_params) {
            (KeyVersion::V2 | KeyVersion::V3, PublicParams::RSA(p)) => {
                let n = p.n.as_bytes();
                let mut id = [0; 8];
                id.iter_mut()
                    .rev()
                    .zip(n.iter().rev())
                    .for_each(|(d, s)| *d = *s);
                KeyId::new(id)
            }
            _ => self.fingerprint().key_id().unwrap_or(KeyId::new([0; 8])),
        }
    }

    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    fn created_at(&self) -> Timestamp {
        self.created_at
    }

    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.legacy_v3_expiration_days
    }

    fn public_params(&self) -> &PublicParams {
        &self.public_params
    }
}

impl VerifyingKey for PubKeyInner {
    fn verify(&self, hash: HashAlgorithm, data: &[u8], sig: &SignatureBytes) -> Result<()> {
        crate::types::key_traits::verify(&self.public_params, hash, data, sig)
    }
}

impl Serialize for PubKeyInner {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        write_u8(w, self.version.into())?;
        self.created_at.to_writer(w)?;
        match self.version {
            KeyVersion::V2 | KeyVersion::V3 => {
                write_be_u16(w, self.legacy_v3_expiration_days.unwrap_or(0))?;
                write_u8(w, self.algorithm.into())?;
            }
            KeyVersion::V4 => write_u8(w, self.algorithm.into())?,
            KeyVersion::V5 | KeyVersion::V6 => {
                write_u8(w, self.algorithm.into())?;
                write_be_u32(w, u32::try_from(self.public_params.write_len())?)?;
            }
            KeyVersion::Other(v) => return Err(unsupported_err!("key version {v}")),
        }
        self.public_params.to_writer(w)
    }

    fn write_len(&self) -> usize {
        let fields = match self.version {
            KeyVersion::V2 | KeyVersion::V3 => 8,
            KeyVersion::V5 | KeyVersion::V6 => 10,
            _ => 6,
        };
        self.public_params.write_len().saturating_add(fields)
    }
}

/// `KeyDetails` and `Imprint` by delegation to the field `$inner`.
macro_rules! delegate_key_details {
    ($name:ident, $($inner:ident).+) => {
        impl $crate::types::KeyDetails for $name {
            fn version(&self) -> $crate::types::KeyVersion {
                self.$($inner).+.version()
            }

            fn fingerprint(&self) -> $crate::types::Fingerprint {
                self.$($inner).+.fingerprint()
            }

            fn legacy_key_id(&self) -> $crate::types::KeyId {
                self.$($inner).+.legacy_key_id()
            }

            fn algorithm(&self) -> $crate::crypto::public_key::PublicKeyAlgorithm {
                self.$($inner).+.algorithm()
            }

            fn created_at(&self) -> $crate::types::Timestamp {
                self.$($inner).+.created_at()
            }

            fn legacy_v3_expiration_days(&self) -> Option<u16> {
                self.$($inner).+.legacy_v3_expiration_days()
            }

            fn public_params(&self) -> &$crate::types::PublicParams {
                self.$($inner).+.public_params()
            }
        }

        impl $crate::types::Imprint for $name {
            fn imprint(&self, hash: $crate::crypto::hash::HashAlgorithm) -> $crate::errors::Result<Vec<u8>> {
                self.$($inner).+.imprint(hash)
            }
        }
    };
}

pub(crate) use delegate_key_details;
