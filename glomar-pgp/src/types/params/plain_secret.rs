//! Unencrypted secret key material (RFC 9580 §5.5.5, RFC 9980).

use std::io::{BufRead, Write};

use bytes::Bytes;
use glomar::zeroize::Zeroizing;

use crate::composed::PlainSessionKey;
use crate::crypto::checksum;
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::crypto::{
    Decryptor, Signer, dsa, ecdh, ecdsa, ed448, ed25519, eddsa_legacy, elgamal, kyber,
    ml_dsa65_brainpool_p384, ml_dsa65_ed25519, ml_dsa65_p384, ml_dsa87_brainpool_p512,
    ml_dsa87_ed448, ml_dsa87_p521, ml_kem768_brainpool_p384, ml_kem768_p384, ml_kem768_x25519,
    ml_kem1024_brainpool_p512, ml_kem1024_p521, ml_kem1024_x448, rsa, slh_dsa_shake128f,
    slh_dsa_shake128s, slh_dsa_shake256s, x448, x25519,
};
use crate::errors::Result;
use crate::parsing::{Reader, reader_from};
use crate::ser::Serialize;
use crate::types::key_traits::{decode_session_key, ecdh_fingerprint};
use crate::types::{
    EncryptedSecretParams, EskType, KeyDetails, KeyVersion, Mpi, PkeskBytes, PublicParams,
    RsaPublicParams, S2kParams, SignatureBytes, Tag,
};

/// Secret key material, by algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    missing_docs,
    clippy::large_enum_variant,
    reason = "rPGP's fields and layout"
)]
pub enum PlainSecretParams {
    RSA(rsa::SecretKey),
    DSA(dsa::SecretKey),
    ECDSA(ecdsa::SecretKey),
    ECDH(ecdh::SecretKey),
    Elgamal(elgamal::SecretKey),
    EdDSALegacy(eddsa_legacy::SecretKey),
    Ed25519(ed25519::SecretKey),
    X25519(x25519::SecretKey),
    X448(x448::SecretKey),
    Ed448(ed448::SecretKey),
    /// LibrePGP's. Not in rPGP.
    Kyber(kyber::SecretKey),
    MlKem768X25519(ml_kem768_x25519::SecretKey),
    MlKem1024X448(ml_kem1024_x448::SecretKey),
    MlKem768P384(ml_kem768_p384::SecretKey),
    MlKem768BrainpoolP384(ml_kem768_brainpool_p384::SecretKey),
    MlKem1024P521(ml_kem1024_p521::SecretKey),
    MlKem1024BrainpoolP512(ml_kem1024_brainpool_p512::SecretKey),
    MlDsa65Ed25519(ml_dsa65_ed25519::SecretKey),
    MlDsa87Ed448(ml_dsa87_ed448::SecretKey),
    MlDsa65P384(ml_dsa65_p384::SecretKey),
    MlDsa65BrainpoolP384(ml_dsa65_brainpool_p384::SecretKey),
    MlDsa87P521(ml_dsa87_p521::SecretKey),
    MlDsa87BrainpoolP512(ml_dsa87_brainpool_p512::SecretKey),
    SlhDsaShake128s(slh_dsa_shake128s::SecretKey),
    SlhDsaShake128f(slh_dsa_shake128f::SecretKey),
    SlhDsaShake256s(slh_dsa_shake256s::SecretKey),
    /// Material glomar cannot use, kept as read.
    Unknown {
        alg: PublicKeyAlgorithm,
        data: zeroize::Zeroizing<Vec<u8>>,
        pub_params: Bytes,
    },
}

/// An `EdDSALegacy` seed: an MPI, so without its leading zero octets.
fn parse_eddsa_legacy(
    r: &mut Reader,
    public: &crate::types::EddsaLegacyPublicParams,
) -> Result<eddsa_legacy::SecretKey> {
    use crate::types::EddsaLegacyPublicParams as P;
    let mpi = Mpi::parse_with_sos(r, matches!(public, P::Ed448 { .. }))?;
    let len = match public {
        P::Ed25519 { .. } => ed25519::KEY_LEN,
        P::Ed448 { .. } => ed448::KEY_LEN,
        P::Unsupported { curve, .. } => {
            let mut opaque = Vec::new();
            mpi.to_writer(&mut opaque)?;
            return Ok(eddsa_legacy::SecretKey::Unsupported {
                curve: curve.clone(),
                opaque: opaque.as_slice().into(),
            });
        }
    };
    let seed = crate::util::left_pad(mpi.as_bytes(), len)
        .map(Zeroizing::new)
        .ok_or_else(|| format_err!("EdDSA seed too long"))?;
    Ok(match public {
        P::Ed448 { .. } => eddsa_legacy::SecretKey::Ed448(ed448::SecretKey::try_from_bytes(
            seed.as_slice()
                .try_into()
                .map_err(|_| format_err!("EdDSA seed"))?,
        )?),
        _ => eddsa_legacy::SecretKey::Ed25519(ed25519::SecretKey::try_from_bytes(
            seed.as_slice()
                .try_into()
                .map_err(|_| format_err!("EdDSA seed"))?,
            ed25519::Mode::EdDSALegacy,
        )?),
    })
}

/// RSA's `d`, `p`, `q` and `u`; `None` for keys glomar cannot load (e is
/// not 65537, odd prime sizes), which still parse.
#[allow(clippy::many_single_char_names, reason = "RFC 9580's names")]
fn parse_rsa(r: &mut Reader, public: &RsaPublicParams) -> Result<Option<rsa::SecretKey>> {
    let [d, p, q, u] = [
        Mpi::parse(r)?,
        Mpi::parse(r)?,
        Mpi::parse(r)?,
        Mpi::parse(r)?,
    ];
    Ok(rsa::SecretKey::from_parts(
        public,
        d.as_bytes(),
        p.as_bytes(),
        q.as_bytes(),
        u.as_bytes(),
    )
    .ok())
}

fn array<const N: usize>(r: &mut Reader) -> Result<Zeroizing<[u8; N]>> {
    Ok(Zeroizing::new(r.array::<N>("secret key")?))
}

impl PlainSecretParams {
    /// Reads the material and, before v6, its two-octet checksum.
    ///
    /// # Errors
    ///
    /// If the input ends early, the checksum fails or the key is invalid.
    pub fn try_from_reader<B: BufRead>(
        r: B,
        version: KeyVersion,
        alg: PublicKeyAlgorithm,
        public: &PublicParams,
    ) -> Result<Self> {
        Self::parse(&mut reader_from(r)?, version, alg, public, true)
    }

    /// Reads the material alone.
    ///
    /// # Errors
    ///
    /// If the input ends early or the key is invalid.
    pub fn try_from_reader_no_checksum<B: BufRead>(
        r: B,
        version: KeyVersion,
        alg: PublicKeyAlgorithm,
        public: &PublicParams,
    ) -> Result<Self> {
        Self::parse(&mut reader_from(r)?, version, alg, public, false)
    }

    pub(crate) fn parse(
        r: &mut Reader,
        version: KeyVersion,
        alg: PublicKeyAlgorithm,
        public: &PublicParams,
        checksum: bool,
    ) -> Result<Self> {
        let before = r.snapshot();
        let params = Self::parse_material(r, alg, public)?;
        let raw = before.slice(..before.len().saturating_sub(r.len()));
        if checksum && version != KeyVersion::V6 && !matches!(public, PublicParams::Unknown { .. })
        {
            let sum = r.array::<2>("secret key checksum")?;
            checksum::simple(sum, &raw)?;
        }
        params.ensure_matches(public)?;
        Ok(params)
    }

    /// Refuses material whose public key is not the packet's, against key
    /// overwriting. RSA, DSA and ElGamal check theirs when loaded or used.
    fn ensure_matches(&self, public: &PublicParams) -> Result<()> {
        let derived = match self {
            Self::RSA(_)
            | Self::DSA(_)
            | Self::Elgamal(_)
            | Self::Unknown { .. }
            | Self::ECDSA(ecdsa::SecretKey::Unsupported { .. })
            | Self::ECDH(ecdh::SecretKey::Unsupported { .. })
            | Self::EdDSALegacy(eddsa_legacy::SecretKey::Unsupported { .. }) => return Ok(()),
            _ => self.public_params()?,
        };
        let matches = match (&derived, public) {
            // The KDF parameters are the packet's own choice.
            (PublicParams::ECDH(a), PublicParams::ECDH(b)) => {
                a.curve() == b.curve() && a.point() == b.point()
            }
            (a, b) => a == b,
        };
        ensure!(matches, "secret key material does not match the public key");
        Ok(())
    }

    fn parse_material(
        r: &mut Reader,
        alg: PublicKeyAlgorithm,
        public: &PublicParams,
    ) -> Result<Self> {
        use PublicParams as P;
        // A composite's two secrets, of `$a` and `$b` octets.
        macro_rules! two {
            ($variant:ident, $module:ident, $a:literal, $b:literal) => {
                Self::$variant($module::SecretKey::try_from_bytes(
                    *array::<$a>(r)?,
                    *array::<$b>(r)?,
                )?)
            };
        }
        let unknown = |data: &[u8]| -> Result<Self> {
            let mut pub_params = Vec::new();
            public.to_writer(&mut pub_params)?;
            Ok(Self::Unknown {
                alg,
                data: zeroize::Zeroizing::new(data.to_vec()),
                pub_params: pub_params.into(),
            })
        };
        Ok(match public {
            P::RSA(p) => {
                let before = r.snapshot();
                match parse_rsa(r, p)? {
                    Some(key) => Self::RSA(key),
                    None => unknown(&before.slice(..before.len().saturating_sub(r.len())))?,
                }
            }
            P::DSA(p) => Self::DSA(dsa::SecretKey::try_from_mpi(p, &Mpi::parse(r)?)),
            P::Elgamal(p) => Self::Elgamal(elgamal::SecretKey::try_from_mpi(p, &Mpi::parse(r)?)),
            P::ECDSA(p) => Self::ECDSA(ecdsa::SecretKey::from_mpi(p, Mpi::parse(r)?.as_bytes())?),
            P::ECDH(p) => {
                let sos = matches!(p, crate::types::EcdhPublicParams::Curve448Legacy { .. });
                let mpi = Mpi::parse_with_sos(r, sos)?;
                Self::ECDH(ecdh::SecretKey::from_mpi(p, mpi.as_bytes())?)
            }
            P::EdDSALegacy(p) => Self::EdDSALegacy(parse_eddsa_legacy(r, p)?),
            P::Ed25519(_) => Self::Ed25519(ed25519::SecretKey::try_from_bytes(
                *array::<32>(r)?,
                ed25519::Mode::Ed25519,
            )?),
            P::Ed448(_) => Self::Ed448(ed448::SecretKey::try_from_bytes(*array::<57>(r)?)?),
            P::X25519(_) => Self::X25519(x25519::SecretKey::try_from_bytes(*array::<32>(r)?)?),
            P::X448(_) => Self::X448(x448::SecretKey::try_from_bytes(*array::<56>(r)?)?),
            P::Kyber(p) => Self::Kyber(kyber::SecretKey::parse(r, p)?),
            P::MlKem768X25519(_) => two!(MlKem768X25519, ml_kem768_x25519, 32, 64),
            P::MlKem1024X448(_) => two!(MlKem1024X448, ml_kem1024_x448, 56, 64),
            P::MlKem768P384(_) => two!(MlKem768P384, ml_kem768_p384, 48, 64),
            P::MlKem768BrainpoolP384(_) => {
                two!(MlKem768BrainpoolP384, ml_kem768_brainpool_p384, 48, 64)
            }
            P::MlKem1024P521(_) => two!(MlKem1024P521, ml_kem1024_p521, 66, 64),
            P::MlKem1024BrainpoolP512(_) => {
                two!(MlKem1024BrainpoolP512, ml_kem1024_brainpool_p512, 64, 64)
            }
            P::MlDsa65Ed25519(_) => two!(MlDsa65Ed25519, ml_dsa65_ed25519, 32, 32),
            P::MlDsa87Ed448(_) => two!(MlDsa87Ed448, ml_dsa87_ed448, 57, 32),
            P::MlDsa65P384(_) => two!(MlDsa65P384, ml_dsa65_p384, 48, 32),
            P::MlDsa65BrainpoolP384(_) => {
                two!(MlDsa65BrainpoolP384, ml_dsa65_brainpool_p384, 48, 32)
            }
            P::MlDsa87P521(_) => two!(MlDsa87P521, ml_dsa87_p521, 66, 32),
            P::MlDsa87BrainpoolP512(_) => {
                two!(MlDsa87BrainpoolP512, ml_dsa87_brainpool_p512, 64, 32)
            }
            P::SlhDsaShake128s(_) => Self::SlhDsaShake128s(
                slh_dsa_shake128s::SecretKey::try_from_bytes(*array::<64>(r)?)?,
            ),
            P::SlhDsaShake128f(_) => Self::SlhDsaShake128f(
                slh_dsa_shake128f::SecretKey::try_from_bytes(*array::<64>(r)?)?,
            ),
            P::SlhDsaShake256s(_) => Self::SlhDsaShake256s(
                slh_dsa_shake256s::SecretKey::try_from_bytes(*array::<128>(r)?)?,
            ),
            P::Unknown { .. } => unknown(&r.rest())?,
        })
    }

    /// Decrypts the ML-KEM composites' session keys.
    fn decrypt_kem(
        &self,
        values: &PkeskBytes,
    ) -> Result<(zeroize::Zeroizing<Vec<u8>>, Option<SymmetricKeyAlgorithm>)> {
        use PkeskBytes as V;
        // The X25519 and X448 ciphertexts are arrays, taken by value.
        macro_rules! kems {
            ($($variant:ident: $module:ident $(=> $by_value:tt)?;)+) => {
                match (self, values) {
                    $((
                        Self::$variant(k),
                        V::$variant {
                            ecdh_ciphertext: ecdh,
                            ml_kem_ciphertext,
                            session_key,
                            sym_alg,
                        },
                    ) => {
                        let fields = $module::EncryptionFields {
                            ecdh_ciphertext: $($by_value)? ecdh,
                            ml_kem_ciphertext,
                            encrypted_session_key: session_key,
                        };
                        (k.decrypt(fields)?, *sym_alg)
                    })+
                    _ => {
                        return Err(unsupported_err!(
                            "decrypting this session key with this key"
                        ));
                    }
                }
            };
        }
        Ok(kems! {
            MlKem768X25519: ml_kem768_x25519 => *;
            MlKem1024X448: ml_kem1024_x448 => *;
            MlKem768P384: ml_kem768_p384;
            MlKem768BrainpoolP384: ml_kem768_brainpool_p384;
            MlKem1024P521: ml_kem1024_p521;
            MlKem1024BrainpoolP512: ml_kem1024_brainpool_p512;
        })
    }

    pub(crate) fn material(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        self.write_material(&mut *out)?;
        Ok(out)
    }

    fn write_material(&self, w: &mut impl Write) -> Result<()> {
        match self {
            Self::RSA(k) => k.to_writer(w),
            Self::DSA(k) => k.to_writer(w),
            Self::ECDSA(k) => k.to_writer(w),
            Self::ECDH(k) => k.to_writer(w),
            Self::Elgamal(k) => k.to_writer(w),
            Self::EdDSALegacy(k) => k.to_writer(w),
            Self::Ed25519(k) => k.to_writer(w),
            Self::X25519(k) => k.to_writer(w),
            Self::X448(k) => k.to_writer(w),
            Self::Ed448(k) => k.to_writer(w),
            Self::Kyber(k) => k.to_writer(w),
            Self::MlKem768X25519(k) => k.to_writer(w),
            Self::MlKem1024X448(k) => k.to_writer(w),
            Self::MlKem768P384(k) => k.to_writer(w),
            Self::MlKem768BrainpoolP384(k) => k.to_writer(w),
            Self::MlKem1024P521(k) => k.to_writer(w),
            Self::MlKem1024BrainpoolP512(k) => k.to_writer(w),
            Self::MlDsa65Ed25519(k) => k.to_writer(w),
            Self::MlDsa87Ed448(k) => k.to_writer(w),
            Self::MlDsa65P384(k) => k.to_writer(w),
            Self::MlDsa65BrainpoolP384(k) => k.to_writer(w),
            Self::MlDsa87P521(k) => k.to_writer(w),
            Self::MlDsa87BrainpoolP512(k) => k.to_writer(w),
            Self::SlhDsaShake128s(k) => k.to_writer(w),
            Self::SlhDsaShake128f(k) => k.to_writer(w),
            Self::SlhDsaShake256s(k) => k.to_writer(w),
            Self::Unknown { data, .. } => Ok(w.write_all(data)?),
        }
    }

    /// The two-octet checksum of the material.
    #[must_use]
    pub fn checksum_simple(&self) -> Vec<u8> {
        self.material()
            .map(|m| checksum::calculate_simple(&m).to_be_bytes().to_vec())
            .unwrap_or_default()
    }

    /// The SHA-1 of the material.
    ///
    /// # Errors
    ///
    /// If the material is a SHA-1 collision attack.
    pub fn checksum_sha1(&self) -> Result<[u8; 20]> {
        Ok(checksum::calculate_sha1([self.material()?.as_slice()])?)
    }

    /// The S2K usage octet: 0, unprotected.
    #[must_use]
    pub const fn string_to_key_id(&self) -> u8 {
        0
    }

    /// Writes the material and, before v6, its checksum.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn to_writer<W: Write>(&self, w: &mut W, version: KeyVersion) -> Result<()> {
        let material = self.material()?;
        w.write_all(&material)?;
        if version != KeyVersion::V6 {
            w.write_all(&checksum::calculate_simple(&material).to_be_bytes())?;
        }
        Ok(())
    }

    /// The length [`Self::to_writer`] writes.
    #[must_use]
    pub fn write_len(&self, version: KeyVersion) -> usize {
        let len = self.material().map_or(0, |m| m.len());
        if version == KeyVersion::V6 {
            len
        } else {
            len.saturating_add(2)
        }
    }

    /// Encrypts the material with `passphrase` under `s2k_params`, for the
    /// key `public` in a packet tagged `secret_tag` (needed by AEAD).
    ///
    /// # Errors
    ///
    /// For an unsupported protection, or if derivation fails.
    pub fn encrypt(
        &self,
        passphrase: &[u8],
        s2k_params: S2kParams,
        public: &(impl Serialize + KeyDetails),
        secret_tag: Option<Tag>,
    ) -> Result<EncryptedSecretParams> {
        glomar::with_scrubbed_stack(|| {
            EncryptedSecretParams::seal(
                self.material()?.as_slice(),
                passphrase,
                s2k_params,
                public,
                secret_tag,
            )
        })
    }

    /// Signs `digest`.
    pub(crate) fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        ensure!(!hash.is_legacy(), "refusing to sign with {hash}");
        match self {
            Self::RSA(k) => k.sign(hash, digest),
            Self::DSA(k) => k.sign(hash, digest),
            Self::ECDSA(k) => k.sign(hash, digest),
            Self::EdDSALegacy(k) => k.sign(hash, digest),
            Self::Ed25519(k) => k.sign(hash, digest),
            Self::Ed448(k) => k.sign(hash, digest),
            Self::MlDsa65Ed25519(k) => k.sign(hash, digest),
            Self::MlDsa87Ed448(k) => k.sign(hash, digest),
            Self::MlDsa65P384(k) => k.sign(hash, digest),
            Self::MlDsa65BrainpoolP384(k) => k.sign(hash, digest),
            Self::MlDsa87P521(k) => k.sign(hash, digest),
            Self::MlDsa87BrainpoolP512(k) => k.sign(hash, digest),
            Self::SlhDsaShake128s(k) => k.sign(hash, digest),
            Self::SlhDsaShake128f(k) => k.sign(hash, digest),
            Self::SlhDsaShake256s(k) => k.sign(hash, digest),
            _ => Err(unsupported_err!("signing with this key")),
        }
    }

    /// Decrypts the session key `values`, encrypted to `recipient`.
    ///
    /// # Errors
    ///
    /// If the key cannot decrypt `values`, or decryption fails.
    pub fn decrypt<K: KeyDetails>(
        &self,
        public: &PublicParams,
        values: &PkeskBytes,
        typ: EskType,
        recipient: &K,
    ) -> Result<PlainSessionKey> {
        glomar::with_scrubbed_stack(|| {
            use PkeskBytes as V;
            let (plain, sym_alg) = match (self, values, public) {
                (Self::RSA(k), V::Rsa { mpi }, _) => (k.decrypt(mpi)?, None),
                (Self::Elgamal(k), V::Elgamal { first, second }, _) => {
                    (k.decrypt((first, second))?, None)
                }
                (
                    Self::ECDH(k),
                    V::Ecdh {
                        public_point,
                        encrypted_session_key,
                    },
                    PublicParams::ECDH(p),
                ) => {
                    let (hash, alg_sym) = p.kdf();
                    let fingerprint = ecdh_fingerprint(p, &recipient.fingerprint());
                    let fields = ecdh::EncryptionFields {
                        public_point,
                        encrypted_session_key,
                        hash,
                        alg_sym,
                        curve: p.curve(),
                        fingerprint: &fingerprint,
                    };
                    (k.decrypt(fields)?, None)
                }
                (
                    Self::X25519(k),
                    V::X25519 {
                        ephemeral,
                        session_key,
                        sym_alg,
                    },
                    PublicParams::X25519(p),
                ) => {
                    let fields = x25519::EncryptionFields {
                        ephemeral_public_point: *ephemeral,
                        recipient_public: p.key,
                        encrypted_session_key: session_key,
                    };
                    (k.decrypt(fields)?, *sym_alg)
                }
                (
                    Self::X448(k),
                    V::X448 {
                        ephemeral,
                        session_key,
                        sym_alg,
                    },
                    PublicParams::X448(p),
                ) => {
                    let fields = x448::EncryptionFields {
                        ephemeral_public_point: *ephemeral,
                        recipient_public: p.key,
                        encrypted_session_key: session_key,
                    };
                    (k.decrypt(fields)?, *sym_alg)
                }
                (
                    Self::Kyber(k),
                    V::Kyber {
                        ecdh_ciphertext,
                        ml_kem_ciphertext,
                        sym_alg,
                        session_key,
                    },
                    _,
                ) => {
                    let fingerprint = recipient.fingerprint();
                    let fields = kyber::EncryptionFields {
                        ecdh_ciphertext,
                        ml_kem_ciphertext,
                        encrypted_session_key: session_key,
                        sym_alg: *sym_alg,
                        fingerprint: fingerprint.as_bytes(),
                    };
                    (k.decrypt(fields)?, Some(*sym_alg))
                }
                _ => self.decrypt_kem(values)?,
            };
            decode_session_key(&plain, typ, public, sym_alg)
        })
    }

    /// The public key material of this secret key.
    pub(crate) fn public_params(&self) -> Result<PublicParams> {
        Ok(match self {
            Self::RSA(k) => PublicParams::RSA(k.into()),
            Self::ECDSA(k) => PublicParams::ECDSA(k.try_into()?),
            Self::ECDH(k) => PublicParams::ECDH(k.try_into()?),
            Self::EdDSALegacy(k) => PublicParams::EdDSALegacy(k.try_into()?),
            Self::Ed25519(k) => PublicParams::Ed25519(k.into()),
            Self::X25519(k) => PublicParams::X25519(k.into()),
            Self::X448(k) => PublicParams::X448(k.into()),
            Self::Ed448(k) => PublicParams::Ed448(k.into()),
            Self::Kyber(k) => PublicParams::Kyber(k.into()),
            Self::MlKem768X25519(k) => PublicParams::MlKem768X25519(k.into()),
            Self::MlKem1024X448(k) => PublicParams::MlKem1024X448(k.into()),
            Self::MlKem768P384(k) => PublicParams::MlKem768P384(k.into()),
            Self::MlKem768BrainpoolP384(k) => PublicParams::MlKem768BrainpoolP384(k.into()),
            Self::MlKem1024P521(k) => PublicParams::MlKem1024P521(k.into()),
            Self::MlKem1024BrainpoolP512(k) => PublicParams::MlKem1024BrainpoolP512(k.into()),
            Self::MlDsa65Ed25519(k) => PublicParams::MlDsa65Ed25519(k.into()),
            Self::MlDsa87Ed448(k) => PublicParams::MlDsa87Ed448(k.into()),
            Self::MlDsa65P384(k) => PublicParams::MlDsa65P384(k.into()),
            Self::MlDsa65BrainpoolP384(k) => PublicParams::MlDsa65BrainpoolP384(k.into()),
            Self::MlDsa87P521(k) => PublicParams::MlDsa87P521(k.into()),
            Self::MlDsa87BrainpoolP512(k) => PublicParams::MlDsa87BrainpoolP512(k.into()),
            Self::SlhDsaShake128s(k) => PublicParams::SlhDsaShake128s(k.into()),
            Self::SlhDsaShake128f(k) => PublicParams::SlhDsaShake128f(k.into()),
            Self::SlhDsaShake256s(k) => PublicParams::SlhDsaShake256s(k.into()),
            Self::DSA(k) => PublicParams::DSA(k.into()),
            Self::Elgamal(k) => PublicParams::Elgamal(k.into()),
            Self::Unknown { .. } => {
                return Err(unsupported_err!("deriving this public key"));
            }
        })
    }
}

impl TryFrom<&PlainSecretParams> for PublicParams {
    type Error = crate::errors::Error;

    fn try_from(secret: &PlainSecretParams) -> Result<Self> {
        secret.public_params()
    }
}
