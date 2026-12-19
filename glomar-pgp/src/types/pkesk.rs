//! The algorithm-specific fields of a PKESK packet (RFC 9580 §5.1.3 to
//! §5.1.7, RFC 9980 §4.3.1).

use std::io::{BufRead, Write};

use bytes::Bytes;

use crate::crypto::public_key::PublicKeyAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::parsing::{Reader, reader_from};
use crate::ser::Serialize;
use crate::types::Mpi;
use crate::util::{u8_len, write_u8};

/// Whether a session key goes into a v3 (or v4 SKESK) or a v6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EskType {
    /// PKESK v3 or SKESK v4: the cipher is named with the key.
    V3_4,
    /// PKESK or SKESK v6: the cipher is named by the SEIPDv2 packet.
    V6,
}

/// The encrypted session key, by algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum PkeskBytes {
    Rsa {
        mpi: Mpi,
    },
    Elgamal {
        first: Mpi,
        second: Mpi,
    },
    Ecdh {
        public_point: Mpi,
        encrypted_session_key: Bytes,
    },
    /// `sym_alg` only in v3.
    X25519 {
        ephemeral: [u8; 32],
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    X448 {
        ephemeral: [u8; 56],
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    MlKem768X25519 {
        ecdh_ciphertext: [u8; 32],
        ml_kem_ciphertext: Box<[u8; 1088]>,
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    MlKem1024X448 {
        ecdh_ciphertext: [u8; 56],
        ml_kem_ciphertext: Box<[u8; 1568]>,
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    MlKem768P384 {
        ecdh_ciphertext: Box<[u8; 97]>,
        ml_kem_ciphertext: Box<[u8; 1088]>,
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    MlKem768BrainpoolP384 {
        ecdh_ciphertext: Box<[u8; 97]>,
        ml_kem_ciphertext: Box<[u8; 1088]>,
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    MlKem1024P521 {
        ecdh_ciphertext: Box<[u8; 133]>,
        ml_kem_ciphertext: Box<[u8; 1568]>,
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    MlKem1024BrainpoolP512 {
        ecdh_ciphertext: Box<[u8; 129]>,
        ml_kem_ciphertext: Box<[u8; 1568]>,
        session_key: Bytes,
        sym_alg: Option<SymmetricKeyAlgorithm>,
    },
    Other {
        key: Bytes,
    },
}

fn boxed<const N: usize>(r: &mut Reader, context: &'static str) -> Result<Box<[u8; N]>> {
    let bytes: Box<[u8]> = r.take(N, context)?.to_vec().into_boxed_slice();
    bytes.try_into().map_err(|_| format_err!("{context}"))
}

/// The length-prefixed tail of the X25519, X448 and ML-KEM formats: the
/// v3 cleartext cipher, then the wrapped key.
fn wrapped(r: &mut Reader, version: u8) -> Result<(Bytes, Option<SymmetricKeyAlgorithm>)> {
    let mut tail = Reader::new(r.u8_prefixed("wrapped session key")?);
    let sym_alg = (version == 3)
        .then(|| {
            tail.u8("session key cipher")
                .map(SymmetricKeyAlgorithm::from)
        })
        .transpose()?;
    Ok((tail.rest(), sym_alg))
}

fn write_wrapped(w: &mut impl Write, key: &[u8], sym: Option<SymmetricKeyAlgorithm>) -> Result<()> {
    let len = key.len().saturating_add(usize::from(sym.is_some()));
    write_u8(w, u8_len(len)?)?;
    if let Some(sym) = sym {
        write_u8(w, sym.into())?;
    }
    Ok(w.write_all(key)?)
}

fn ecdh_point(r: &mut Reader, version: u8) -> Result<Mpi> {
    // A v3 PKESK omits the curve. Only X448 has a 56-byte point.
    let sos = version == 3 && r.peek().starts_with(&448u16.to_be_bytes());
    Mpi::parse_with_sos(r, sos)
}

impl PkeskBytes {
    /// Reads the fields of `alg` for a version `version` PKESK.
    ///
    /// # Errors
    ///
    /// If the input ends early.
    pub fn try_from_reader<B: BufRead>(
        alg: &PublicKeyAlgorithm,
        version: u8,
        r: B,
    ) -> Result<Self> {
        Self::parse(*alg, version, &mut reader_from(r)?)
    }

    pub(crate) fn parse(alg: PublicKeyAlgorithm, version: u8, r: &mut Reader) -> Result<Self> {
        use PublicKeyAlgorithm as A;
        Ok(match alg {
            A::RSA | A::RSAEncrypt | A::RSASign => Self::Rsa {
                mpi: Mpi::parse(r)?,
            },
            A::Elgamal | A::ElgamalEncrypt => Self::Elgamal {
                first: Mpi::parse(r)?,
                second: Mpi::parse(r)?,
            },
            A::ECDH => Self::Ecdh {
                public_point: ecdh_point(r, version)?,
                encrypted_session_key: r.u8_prefixed("ECDH wrapped key")?,
            },
            A::X25519 => {
                let ephemeral = r.array("X25519 ephemeral")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::X25519 {
                    ephemeral,
                    session_key,
                    sym_alg,
                }
            }
            A::X448 => {
                let ephemeral = r.array("X448 ephemeral")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::X448 {
                    ephemeral,
                    session_key,
                    sym_alg,
                }
            }
            A::MlKem768X25519 => {
                let ecdh_ciphertext = r.array("X25519 ciphertext")?;
                let ml_kem_ciphertext = boxed(r, "ML-KEM ciphertext")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::MlKem768X25519 {
                    ecdh_ciphertext,
                    ml_kem_ciphertext,
                    session_key,
                    sym_alg,
                }
            }
            A::MlKem1024X448 => {
                let ecdh_ciphertext = r.array("X448 ciphertext")?;
                let ml_kem_ciphertext = boxed(r, "ML-KEM ciphertext")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::MlKem1024X448 {
                    ecdh_ciphertext,
                    ml_kem_ciphertext,
                    session_key,
                    sym_alg,
                }
            }
            A::MlKem768P384 => {
                let ecdh_ciphertext = boxed(r, "ECDH ciphertext")?;
                let ml_kem_ciphertext = boxed(r, "ML-KEM ciphertext")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::MlKem768P384 {
                    ecdh_ciphertext,
                    ml_kem_ciphertext,
                    session_key,
                    sym_alg,
                }
            }
            A::MlKem768BrainpoolP384 => {
                let ecdh_ciphertext = boxed(r, "ECDH ciphertext")?;
                let ml_kem_ciphertext = boxed(r, "ML-KEM ciphertext")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::MlKem768BrainpoolP384 {
                    ecdh_ciphertext,
                    ml_kem_ciphertext,
                    session_key,
                    sym_alg,
                }
            }
            A::MlKem1024P521 => {
                let ecdh_ciphertext = boxed(r, "ECDH ciphertext")?;
                let ml_kem_ciphertext = boxed(r, "ML-KEM ciphertext")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::MlKem1024P521 {
                    ecdh_ciphertext,
                    ml_kem_ciphertext,
                    session_key,
                    sym_alg,
                }
            }
            A::MlKem1024BrainpoolP512 => {
                let ecdh_ciphertext = boxed(r, "ECDH ciphertext")?;
                let ml_kem_ciphertext = boxed(r, "ML-KEM ciphertext")?;
                let (session_key, sym_alg) = wrapped(r, version)?;
                Self::MlKem1024BrainpoolP512 {
                    ecdh_ciphertext,
                    ml_kem_ciphertext,
                    session_key,
                    sym_alg,
                }
            }
            _ => Self::Other { key: r.rest() },
        })
    }
}

impl Serialize for PkeskBytes {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::Rsa { mpi } => mpi.to_writer(w),
            Self::Elgamal { first, second } => {
                first.to_writer(w)?;
                second.to_writer(w)
            }
            Self::Ecdh {
                public_point,
                encrypted_session_key,
            } => {
                public_point.to_writer(w)?;
                crate::util::write_u8_prefixed(w, encrypted_session_key)
            }
            Self::X25519 {
                ephemeral,
                session_key,
                sym_alg,
            } => {
                w.write_all(ephemeral)?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::X448 {
                ephemeral,
                session_key,
                sym_alg,
            } => {
                w.write_all(ephemeral)?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::MlKem768X25519 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key,
                sym_alg,
            } => {
                w.write_all(ecdh_ciphertext)?;
                w.write_all(ml_kem_ciphertext.as_slice())?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::MlKem1024X448 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key,
                sym_alg,
            } => {
                w.write_all(ecdh_ciphertext)?;
                w.write_all(ml_kem_ciphertext.as_slice())?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::MlKem768P384 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key,
                sym_alg,
            }
            | Self::MlKem768BrainpoolP384 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key,
                sym_alg,
            } => {
                w.write_all(ecdh_ciphertext.as_slice())?;
                w.write_all(ml_kem_ciphertext.as_slice())?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::MlKem1024P521 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key,
                sym_alg,
            } => {
                w.write_all(ecdh_ciphertext.as_slice())?;
                w.write_all(ml_kem_ciphertext.as_slice())?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::MlKem1024BrainpoolP512 {
                ecdh_ciphertext,
                ml_kem_ciphertext,
                session_key,
                sym_alg,
            } => {
                w.write_all(ecdh_ciphertext.as_slice())?;
                w.write_all(ml_kem_ciphertext.as_slice())?;
                write_wrapped(w, session_key, *sym_alg)
            }
            Self::Other { key } => Ok(w.write_all(key)?),
        }
    }

    fn write_len(&self) -> usize {
        let wrapped = |key: &Bytes, sym: &Option<SymmetricKeyAlgorithm>| {
            key.len()
                .saturating_add(1)
                .saturating_add(usize::from(sym.is_some()))
        };
        match self {
            Self::Rsa { mpi } => mpi.write_len(),
            Self::Elgamal { first, second } => first.write_len().saturating_add(second.write_len()),
            Self::Ecdh {
                public_point,
                encrypted_session_key,
            } => public_point
                .write_len()
                .saturating_add(encrypted_session_key.len())
                .saturating_add(1),
            Self::X25519 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(32),
            Self::X448 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(56),
            Self::MlKem768X25519 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(32 + 1088),
            Self::MlKem1024X448 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(56 + 1568),
            Self::MlKem768P384 {
                session_key,
                sym_alg,
                ..
            }
            | Self::MlKem768BrainpoolP384 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(97 + 1088),
            Self::MlKem1024P521 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(133 + 1568),
            Self::MlKem1024BrainpoolP512 {
                session_key,
                sym_alg,
                ..
            } => wrapped(session_key, sym_alg).saturating_add(129 + 1568),
            Self::Other { key } => key.len(),
        }
    }
}
