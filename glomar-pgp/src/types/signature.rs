//! The algorithm-specific fields of a signature (RFC 9580 §5.2.3).

use std::io::Write;

use bytes::Bytes;

use crate::errors::Result;
use crate::ser::Serialize;
use crate::types::Mpi;

/// A signature's value: MPIs for the RFC 4880 algorithms, an octet string
/// for the newer ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureBytes {
    /// RSA, DSA, ECDSA and `EdDSALegacy`.
    Mpis(Vec<Mpi>),
    /// Ed25519, Ed448 and the post-quantum algorithms.
    Native(Bytes),
}

impl SignatureBytes {
    pub(crate) fn mpis(&self) -> Result<&[Mpi]> {
        match self {
            Self::Mpis(m) => Ok(m),
            Self::Native(_) => bail!("expected MPI signature values"),
        }
    }

    pub(crate) fn native(&self) -> Result<&[u8]> {
        match self {
            Self::Native(b) => Ok(b),
            Self::Mpis(_) => bail!("expected a native signature value"),
        }
    }
}

impl From<Vec<Mpi>> for SignatureBytes {
    fn from(value: Vec<Mpi>) -> Self {
        Self::Mpis(value)
    }
}

impl From<Bytes> for SignatureBytes {
    fn from(value: Bytes) -> Self {
        Self::Native(value)
    }
}

impl<'a> TryFrom<&'a SignatureBytes> for &'a [Mpi] {
    type Error = crate::errors::Error;

    fn try_from(sig: &'a SignatureBytes) -> Result<Self> {
        sig.mpis()
    }
}

impl<'a> TryFrom<&'a SignatureBytes> for &'a [u8] {
    type Error = crate::errors::Error;

    fn try_from(sig: &'a SignatureBytes) -> Result<Self> {
        sig.native()
    }
}

impl Serialize for SignatureBytes {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::Mpis(m) => m.to_writer(w),
            Self::Native(b) => Ok(w.write_all(b)?),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::Mpis(m) => m.write_len(),
            Self::Native(b) => b.len(),
        }
    }
}
