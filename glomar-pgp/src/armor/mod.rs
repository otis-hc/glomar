//! ASCII armor (RFC 9580 §6).

mod reader;
mod writer;

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;

pub use reader::{ArmorCrc24Status, Dearmor, DearmorOptions};
pub use writer::write;
pub(crate) use writer::{write_footer, write_header};

use crate::errors::Result;
use crate::ser::Serialize;

/// The armor headers: each key's values in order.
pub type Headers = BTreeMap<String, Vec<String>>;

/// What an armor block holds, by its header line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    /// `PGP PUBLIC KEY BLOCK`.
    PublicKey,
    /// `<type> PUBLIC KEY`.
    PublicKeyPKCS1(PKCS1Type),
    /// `PUBLIC KEY`.
    PublicKeyPKCS8,
    /// `OPENSSH PUBLIC KEY`.
    PublicKeyOpenssh,
    /// `PGP PRIVATE KEY BLOCK`.
    PrivateKey,
    /// `<type> PRIVATE KEY`.
    PrivateKeyPKCS1(PKCS1Type),
    /// `PRIVATE KEY`.
    PrivateKeyPKCS8,
    /// `OPENSSH PRIVATE KEY`.
    PrivateKeyOpenssh,
    /// `PGP MESSAGE`.
    Message,
    /// `PGP MESSAGE, PART x/y` (`y` is 0 when absent).
    MultiPartMessage(usize, usize),
    /// `PGP SIGNATURE`.
    Signature,
    /// `PGP ARMORED FILE`.
    File,
    /// `PGP SIGNED MESSAGE`.
    CleartextMessage,
}

impl fmt::Display for BlockType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKey => f.write_str("PGP PUBLIC KEY BLOCK"),
            Self::PrivateKey => f.write_str("PGP PRIVATE KEY BLOCK"),
            Self::MultiPartMessage(x, y) => write!(f, "PGP MESSAGE, PART {x}/{y}"),
            Self::Message => f.write_str("PGP MESSAGE"),
            Self::Signature => f.write_str("PGP SIGNATURE"),
            Self::File => f.write_str("PGP ARMORED FILE"),
            Self::PublicKeyPKCS1(typ) => write!(f, "{typ} PUBLIC KEY"),
            Self::PublicKeyPKCS8 => f.write_str("PUBLIC KEY"),
            Self::PublicKeyOpenssh => f.write_str("OPENSSH PUBLIC KEY"),
            Self::PrivateKeyPKCS1(typ) => write!(f, "{typ} PRIVATE KEY"),
            Self::PrivateKeyPKCS8 => f.write_str("PRIVATE KEY"),
            Self::PrivateKeyOpenssh => f.write_str("OPENSSH PRIVATE KEY"),
            Self::CleartextMessage => f.write_str("PGP SIGNED MESSAGE"),
        }
    }
}

impl BlockType {
    /// The block type of a header line's label.
    fn from_label(label: &str) -> Option<Self> {
        if let Some(part) = label.strip_prefix("PGP MESSAGE, PART ") {
            let (x, y) = part.split_once('/').unwrap_or((part, "0"));
            return Some(Self::MultiPartMessage(x.parse().ok()?, y.parse().ok()?));
        }
        Some(match label {
            "PGP PUBLIC KEY BLOCK" => Self::PublicKey,
            // PGP 2's label (RFC 1991 §6.2), still read by GnuPG.
            "PGP PRIVATE KEY BLOCK" | "PGP SECRET KEY BLOCK" => Self::PrivateKey,
            "PGP MESSAGE" => Self::Message,
            "PGP SIGNATURE" => Self::Signature,
            "PGP ARMORED FILE" => Self::File,
            "PGP SIGNED MESSAGE" => Self::CleartextMessage,
            "RSA PUBLIC KEY" => Self::PublicKeyPKCS1(PKCS1Type::RSA),
            "DSA PUBLIC KEY" => Self::PublicKeyPKCS1(PKCS1Type::DSA),
            "EC PUBLIC KEY" => Self::PublicKeyPKCS1(PKCS1Type::EC),
            "PUBLIC KEY" => Self::PublicKeyPKCS8,
            "OPENSSH PUBLIC KEY" => Self::PublicKeyOpenssh,
            "RSA PRIVATE KEY" => Self::PrivateKeyPKCS1(PKCS1Type::RSA),
            "DSA PRIVATE KEY" => Self::PrivateKeyPKCS1(PKCS1Type::DSA),
            "EC PRIVATE KEY" => Self::PrivateKeyPKCS1(PKCS1Type::EC),
            "PRIVATE KEY" => Self::PrivateKeyPKCS8,
            "OPENSSH PRIVATE KEY" => Self::PrivateKeyOpenssh,
            _ => return None,
        })
    }
}

impl Serialize for BlockType {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        Ok(write!(w, "{self}")?)
    }

    fn write_len(&self) -> usize {
        self.to_string().len()
    }
}

/// The key type of a PKCS #1 block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PKCS1Type {
    /// RSA.
    RSA,
    /// DSA.
    DSA,
    /// Elliptic curve.
    EC,
}

impl fmt::Display for PKCS1Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RSA => "RSA",
            Self::DSA => "DSA",
            Self::EC => "EC",
        })
    }
}

/// The CRC-24 of RFC 4880 §6.1, which RFC 9580 §6.1 makes optional.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Crc24(u32);

impl Default for Crc24 {
    fn default() -> Self {
        Self(0x00b7_04ce)
    }
}

impl Crc24 {
    pub(crate) fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.0 ^= u32::from(b).wrapping_shl(16);
            for _ in 0..8 {
                self.0 = self.0.wrapping_shl(1);
                if self.0 & 0x0100_0000 != 0 {
                    self.0 ^= 0x0186_4cfb;
                }
            }
        }
    }

    pub(crate) const fn finish(self) -> u32 {
        self.0 & 0x00ff_ffff
    }
}

impl Write for Crc24 {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
