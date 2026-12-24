//! Messages being read, and decrypting them.

use std::io::{self, BufRead, Read};

use glomar::zeroize::Zeroizing;

use super::decrypt::decrypt_session_key_with_password;
use super::reader::{
    CompressedDataReader, FullSignaturePacket, LiteralDataReader, PacketBodyReader,
    SignatureManyReader, SymEncryptedDataReader, SymEncryptedProtectedDataReader,
};
use crate::armor;
use crate::composed::{PlainSessionKey, SignedSecretKey};
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::{Error, Result};
use crate::packet::{
    LiteralDataHeader, OpsVersionSpecific, Packet, PacketHeader, PacketParser, PacketTrait,
    PublicKeyEncryptedSessionKey, Signature, SignatureType, SymKeyEncryptedSessionKey,
};
use crate::ser::Serialize;
use crate::types::{
    Argon2Limits, EskType, Fingerprint, KeyDetails, Password, PkeskBytes, PkeskVersion,
    Seipdv1ReadMode, SkeskVersion, StringToKey, Tag, VerifyingKey,
};
use crate::util::reserve_wiped;

/// A `BufRead` that is `Debug` and `Send`.
pub trait DebugBufRead: BufRead + std::fmt::Debug + Send {}

impl<T: BufRead + std::fmt::Debug + Send> DebugBufRead for T {}

/// The stream a message's packets come from.
#[derive(Debug)]
pub enum MessageReader<'a> {
    /// Decompressed data.
    Compressed(Box<CompressedDataReader<Self>>),
    /// Decrypted data.
    Edata(Box<Edata<'a>>),
    /// The input.
    Reader(Box<dyn DebugBufRead + 'a>),
}

impl MessageReader<'_> {
    /// The innermost reader: the input.
    pub fn get_mut(&mut self) -> &mut Self {
        match self {
            Self::Compressed(r) => r.get_mut().get_mut().get_mut(),
            Self::Edata(r) => r.get_mut().get_mut().get_mut(),
            Self::Reader(_) => self,
        }
    }

    /// How many compressed or decrypted layers wrap the input.
    pub(super) fn depth(&mut self) -> usize {
        let mut depth = 0_usize;
        let mut reader = self;
        loop {
            reader = match reader {
                Self::Compressed(r) => r.get_mut().get_mut(),
                Self::Edata(r) => r.get_mut().get_mut(),
                Self::Reader(_) => return depth,
            };
            depth = depth.saturating_add(1);
        }
    }

    /// Errs if anything but ignorable packets follows the message.
    fn check_trailing_data(&mut self) -> io::Result<()> {
        match self {
            Self::Compressed(r) => {
                check_next_packets(PacketParser::new(&mut **r))?;
                r.get_mut().get_mut().check_trailing_data()
            }
            Self::Edata(e) => {
                check_next_packets(PacketParser::new(&mut **e))?;
                e.get_mut().get_mut().check_trailing_data()
            }
            Self::Reader(r) => check_next_packets(PacketParser::new(r)),
        }
    }
}

fn check_next_packets<R: BufRead>(mut parser: PacketParser<R>) -> io::Result<()> {
    while let Some(packet) = parser.next_ref() {
        let mut packet = packet.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected trailing bytes found",
            )
        })?;
        match packet.packet_header().tag() {
            Tag::Padding | Tag::Marker | Tag::UnassignedNonCritical(_) | Tag::Experimental(_) => {
                io::copy(&mut packet, &mut io::sink())?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unexpected trailing packet found: {:?}",
                        packet.packet_header()
                    ),
                ));
            }
        }
    }
    Ok(())
}

impl Read for MessageReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Compressed(r) => r.read(buf),
            Self::Edata(r) => r.read(buf),
            Self::Reader(r) => r.read(buf),
        }
    }
}

impl BufRead for MessageReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Compressed(r) => r.fill_buf(),
            Self::Edata(r) => r.fill_buf(),
            Self::Reader(r) => r.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Compressed(r) => r.consume(amt),
            Self::Edata(r) => r.consume(amt),
            Self::Reader(r) => r.consume(amt),
        }
    }
}

/// A message being read.
#[allow(clippy::large_enum_variant, reason = "rPGP's layout")]
#[derive(Debug)]
pub enum Message<'a> {
    /// Literal data.
    Literal {
        /// The data.
        reader: LiteralDataReader<MessageReader<'a>>,
        /// Whether it is inside another message.
        is_nested: bool,
    },
    /// Compressed data; see [`Message::decompress`].
    Compressed {
        /// The data.
        reader: CompressedDataReader<MessageReader<'a>>,
        /// Whether it is inside another message.
        is_nested: bool,
    },
    /// A signed message.
    Signed {
        /// The data, hashed as it is read.
        reader: SignatureManyReader<'a>,
        /// Whether it is inside another message.
        is_nested: bool,
    },
    /// An encrypted message; see [`Message::decrypt`].
    Encrypted {
        /// The encrypted session keys.
        esk: Vec<Esk>,
        /// The encrypted data.
        edata: Edata<'a>,
        /// Whether it is inside another message.
        is_nested: bool,
    },
}

/// An encrypted session key packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Esk {
    /// To a public key.
    PublicKeyEncryptedSessionKey(PublicKeyEncryptedSessionKey),
    /// With a passphrase.
    SymKeyEncryptedSessionKey(SymKeyEncryptedSessionKey),
}

impl Esk {
    /// Reads the packet `packet` holds.
    ///
    /// # Errors
    ///
    /// If it is malformed or not a session key packet.
    pub fn try_from_reader(packet: &mut PacketBodyReader<MessageReader<'_>>) -> Result<Self> {
        let header = packet.packet_header();
        match header.tag() {
            Tag::PublicKeyEncryptedSessionKey => Ok(Self::PublicKeyEncryptedSessionKey(
                PublicKeyEncryptedSessionKey::try_from_reader(header, packet)?,
            )),
            Tag::SymKeyEncryptedSessionKey => Ok(Self::SymKeyEncryptedSessionKey(
                SymKeyEncryptedSessionKey::try_from_reader(header, packet)?,
            )),
            tag => bail!("not a session key packet: {tag:?}"),
        }
    }

    /// The tag.
    #[must_use]
    pub const fn tag(&self) -> Tag {
        match self {
            Self::PublicKeyEncryptedSessionKey(_) => Tag::PublicKeyEncryptedSessionKey,
            Self::SymKeyEncryptedSessionKey(_) => Tag::SymKeyEncryptedSessionKey,
        }
    }
}

impl From<PublicKeyEncryptedSessionKey> for Esk {
    fn from(k: PublicKeyEncryptedSessionKey) -> Self {
        Self::PublicKeyEncryptedSessionKey(k)
    }
}

impl From<SymKeyEncryptedSessionKey> for Esk {
    fn from(k: SymKeyEncryptedSessionKey) -> Self {
        Self::SymKeyEncryptedSessionKey(k)
    }
}

impl TryFrom<Esk> for PublicKeyEncryptedSessionKey {
    type Error = Error;

    fn try_from(esk: Esk) -> Result<Self> {
        match esk {
            Esk::PublicKeyEncryptedSessionKey(k) => Ok(k),
            other @ Esk::SymKeyEncryptedSessionKey(_) => {
                Err(format_err!("invalid packet type: {:?}", other.tag()))
            }
        }
    }
}

impl TryFrom<Esk> for SymKeyEncryptedSessionKey {
    type Error = Error;

    fn try_from(esk: Esk) -> Result<Self> {
        match esk {
            Esk::SymKeyEncryptedSessionKey(k) => Ok(k),
            other @ Esk::PublicKeyEncryptedSessionKey(_) => {
                Err(format_err!("invalid packet type: {:?}", other.tag()))
            }
        }
    }
}

impl TryFrom<Packet> for Esk {
    type Error = Error;

    fn try_from(packet: Packet) -> Result<Self> {
        match packet {
            Packet::PublicKeyEncryptedSessionKey(k) => Ok(Self::PublicKeyEncryptedSessionKey(k)),
            Packet::SymKeyEncryptedSessionKey(k) => Ok(Self::SymKeyEncryptedSessionKey(k)),
            other => Err(format_err!("not a valid edata packet: {:?}", other.tag())),
        }
    }
}

impl From<Esk> for Packet {
    fn from(esk: Esk) -> Self {
        match esk {
            Esk::PublicKeyEncryptedSessionKey(k) => Self::PublicKeyEncryptedSessionKey(k),
            Esk::SymKeyEncryptedSessionKey(k) => Self::SymKeyEncryptedSessionKey(k),
        }
    }
}

impl Serialize for Esk {
    fn to_writer<W: io::Write>(&self, w: &mut W) -> Result<()> {
        match self {
            Self::PublicKeyEncryptedSessionKey(k) => k.to_writer_with_header(w),
            Self::SymKeyEncryptedSessionKey(k) => k.to_writer_with_header(w),
        }
    }

    fn write_len(&self) -> usize {
        match self {
            Self::PublicKeyEncryptedSessionKey(k) => k.write_len_with_header(),
            Self::SymKeyEncryptedSessionKey(k) => k.write_len_with_header(),
        }
    }
}

/// The encrypted data of a message.
#[derive(Debug)]
pub enum Edata<'a> {
    /// Legacy, without integrity protection.
    SymEncryptedData {
        /// The data.
        reader: SymEncryptedDataReader<MessageReader<'a>>,
    },
    /// SEIPD.
    SymEncryptedProtectedData {
        /// The data.
        reader: SymEncryptedProtectedDataReader<MessageReader<'a>>,
    },
    /// LibrePGP's OCB Encrypted Data.
    GnupgAeadData {
        /// The data.
        reader: SymEncryptedProtectedDataReader<MessageReader<'a>>,
    },
}

/// Which encrypted data formats to decrypt, and how.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DecryptionOptions {
    argon2_limits: Option<Argon2Limits>,
    legacy: bool,
    gnupg_aead: bool,
    seipdv1_read_mode: Seipdv1ReadMode,
    draft_forwarding: bool,
}

impl DecryptionOptions {
    /// SEIPD only.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Caps Argon2 for both message passwords and key unlocks in this ring.
    /// The process-wide [`Argon2Limits`] still apply.
    ///
    /// # Examples
    ///
    /// ```
    /// use glomar_pgp::{composed::DecryptionOptions, types::Argon2Limits};
    /// let limits = Argon2Limits { max_m_enc: 16, max_t: 3 };
    /// let options = DecryptionOptions::new().set_argon2_limits(limits);
    /// assert_ne!(options, DecryptionOptions::new());
    /// ```
    #[must_use]
    pub const fn set_argon2_limits(mut self, limits: Argon2Limits) -> Self {
        self.argon2_limits = Some(limits);
        self
    }

    /// Also the legacy packet without integrity protection.
    #[must_use]
    pub const fn enable_legacy(mut self) -> Self {
        self.legacy = true;
        self
    }

    /// Also LibrePGP's OCB Encrypted Data, and v5 SKESKs.
    #[must_use]
    pub const fn enable_gnupg_aead(mut self) -> Self {
        self.gnupg_aead = true;
        self
    }

    /// How SEIPDv1 plaintext is released.
    #[must_use]
    pub const fn set_seipdv1_read_mode(mut self, mode: Seipdv1ReadMode) -> Self {
        self.seipdv1_read_mode = mode;
        self
    }

    /// Also forwardee keys (draft-wussler-openpgp-forwarding).
    #[cfg(feature = "draft-wussler-openpgp-forwarding")]
    #[cfg_attr(docsrs, doc(cfg(feature = "draft-wussler-openpgp-forwarding")))]
    #[must_use]
    pub const fn enable_draft_forwarding(mut self) -> Self {
        self.draft_forwarding = true;
        self
    }
}

impl<'a> Edata<'a> {
    /// Reads the parameters of the encrypted data packet `reader` holds.
    ///
    /// # Errors
    ///
    /// If they are malformed or the packet is of another type.
    pub fn try_from_reader(reader: PacketBodyReader<MessageReader<'a>>) -> Result<Self> {
        match reader.packet_header().tag() {
            Tag::SymEncryptedData => Ok(Self::SymEncryptedData {
                reader: SymEncryptedDataReader::new(reader)?,
            }),
            Tag::GnupgAeadData => Ok(Self::GnupgAeadData {
                reader: SymEncryptedProtectedDataReader::new_gnupg_aead(reader)?,
            }),
            Tag::SymEncryptedProtectedData => Ok(Self::SymEncryptedProtectedData {
                reader: SymEncryptedProtectedDataReader::new(reader)?,
            }),
            tag => bail!("not an encrypted data packet: {tag:?}"),
        }
    }

    /// The packet header.
    pub const fn packet_header(&self) -> PacketHeader {
        match self {
            Self::SymEncryptedData { reader } => reader.packet_header(),
            Self::SymEncryptedProtectedData { reader } | Self::GnupgAeadData { reader } => {
                reader.packet_header()
            }
        }
    }

    /// The tag.
    pub fn tag(&self) -> Tag {
        self.packet_header().tag()
    }

    /// The packet body.
    pub const fn get_mut(&mut self) -> &mut PacketBodyReader<MessageReader<'a>> {
        match self {
            Self::SymEncryptedData { reader } => reader.get_mut(),
            Self::SymEncryptedProtectedData { reader } | Self::GnupgAeadData { reader } => {
                reader.get_mut()
            }
        }
    }

    /// Decrypts with `key` from here on, SEIPD only.
    ///
    /// # Errors
    ///
    /// For other formats, or a key that does not fit.
    pub fn decrypt(&mut self, key: &PlainSessionKey) -> Result<()> {
        self.decrypt_with_options(key, DecryptionOptions::default())
    }

    /// Decrypts with the first of `keys` that fits and authenticates,
    /// returning its index; see [`SymEncryptedProtectedDataReader::decrypt_first`].
    fn decrypt_first(
        &mut self,
        keys: &[&PlainSessionKey],
        options: DecryptionOptions,
    ) -> Result<usize> {
        match (keys, self) {
            ([], _) => Err(Error::MissingKey),
            ([key], edata) => edata.decrypt_with_options(key, options).map(|()| 0),
            (_, Self::SymEncryptedProtectedData { reader }) => {
                reader.decrypt_first(keys, options.seipdv1_read_mode)
            }
            (_, Self::GnupgAeadData { reader }) if options.gnupg_aead => {
                reader.decrypt_first(keys, Seipdv1ReadMode::default())
            }
            (_, Self::GnupgAeadData { .. } | Self::SymEncryptedData { .. }) => {
                bail!("several session keys, and this packet cannot tell them apart")
            }
        }
    }

    /// Decrypts with `key` from here on, the formats `options` allows.
    ///
    /// # Errors
    ///
    /// For formats not allowed, or a key that does not fit.
    pub fn decrypt_with_options(
        &mut self,
        key: &PlainSessionKey,
        options: DecryptionOptions,
    ) -> Result<()> {
        match self {
            Self::SymEncryptedProtectedData { reader } => {
                reader.decrypt(key, options.seipdv1_read_mode)
            }
            Self::SymEncryptedData { reader } => {
                ensure!(
                    options.legacy,
                    "Decryption of SymEncryptedData is discouraged, 'DecryptionOptions' allows opting into it"
                );
                reader.decrypt(key)
            }
            Self::GnupgAeadData { reader } => {
                ensure!(
                    options.gnupg_aead,
                    "GnuPG's AEAD packet (type 20) is non-standard, 'DecryptionOptions' allows opting into it"
                );
                reader.decrypt(key, Seipdv1ReadMode::default())
            }
        }
    }
}

impl BufRead for Edata<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::SymEncryptedData { reader } => reader.fill_buf(),
            Self::SymEncryptedProtectedData { reader } | Self::GnupgAeadData { reader } => {
                reader.fill_buf()
            }
        }
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::SymEncryptedData { reader } => reader.consume(amt),
            Self::SymEncryptedProtectedData { reader } | Self::GnupgAeadData { reader } => {
                reader.consume(amt);
            }
        }
    }
}

impl Read for Edata<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::SymEncryptedData { reader } => reader.read(buf),
            Self::SymEncryptedProtectedData { reader } | Self::GnupgAeadData { reader } => {
                reader.read(buf)
            }
        }
    }
}

/// The outcome of verifying with one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationResult {
    /// The key made this signature.
    Valid(Signature),
    /// It made none.
    Invalid,
}

impl<'a> Message<'a> {
    /// Decompresses a compressed message, or the compressed message a
    /// signature wraps.
    ///
    /// # Errors
    ///
    /// For an unsupported algorithm, or if reading started.
    pub fn decompress(self) -> Result<Self> {
        match self {
            Self::Compressed { reader, is_nested } => {
                Self::from_compressed(reader.decompress()?, is_nested)
            }
            Self::Signed { reader, is_nested } => Ok(Self::Signed {
                reader: reader.decompress()?,
                is_nested,
            }),
            other => Ok(other),
        }
    }

    /// For each of `keys`, a signature it made, once the data was read.
    ///
    /// # Errors
    ///
    /// If the message is still compressed or encrypted.
    pub fn verify_nested(&self, keys: &[&dyn VerifyingKey]) -> Result<Vec<VerificationResult>> {
        let mut out = vec![VerificationResult::Invalid; keys.len()];
        match self {
            Self::Signed { reader, .. } => {
                for i in 0..reader.num_signatures() {
                    for (key, res) in keys.iter().zip(out.iter_mut()) {
                        if let Ok(sig) = self.verify_nested_explicit(i, *key) {
                            *res = VerificationResult::Valid(sig.clone());
                        }
                    }
                }
            }
            Self::Literal { .. } => {}
            Self::Compressed { .. } => bail!("message must be decompressed before verifying"),
            Self::Encrypted { .. } => bail!("message must be decrypted before verifying"),
        }
        Ok(out)
    }

    /// Reads the rest of the data, then verifies the first signature.
    ///
    /// # Errors
    ///
    /// If reading fails or the signature does not verify.
    pub fn verify_read(&mut self, key: &dyn VerifyingKey) -> Result<&Signature> {
        io::copy(self, &mut io::sink())?;
        self.verify(key)
    }

    /// Verifies the first signature, once the data was read.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify(&self, key: &dyn VerifyingKey) -> Result<&Signature> {
        self.verify_nested_explicit(0, key)
    }

    /// Verifies signature `index`, once the data was read.
    ///
    /// # Errors
    ///
    /// Unless it verifies.
    pub fn verify_nested_explicit(
        &self,
        index: usize,
        key: &dyn VerifyingKey,
    ) -> Result<&Signature> {
        let reader = match self {
            Self::Signed { reader, .. } => reader,
            Self::Compressed { .. } => bail!("message must be decompressed before verifying"),
            Self::Encrypted { .. } => bail!("message must be decrypted before verifying"),
            Self::Literal { .. } => bail!("message was not signed"),
        };
        let hash = reader
            .hash(index)
            .ok_or_else(|| format_err!("cannot verify message before reading it to the end"))?;
        let packet = reader
            .signatures()
            .and_then(|packets| packets.get(index))
            .ok_or_else(|| {
                format_err!("cannot verify message before reading the final signature packet")
            })?;
        if let FullSignaturePacket::Ops { ops, .. } = packet
            && let OpsVersionSpecific::V6 { fingerprint, .. } = ops.version_specific()
        {
            ensure!(
                key.fingerprint() == Fingerprint::V6(*fingerprint),
                "one-pass signature fingerprint does not match the signing key"
            );
        }
        let signature = packet.signature();
        let (Some(config), Some(signed_hash_value), Some(value)) = (
            signature.config(),
            signature.signed_hash_value(),
            signature.signature(),
        ) else {
            bail!("cannot verify unknown hash");
        };
        ensure!(
            hash.get(..2) == Some(signed_hash_value.as_slice()),
            "signature: invalid signed hash value"
        );
        ensure!(
            matches!(config.typ, SignatureType::Binary | SignatureType::Text),
            "signature: unacceptable type {:?}",
            config.typ
        );
        Signature::check_signature_key_version_alignment(key, config)?;
        Signature::check_signature_hash_strength(config)?;
        key.verify(config.hash_alg, hash, value)?;
        Ok(signature)
    }

    /// Decrypts with `key`, unlocked by `key_pw`.
    ///
    /// # Errors
    ///
    /// If no session key decrypts.
    pub fn decrypt(self, key_pw: &Password, key: &SignedSecretKey) -> Result<Self> {
        self.decrypt_with_keys(vec![key_pw], vec![key])
    }

    /// Decrypts with any of `secret_keys`, unlocked by any of
    /// `key_passwords`.
    ///
    /// # Errors
    ///
    /// If no session key decrypts.
    pub fn decrypt_with_keys(
        self,
        key_passwords: Vec<&Password>,
        secret_keys: Vec<&SignedSecretKey>,
    ) -> Result<Self> {
        let ring = TheRing {
            secret_keys,
            key_passwords,
            ..TheRing::default()
        };
        Ok(self.decrypt_the_ring(ring, true)?.0)
    }

    /// Decrypts with `key`, allowing the legacy packet without integrity
    /// protection.
    ///
    /// # Errors
    ///
    /// If no session key decrypts.
    pub fn decrypt_legacy(self, key_pw: &Password, key: &SignedSecretKey) -> Result<Self> {
        let ring = TheRing {
            decrypt_options: DecryptionOptions::new().enable_legacy(),
            secret_keys: vec![key],
            key_passwords: vec![key_pw],
            ..TheRing::default()
        };
        Ok(self.decrypt_the_ring(ring, true)?.0)
    }

    /// Decrypts with the passphrase `msg_pw`.
    ///
    /// # Errors
    ///
    /// If no session key decrypts.
    pub fn decrypt_with_password(self, msg_pw: &Password) -> Result<Self> {
        let ring = TheRing {
            message_password: vec![msg_pw],
            ..TheRing::default()
        };
        Ok(self.decrypt_the_ring(ring, true)?.0)
    }

    /// Decrypts with `session_key`.
    ///
    /// # Errors
    ///
    /// If it does not fit the data.
    pub fn decrypt_with_session_key(self, session_key: PlainSessionKey) -> Result<Self> {
        let ring = TheRing {
            session_keys: vec![session_key],
            ..TheRing::default()
        };
        Ok(self.decrypt_the_ring(ring, true)?.0)
    }

    /// Decrypts with whatever `ring` holds; with `abort_early`, a given
    /// session key is used without trying the others. Session keys that
    /// disagree are told apart by the data (glomar: rPGP refuses them, but
    /// a wrong passphrase may open a checksum-less v4 SKESK).
    ///
    /// # Errors
    ///
    /// If the message is not encrypted, or no candidate decrypts it.
    pub fn decrypt_the_ring(
        self,
        ring: TheRing<'_>,
        abort_early: bool,
    ) -> Result<(Self, RingResult)> {
        match self {
            Self::Compressed { .. } | Self::Literal { .. } => {
                bail!("even the ring can not decrypt plaintext")
            }
            Self::Signed { reader, is_nested } => {
                let (reader, result) = reader.decrypt_the_ring(ring, abort_early)?;
                Ok((Self::Signed { reader, is_nested }, result))
            }
            Self::Encrypted {
                esk,
                mut edata,
                is_nested,
            } => {
                let options = ring.decrypt_options;
                let bare_sed = esk.is_empty() && matches!(edata, Edata::SymEncryptedData { .. });
                let (candidates, mut result) =
                    ring.find_session_key(&esk, bare_sed, abort_early)?;
                let mut keys: Vec<&PlainSessionKey> = Vec::new();
                for (_, key) in &candidates {
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
                let index = edata.decrypt_first(&keys, options)?;
                let winner = keys.get(index).ok_or(Error::MissingKey)?;
                result.settle(&candidates, winner);
                Ok((Self::from_edata(edata, is_nested)?, result))
            }
        }
    }

    /// Whether it carries One-Pass Signatures.
    #[must_use]
    pub fn is_one_pass_signed(&self) -> bool {
        matches!(self, Self::Signed { reader, .. } if reader.num_one_pass_signatures() > 0)
    }

    /// Whether it is encrypted.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted { .. })
    }

    /// Whether it is signed.
    #[must_use]
    pub const fn is_signed(&self) -> bool {
        matches!(self, Self::Signed { .. })
    }

    /// Whether it is compressed.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        matches!(self, Self::Compressed { .. })
    }

    /// Whether it is literal data.
    #[must_use]
    pub const fn is_literal(&self) -> bool {
        matches!(self, Self::Literal { .. })
    }

    /// The literal data header, once reached.
    #[must_use]
    pub fn literal_data_header(&self) -> Option<&LiteralDataHeader> {
        match self {
            Self::Literal { reader, .. } => Some(reader.data_header()),
            Self::Signed { reader, .. } => reader.get_ref().literal_data_header(),
            Self::Compressed { .. } | Self::Encrypted { .. } => None,
        }
    }

    /// What the literal data packet says is left of it, or 0.
    fn literal_remaining(&self) -> u64 {
        match self {
            Self::Literal { reader, .. } => reader.remaining(),
            Self::Signed { reader, .. } => reader.get_ref().literal_remaining(),
            Self::Compressed { .. } | Self::Encrypted { .. } => 0,
        }
    }

    /// The header of the outermost packet.
    #[must_use]
    pub fn packet_header(&self) -> PacketHeader {
        match self {
            Self::Literal { reader, .. } => reader.packet_header(),
            Self::Compressed { reader, .. } => reader.packet_header(),
            Self::Signed { reader, .. } => reader.get_ref().packet_header(),
            Self::Encrypted { edata, .. } => edata.packet_header(),
        }
    }

    /// The rest of the data.
    ///
    /// # Errors
    ///
    /// If reading fails.
    pub fn as_data_vec(&mut self) -> io::Result<Vec<u8>> {
        self.as_data_vec_with_limit(usize::MAX)
    }

    /// Collects at most `limit` more bytes, after any decompression.
    ///
    /// # Errors
    ///
    /// If reading fails or the data exceeds the limit. Discard the message on error.
    pub fn as_data_vec_with_limit(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        loop {
            let remaining = usize::try_from(self.literal_remaining()).unwrap_or(usize::MAX);
            let buf = match self.fill_buf() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if buf.is_empty() {
                return Ok(std::mem::take(&mut *out));
            }
            let n = buf.len();
            let room = limit.saturating_sub(out.len());
            if n > room {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "message exceeds output limit",
                ));
            }
            if n > out.capacity().saturating_sub(out.len()) {
                // The length is only a claim: trust it as far as 8 times
                // what came.
                let seen = out.len().saturating_add(n);
                reserve_wiped(
                    &mut out,
                    remaining.min(seen.saturating_mul(8)).max(n).min(room),
                );
            }
            out.extend_from_slice(buf);
            self.consume(n);
        }
    }

    /// The rest of the data, as UTF-8.
    ///
    /// # Errors
    ///
    /// If reading fails or the data is not UTF-8.
    pub fn as_data_string(&mut self) -> io::Result<String> {
        String::from_utf8(self.as_data_vec()?).map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            io::Error::new(io::ErrorKind::InvalidData, "message data is not UTF-8")
        })
    }

    /// The innermost packet body.
    pub fn into_inner(self) -> PacketBodyReader<MessageReader<'a>> {
        match self {
            Self::Literal { reader, .. } => reader.into_inner(),
            Self::Compressed { reader, .. } => reader.into_inner(),
            Self::Signed { reader, .. } => reader.into_inner(),
            Self::Encrypted { edata, .. } => match edata {
                Edata::SymEncryptedData { reader } => reader.into_inner(),
                Edata::SymEncryptedProtectedData { reader } | Edata::GnupgAeadData { reader } => {
                    reader.into_inner()
                }
            },
        }
    }

    /// The innermost packet body.
    pub fn get_mut(&mut self) -> &mut PacketBodyReader<MessageReader<'a>> {
        match self {
            Self::Literal { reader, .. } => reader.get_mut(),
            Self::Compressed { reader, .. } => reader.get_mut(),
            Self::Signed { reader, .. } => reader.get_mut().get_mut(),
            Self::Encrypted { edata, .. } => edata.get_mut(),
        }
    }

    const fn is_nested(&self) -> bool {
        match self {
            Self::Literal { is_nested, .. }
            | Self::Compressed { is_nested, .. }
            | Self::Signed { is_nested, .. }
            | Self::Encrypted { is_nested, .. } => *is_nested,
        }
    }

    fn check_trailing_data(&mut self) -> io::Result<()> {
        if self.is_nested() {
            return Ok(());
        }
        self.get_mut().get_mut().check_trailing_data()
    }

    fn fill_inner(&mut self) -> io::Result<&[u8]> {
        match self {
            Self::Literal { reader, .. } => reader.fill_buf(),
            Self::Compressed { reader, .. } => reader.fill_buf(),
            Self::Signed { reader, .. } => reader.fill_buf(),
            Self::Encrypted { edata, .. } => edata.fill_buf(),
        }
    }
}

impl Read for Message<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = match self {
            Self::Literal { reader, .. } => reader.read(buf),
            Self::Compressed { reader, .. } => reader.read(buf),
            Self::Signed { reader, .. } => reader.read(buf),
            Self::Encrypted { edata, .. } => edata.read(buf),
        }?;
        if read == 0 && !buf.is_empty() {
            self.check_trailing_data()?;
        }
        Ok(read)
    }
}

impl BufRead for Message<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.fill_inner()?.is_empty() {
            self.check_trailing_data()?;
            return Ok(&[]);
        }
        self.fill_inner()
    }

    fn consume(&mut self, amt: usize) {
        match self {
            Self::Literal { reader, .. } => reader.consume(amt),
            Self::Compressed { reader, .. } => reader.consume(amt),
            Self::Signed { reader, .. } => reader.consume(amt),
            Self::Encrypted { edata, .. } => edata.consume(amt),
        }
    }
}

/// What to decrypt a message with.
#[derive(Debug, Default)]
pub struct TheRing<'a> {
    /// Secret keys.
    pub secret_keys: Vec<&'a SignedSecretKey>,
    /// Passphrases for the secret keys.
    pub key_passwords: Vec<&'a Password>,
    /// Message passphrases.
    pub message_password: Vec<&'a Password>,
    /// Session keys.
    pub session_keys: Vec<PlainSessionKey>,
    /// The formats to decrypt.
    pub decrypt_options: DecryptionOptions,
}

/// What each candidate of a [`TheRing`] did.
#[derive(Debug)]
pub struct RingResult {
    /// Per secret key.
    pub secret_keys: Vec<InnerRingResult>,
    /// Per message passphrase.
    pub message_password: Vec<InnerRingResult>,
    /// Per session key.
    pub session_keys: Vec<InnerRingResult>,
}

/// What one candidate did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerRingResult {
    /// Not tried.
    Unchecked,
    /// Not a recipient.
    NoMatch,
    /// No passphrase unlocked it.
    InvalidPassword,
    /// Its session key disagreed with another's.
    InconsistentSessionKey,
    /// Decryption failed.
    Invalid,
    /// It decrypted the session key.
    Ok,
}

/// Session key packets one secret key or subkey tries.
const MAX_PKESK_TRIES: usize = 32;

/// Session key packets the passphrases are tried on.
const MAX_SKESK_TRIES: usize = 4;

/// The packets of `pkesks` addressed to `key`, at most [`MAX_PKESK_TRIES`]:
/// wildcard and forged key IDs match any key.
fn addressed_to<'p>(
    pkesks: &[(&PublicKeyEncryptedSessionKey, &'p PkeskBytes, EskType)],
    key: &impl KeyDetails,
) -> Vec<(&'p PkeskBytes, EskType)> {
    pkesks
        .iter()
        .filter(|(pkesk, ..)| pkesk.match_identity(key))
        .take(MAX_PKESK_TRIES)
        .map(|&(_, values, typ)| (values, typ))
        .collect()
}

/// The ring slot a session key came from.
#[derive(Debug, Clone, Copy)]
enum Origin {
    SecretKey(usize),
    Password(usize),
    SessionKey(usize),
}

impl RingResult {
    /// A slot is `Ok` if one of its keys is `winner`, else inconsistent.
    fn settle(&mut self, candidates: &[(Origin, PlainSessionKey)], winner: &PlainSessionKey) {
        for agrees in [false, true] {
            for (origin, _) in candidates.iter().filter(|(_, k)| (k == winner) == agrees) {
                let slot = match *origin {
                    Origin::SecretKey(i) => self.secret_keys.get_mut(i),
                    Origin::Password(i) => self.message_password.get_mut(i),
                    Origin::SessionKey(i) => self.session_keys.get_mut(i),
                };
                if let Some(slot) = slot {
                    *slot = if agrees {
                        InnerRingResult::Ok
                    } else {
                        InnerRingResult::InconsistentSessionKey
                    };
                }
            }
        }
    }
}

impl TheRing<'_> {
    /// Every session key the ring opens, by priority. With `bare_sed`, an
    /// SED packet with no session key packets, the first passphrase is
    /// PGP 2's: IDEA keyed with its MD5 (RFC 4880 §5.7).
    fn find_session_key(
        mut self,
        esk: &[Esk],
        bare_sed: bool,
        abort_early: bool,
    ) -> Result<(Vec<(Origin, PlainSessionKey)>, RingResult)> {
        let mut result = RingResult {
            secret_keys: vec![InnerRingResult::Unchecked; self.secret_keys.len()],
            message_password: vec![InnerRingResult::Unchecked; self.message_password.len()],
            session_keys: vec![InnerRingResult::Unchecked; self.session_keys.len()],
        };
        if abort_early && !self.session_keys.is_empty() {
            if let Some(first) = result.session_keys.first_mut() {
                *first = InnerRingResult::Ok;
            }
            return Ok((
                vec![(Origin::SessionKey(0), self.session_keys.remove(0))],
                result,
            ));
        }

        let mut pkesks = Vec::new();
        for pkesk in esk.iter().filter_map(|e| match e {
            Esk::PublicKeyEncryptedSessionKey(k) => Some(k),
            Esk::SymKeyEncryptedSessionKey(_) => None,
        }) {
            let typ = match pkesk.version() {
                PkeskVersion::V3 => EskType::V3_4,
                PkeskVersion::V6 => EskType::V6,
                PkeskVersion::Other(_) => continue,
            };
            pkesks.push((pkesk, pkesk.values()?, typ));
        }

        let limits = self
            .decrypt_options
            .argon2_limits
            .unwrap_or_else(Argon2Limits::get);
        let mut candidates = Vec::new();
        for (i, (key, key_result)) in self
            .secret_keys
            .iter()
            .zip(&mut result.secret_keys)
            .enumerate()
        {
            if pkesks.is_empty() {
                break;
            }
            *key_result = InnerRingResult::NoMatch;
            let primary = &key.primary_key;
            let esks = addressed_to(&pkesks, primary.public_key());
            if !esks.is_empty() {
                let locked = primary.secret_params().is_encrypted();
                let (res, sk) = self.try_decrypt(&esks, locked, |pw, esks| {
                    primary.decrypt_first(pw, limits, esks)
                });
                *key_result = res;
                candidates.extend(sk.map(|k| (Origin::SecretKey(i), k)));
            }
            for subkey in &key.secret_subkeys {
                if *key_result == InnerRingResult::Ok {
                    break;
                }
                let esks = addressed_to(&pkesks, subkey.key.public_key());
                if esks.is_empty() {
                    continue;
                }
                if !self.decrypt_options.draft_forwarding && is_forwardee(&subkey.key) {
                    *key_result = InnerRingResult::Invalid;
                    continue;
                }
                let locked = subkey.key.secret_params().is_encrypted();
                let (res, sk) = self.try_decrypt(&esks, locked, |pw, esks| {
                    subkey.key.decrypt_first(pw, limits, esks)
                });
                *key_result = res;
                candidates.extend(sk.map(|k| (Origin::SecretKey(i), k)));
            }
        }

        let skesk_keys = self.skesk_keys(esk, bare_sed, &mut result.message_password)?;
        candidates.extend(
            skesk_keys
                .into_iter()
                .map(|(i, k)| (Origin::Password(i), k)),
        );
        let given = std::mem::take(&mut self.session_keys)
            .into_iter()
            .enumerate();
        candidates.extend(given.map(|(i, k)| (Origin::SessionKey(i), k)));
        Ok((candidates, result))
    }

    /// The session keys the passphrases decrypt, by passphrase index; see
    /// [`Self::find_session_key`].
    fn skesk_keys(
        &self,
        esk: &[Esk],
        bare_sed: bool,
        results: &mut [InnerRingResult],
    ) -> Result<Vec<(usize, PlainSessionKey)>> {
        let mut keys = Vec::new();
        let mut tried = 0_usize;
        for skesk in esk.iter().filter_map(|e| match e {
            Esk::SymKeyEncryptedSessionKey(k) => Some(k),
            Esk::PublicKeyEncryptedSessionKey(_) => None,
        }) {
            if skesk.sym_algorithm().is_none() {
                continue;
            }
            ensure!(
                skesk.sym_algorithm() != Some(SymmetricKeyAlgorithm::Plaintext),
                "SKESK must not use plaintext"
            );
            if !self.decrypt_options.gnupg_aead && skesk.version() == SkeskVersion::V5 {
                continue;
            }
            if let (Some(limits), Some(s2k)) = (self.decrypt_options.argon2_limits, skesk.s2k())
                && limits.check(s2k).is_err()
            {
                continue;
            }
            // Each runs the sender's S2K, which may be a 2 GiB Argon2.
            if tried == MAX_SKESK_TRIES {
                break;
            }
            tried = tried.saturating_add(1);
            // No early exit: a wrong passphrase may open a checksum-less v4
            // SKESK before the right one is tried.
            for (i, (pw, pw_result)) in self.message_password.iter().zip(&mut *results).enumerate()
            {
                match decrypt_session_key_with_password(skesk, pw) {
                    Ok(sk) => {
                        keys.push((i, sk));
                        *pw_result = InnerRingResult::Ok;
                    }
                    // It may have decrypted an earlier SKESK.
                    Err(_) if *pw_result != InnerRingResult::Ok => {
                        *pw_result = InnerRingResult::Invalid;
                    }
                    Err(_) => {}
                }
            }
        }
        if let (true, Some(pw), Some(pw_result)) =
            (bare_sed, self.message_password.first(), results.first_mut())
        {
            keys.push((0, pgp2_session_key(pw)?));
            *pw_result = InnerRingResult::Ok;
        }
        Ok(keys)
    }

    /// The session key the first decryptable of `esks` holds, unlocking
    /// the key at most once per passphrase.
    fn try_decrypt(
        &self,
        esks: &[(&PkeskBytes, EskType)],
        is_locked: bool,
        decrypt_first: impl Fn(&Password, &[(&PkeskBytes, EskType)]) -> Result<Option<PlainSessionKey>>,
    ) -> (InnerRingResult, Option<PlainSessionKey>) {
        let empty = Password::empty();
        let unlocked = [&empty];
        let passwords: &[&Password] = if is_locked {
            &self.key_passwords
        } else {
            &unlocked
        };
        let mut res = InnerRingResult::Unchecked;
        for pw in passwords {
            match decrypt_first(pw, esks) {
                Ok(Some(sk)) => return (InnerRingResult::Ok, Some(sk)),
                Ok(None) => return (InnerRingResult::Invalid, None),
                Err(_) if is_locked => res = InnerRingResult::InvalidPassword,
                Err(_) => res = InnerRingResult::Invalid,
            }
        }
        (res, None)
    }
}

/// PGP 2's session key for a bare SED packet: IDEA keyed with MD5 of the
/// passphrase (RFC 4880 §5.7).
fn pgp2_session_key(pw: &Password) -> Result<PlainSessionKey> {
    let md5 = StringToKey::Simple {
        hash_alg: HashAlgorithm::Md5,
    };
    let sym_alg = SymmetricKeyAlgorithm::IDEA;
    let key = md5.derive_key(&pw.read(), sym_alg.key_size())?;
    Ok(PlainSessionKey::V3_4 { sym_alg, key })
}

/// Whether `key` decrypts forwarded messages only.
fn is_forwardee(key: &crate::packet::SecretSubkey) -> bool {
    matches!(
        key.public_params(),
        crate::types::PublicParams::ECDH(crate::types::EcdhPublicParams::Curve25519Legacy {
            ecdh_kdf_type: crate::types::EcdhKdfType::Replaced { .. },
            ..
        })
    )
}

/// How to armor output.
#[derive(Debug, Clone, Copy, Default)]
pub struct ArmorOptions<'a> {
    /// The headers.
    pub headers: Option<&'a armor::Headers>,
    /// Requests a CRC-24 footer where RFC 9580 §6.1 permits it. Off by default;
    /// GnuPG 2.4 exits with an error after some good cleartext signatures
    /// without it.
    pub include_checksum: bool,
}

impl<'a> From<Option<&'a armor::Headers>> for ArmorOptions<'a> {
    fn from(headers: Option<&'a armor::Headers>) -> Self {
        Self {
            headers,
            include_checksum: false,
        }
    }
}
