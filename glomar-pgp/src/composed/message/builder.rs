//! Building messages, streamed: literal data, optionally signed,
//! compressed and encrypted.

use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;

use super::types::{ArmorOptions, Esk};
use crate::armor::{self, BlockType, Crc24};
use crate::base64::Encoder;
use crate::composed::RawSessionKey;
use crate::composed::signature::{SubpacketConfig, document_config};
use crate::compression::{Deflater, Format};
use crate::crypto::aead::{AeadAlgorithm, ChunkSize, StreamEncryptor};
use crate::crypto::hash::HashAlgorithm;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::line_writer::{LineBreak, LineWriter};
use crate::packet::{
    DataMode, GnupgAeadDataConfig, LiteralDataHeader, OnePassSignature, PacketHeader, PacketTrait,
    Padding, PublicKeyEncryptedSessionKey, SignatureHasher, SignatureType,
    SignatureVersionSpecific, SymEncryptedProtectedDataConfig, SymKeyEncryptedSessionKey,
    V5Literal,
};
use crate::ser::Serialize;
use crate::types::{
    CompressionAlgorithm, EncryptionKey, Fingerprint, KeyId, KeyVersion, PacketHeaderVersion,
    PacketLength, Password, SigningKey, StringToKey, Tag,
};

/// The reader type of builders that read bytes or a file.
pub type DummyReader = Cursor<Vec<u8>>;

/// The default partial body chunk size: 512 KiB.
pub const DEFAULT_PARTIAL_CHUNK_SIZE: u32 = 1024 * 512;

enum Source<R> {
    Bytes { bytes: Bytes },
    File(PathBuf),
    Reader { reader: R },
}

/// No encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoEncryption;

/// SEIPDv1 encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionSeipdV1 {
    session_key: RawSessionKey,
    sym_esks: Vec<SymKeyEncryptedSessionKey>,
    pub_esks: Vec<PublicKeyEncryptedSessionKey>,
    sym_alg: SymmetricKeyAlgorithm,
}

/// SEIPDv2 encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionSeipdV2 {
    session_key: RawSessionKey,
    sym_esks: Vec<SymKeyEncryptedSessionKey>,
    pub_esks: Vec<PublicKeyEncryptedSessionKey>,
    sym_alg: SymmetricKeyAlgorithm,
    aead: AeadAlgorithm,
    chunk_size: ChunkSize,
    salt: [u8; 32],
    padding: usize,
}

/// Encryption in LibrePGP's OCB Encrypted Data packet. Not in rPGP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionGnupgOcb {
    session_key: RawSessionKey,
    sym_esks: Vec<SymKeyEncryptedSessionKey>,
    pub_esks: Vec<PublicKeyEncryptedSessionKey>,
    sym_alg: SymmetricKeyAlgorithm,
    chunk_size: ChunkSize,
    iv: [u8; 15],
}

/// How a builder encrypts what it generates.
pub trait Encryption: PartialEq {
    /// Writes `generator`'s packets to `out`, encrypted.
    ///
    /// # Errors
    ///
    /// If reading, encrypting or writing fails.
    fn encrypt<R, READ, W>(
        self,
        rng: R,
        generator: READ,
        partial_chunk_size: u32,
        len: Option<u32>,
        out: W,
    ) -> Result<()>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        READ: Read,
        W: Write;

    /// Whether this encrypts nothing.
    fn is_plaintext(&self) -> bool;

    /// Whether the encrypted message permits a CRC-24 footer (RFC 9580 §6.1).
    fn permits_checksum(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct SigningConfig<'a> {
    key: &'a dyn SigningKey,
    key_pw: Password,
    hash_algorithm: HashAlgorithm,
    subpackets: SubpacketConfig,
}

/// Builds a message from data (rPGP's `Builder`).
pub struct MessageBuilder<'a, R = DummyReader, E = NoEncryption> {
    source: Source<R>,
    compression: Option<CompressionAlgorithm>,
    signing: Vec<SigningConfig<'a>>,
    encryption: E,
    partial_chunk_size: u32,
    data_mode: DataMode,
    sign_typ: SignatureType,
}

impl<R, E> std::fmt::Debug for MessageBuilder<'_, R, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageBuilder").finish_non_exhaustive()
    }
}

impl<R> MessageBuilder<'_, R, NoEncryption> {
    const fn with_source(source: Source<R>) -> Self {
        Self {
            source,
            compression: None,
            signing: Vec::new(),
            encryption: NoEncryption,
            partial_chunk_size: DEFAULT_PARTIAL_CHUNK_SIZE,
            data_mode: DataMode::Binary,
            sign_typ: SignatureType::Binary,
        }
    }
}

impl MessageBuilder<'_, DummyReader> {
    /// A message of the file at `path`.
    pub fn from_file(path: impl AsRef<Path>) -> Self {
        Self::with_source(Source::File(path.as_ref().into()))
    }

    /// A message of `bytes`; the file name is not recorded.
    pub fn from_bytes(_name: impl Into<Bytes>, bytes: impl Into<Bytes>) -> Self {
        Self::with_source(Source::Bytes {
            bytes: bytes.into(),
        })
    }
}

impl<R: Read> MessageBuilder<'_, R, NoEncryption> {
    /// A message of `reader`'s data; the file name is not recorded.
    pub fn from_reader(_file_name: impl Into<Bytes>, reader: R) -> Self {
        Self::with_source(Source::Reader { reader })
    }
}

impl<'a, R: Read> MessageBuilder<'a, R, NoEncryption> {
    fn with_encryption<E>(self, encryption: E) -> MessageBuilder<'a, R, E> {
        MessageBuilder {
            source: self.source,
            compression: self.compression,
            signing: self.signing,
            encryption,
            partial_chunk_size: self.partial_chunk_size,
            data_mode: self.data_mode,
            sign_typ: self.sign_typ,
        }
    }

    /// Encrypts in SEIPDv1 with a fresh `sym_alg` session key.
    pub fn seipd_v1<RAND: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: RAND,
        sym_alg: SymmetricKeyAlgorithm,
    ) -> MessageBuilder<'a, R, EncryptionSeipdV1> {
        let session_key = sym_alg.new_session_key(&mut rng);
        self.with_encryption(EncryptionSeipdV1 {
            session_key,
            sym_esks: Vec::new(),
            pub_esks: Vec::new(),
            sym_alg,
        })
    }

    /// Encrypts in SEIPDv2 with a fresh `sym_alg` session key and salt.
    pub fn seipd_v2<RAND: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: RAND,
        sym_alg: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
    ) -> MessageBuilder<'a, R, EncryptionSeipdV2> {
        let session_key = sym_alg.new_session_key(&mut rng);
        let mut salt = [0; 32];
        rng.fill_bytes(&mut salt);
        self.with_encryption(EncryptionSeipdV2 {
            session_key,
            sym_esks: Vec::new(),
            pub_esks: Vec::new(),
            sym_alg,
            aead,
            chunk_size,
            salt,
            padding: 0,
        })
    }

    /// Encrypts in LibrePGP's OCB packet with a fresh `sym_alg` session key
    /// and IV, for GnuPG 2.3 and later. Only for recipients whose
    /// [`Features::librepgp_ocb`](crate::packet::Features::librepgp_ocb) is
    /// set: RFC 9580 does not define this packet. Not in rPGP.
    pub fn gnupg_ocb<RAND: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: RAND,
        sym_alg: SymmetricKeyAlgorithm,
        chunk_size: ChunkSize,
    ) -> MessageBuilder<'a, R, EncryptionGnupgOcb> {
        let session_key = sym_alg.new_session_key(&mut rng);
        let mut iv = [0; 15];
        rng.fill_bytes(&mut iv);
        self.with_encryption(EncryptionGnupgOcb {
            session_key,
            sym_esks: Vec::new(),
            pub_esks: Vec::new(),
            sym_alg,
            chunk_size,
            iv,
        })
    }
}

macro_rules! session_key_fns {
    ($encryption:ident) => {
        impl<R: Read> MessageBuilder<'_, R, $encryption> {
            /// Replaces the session key.
            ///
            /// # Errors
            ///
            /// After session keys were encrypted, or for a key of the wrong
            /// length.
            pub fn set_session_key(&mut self, sk: RawSessionKey) -> Result<&mut Self> {
                ensure!(
                    self.encryption.pub_esks.is_empty(),
                    "Session key may not be set, already have PKESK"
                );
                ensure!(
                    self.encryption.sym_esks.is_empty(),
                    "Session key may not be set, already have SKESK"
                );
                ensure!(
                    sk.len() == self.encryption.sym_alg.key_size(),
                    "Session key has inappropriate length for the symmetric algorithm"
                );
                self.encryption.session_key = sk;
                Ok(self)
            }

            /// The session key.
            pub const fn session_key(&self) -> &RawSessionKey {
                &self.encryption.session_key
            }
        }
    };
}

session_key_fns!(EncryptionSeipdV1);
session_key_fns!(EncryptionGnupgOcb);
session_key_fns!(EncryptionSeipdV2);

macro_rules! pkesk_v3_fns {
    ($encryption:ident) => {
        impl<R: Read> MessageBuilder<'_, R, $encryption> {
            /// Encrypts the session key to `enc` in a v3 PKESK.
            ///
            /// # Errors
            ///
            /// If encryption fails.
            pub fn encrypt_to_key<RAND, E>(&mut self, rng: RAND, enc: &E) -> Result<&mut Self>
            where
                RAND: rand_core::CryptoRng + rand_core::RngCore,
                E: EncryptionKey,
            {
                let esk = PublicKeyEncryptedSessionKey::from_session_key_v3(
                    rng,
                    &self.encryption.session_key,
                    self.encryption.sym_alg,
                    enc,
                )?;
                self.encryption.pub_esks.push(esk);
                Ok(self)
            }

            /// As [`Self::encrypt_to_key`], with the wildcard key ID.
            ///
            /// # Errors
            ///
            /// If encryption fails.
            pub fn encrypt_to_key_anonymous<RAND, E>(
                &mut self,
                rng: RAND,
                enc: &E,
            ) -> Result<&mut Self>
            where
                RAND: rand_core::CryptoRng + rand_core::RngCore,
                E: EncryptionKey,
            {
                let mut esk = PublicKeyEncryptedSessionKey::from_session_key_v3(
                    rng,
                    &self.encryption.session_key,
                    self.encryption.sym_alg,
                    enc,
                )?;
                if let PublicKeyEncryptedSessionKey::V3 { id, .. } = &mut esk {
                    *id = KeyId::WILDCARD;
                }
                self.encryption.pub_esks.push(esk);
                Ok(self)
            }
        }
    };
}

pkesk_v3_fns!(EncryptionSeipdV1);
pkesk_v3_fns!(EncryptionGnupgOcb);

impl<R: Read> MessageBuilder<'_, R, EncryptionSeipdV1> {
    /// Encrypts the session key with `msg_pw` in a v4 SKESK.
    ///
    /// # Errors
    ///
    /// For an unsalted or weak S2K.
    pub fn encrypt_with_password(
        &mut self,
        s2k: StringToKey,
        msg_pw: &Password,
    ) -> Result<&mut Self> {
        let esk = SymKeyEncryptedSessionKey::encrypt_v4(
            msg_pw,
            &self.encryption.session_key,
            s2k,
            self.encryption.sym_alg,
        )?;
        self.encryption.sym_esks.push(esk);
        Ok(self)
    }
}

impl<R: Read> MessageBuilder<'_, R, EncryptionGnupgOcb> {
    /// Encrypts the session key with `msg_pw` in a v5 SKESK.
    ///
    /// # Errors
    ///
    /// For an unsalted or weak S2K.
    pub fn encrypt_with_password<RAND>(
        &mut self,
        rng: RAND,
        s2k: StringToKey,
        msg_pw: &Password,
    ) -> Result<&mut Self>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
    {
        let enc = &self.encryption;
        let esk =
            SymKeyEncryptedSessionKey::encrypt_v5(rng, msg_pw, &enc.session_key, s2k, enc.sym_alg)?;
        self.encryption.sym_esks.push(esk);
        Ok(self)
    }
}

impl<R: Read> MessageBuilder<'_, R, EncryptionSeipdV2> {
    /// Hides the message's length behind `size` random octets, in a Padding
    /// packet inside the encryption (RFC 9580 §5.14). Not in rPGP.
    pub const fn padding(&mut self, size: usize) -> &mut Self {
        self.encryption.padding = size;
        self
    }

    /// Encrypts the session key to `enc` in a v6 PKESK.
    ///
    /// # Errors
    ///
    /// If encryption fails.
    pub fn encrypt_to_key<RAND, E>(&mut self, rng: RAND, enc: &E) -> Result<&mut Self>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
        E: EncryptionKey,
    {
        let esk = PublicKeyEncryptedSessionKey::from_session_key_v6(
            rng,
            &self.encryption.session_key,
            enc,
        )?;
        self.encryption.pub_esks.push(esk);
        Ok(self)
    }

    /// As [`Self::encrypt_to_key`], without the recipient's fingerprint.
    ///
    /// # Errors
    ///
    /// If encryption fails.
    pub fn encrypt_to_key_anonymous<RAND, E>(&mut self, rng: RAND, enc: &E) -> Result<&mut Self>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
        E: EncryptionKey,
    {
        let mut esk = PublicKeyEncryptedSessionKey::from_session_key_v6(
            rng,
            &self.encryption.session_key,
            enc,
        )?;
        if let PublicKeyEncryptedSessionKey::V6 { fingerprint, .. } = &mut esk {
            *fingerprint = None;
        }
        self.encryption.pub_esks.push(esk);
        Ok(self)
    }

    /// Encrypts the session key with `msg_pw` in a v6 SKESK.
    ///
    /// # Errors
    ///
    /// For an unsalted or weak S2K.
    pub fn encrypt_with_password<RAND>(
        &mut self,
        rng: RAND,
        s2k: StringToKey,
        msg_pw: &Password,
    ) -> Result<&mut Self>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
    {
        let enc = &self.encryption;
        let esk = SymKeyEncryptedSessionKey::encrypt_v6(
            rng,
            msg_pw,
            &enc.session_key,
            s2k,
            enc.sym_alg,
            enc.aead,
        )?;
        self.encryption.sym_esks.push(esk);
        Ok(self)
    }
}

impl<'a, R: Read, E: Encryption> MessageBuilder<'a, R, E> {
    /// Sets the data mode: binary or UTF-8 (whose line endings must be
    /// CR LF).
    ///
    /// # Errors
    ///
    /// For other modes.
    pub fn data_mode(&mut self, mode: DataMode) -> Result<&mut Self> {
        ensure!(
            matches!(mode, DataMode::Binary | DataMode::Utf8),
            "Unsupported data mode {mode:?}"
        );
        self.data_mode = mode;
        Ok(self)
    }

    /// Signs as binary.
    pub const fn sign_binary(&mut self) -> &mut Self {
        self.sign_typ = SignatureType::Binary;
        self
    }

    /// Signs as text.
    pub const fn sign_text(&mut self) -> &mut Self {
        self.sign_typ = SignatureType::Text;
        self
    }

    /// Sets the partial body chunk size.
    ///
    /// # Errors
    ///
    /// Unless it is a power of two from 512 through 2^30.
    pub fn partial_chunk_size(&mut self, size: u32) -> Result<&mut Self> {
        ensure!(
            (512..=1 << 30).contains(&size),
            "partial chunk size out of range"
        );
        ensure!(
            size.is_power_of_two(),
            "partial chunk size must be a power of two"
        );
        self.partial_chunk_size = size;
        Ok(self)
    }

    /// Compresses with `compression`.
    pub const fn compression(&mut self, compression: CompressionAlgorithm) -> &mut Self {
        self.compression = match compression {
            CompressionAlgorithm::Uncompressed => None,
            _ => Some(compression),
        };
        self
    }

    /// Adds a one-pass signature by `key`.
    pub fn sign(
        &mut self,
        key: &'a dyn SigningKey,
        key_pw: Password,
        hash_algorithm: HashAlgorithm,
    ) -> &mut Self {
        self.sign_with_subpackets(key, key_pw, hash_algorithm, SubpacketConfig::Default)
    }

    /// Adds a one-pass signature by `key` with `subpackets`.
    pub fn sign_with_subpackets(
        &mut self,
        key: &'a dyn SigningKey,
        key_pw: Password,
        hash_algorithm: HashAlgorithm,
        subpackets: SubpacketConfig,
    ) -> &mut Self {
        self.signing.push(SigningConfig {
            key,
            key_pw,
            hash_algorithm,
            subpackets,
        });
        self
    }

    /// Writes the message to `out`.
    ///
    /// # Errors
    ///
    /// If reading, signing, encrypting or writing fails.
    pub fn to_writer<RAND, W>(self, mut rng: RAND, out: W) -> Result<()>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
        W: Write,
    {
        let chunk = self.partial_chunk_size;
        let mode = self.data_mode;
        let (sign_typ, signing, compression, encryption) = (
            self.sign_typ,
            self.signing,
            self.compression,
            self.encryption,
        );
        let write = |source: Box<dyn Read + '_>, len: Option<u32>| -> Result<()> {
            let signed = Signed::new(&mut rng, sign_typ, mode, source, len, signing, chunk)?;
            match compression {
                None => encryption.encrypt(&mut rng, signed, chunk, None, out),
                Some(alg) => {
                    encryption.encrypt(&mut rng, compressed(alg, signed, chunk)?, chunk, None, out)
                }
            }
        };
        match self.source {
            Source::Bytes { bytes } => {
                let len = u32::try_from(bytes.len()).ok();
                write(Box::new(Cursor::new(bytes)), len)
            }
            Source::File(path) => {
                let file = std::fs::File::open(&path)?;
                let len = u32::try_from(file.metadata()?.len()).ok();
                write(Box::new(BufReader::new(file)), len)
            }
            Source::Reader { reader } => write(Box::new(reader), None),
        }
    }

    /// Writes the message armored to `out`.
    ///
    /// # Errors
    ///
    /// If reading, signing, encrypting or writing fails.
    pub fn to_armored_writer<RAND, W>(
        self,
        rng: RAND,
        opts: ArmorOptions<'_>,
        mut out: W,
    ) -> Result<()>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
        W: Write,
    {
        let typ = BlockType::Message;
        armor::write_header(&mut out, typ, opts.headers)?;
        let mut crc =
            (opts.include_checksum && self.encryption.permits_checksum()).then(Crc24::default);
        {
            let mut lines = LineWriter::<_, 64>::new(out.by_ref(), LineBreak::Lf);
            let mut encoder = Encoder::new(&mut lines);
            match crc.as_mut() {
                Some(crc) => self.to_writer(rng, Tee(crc, &mut encoder))?,
                None => self.to_writer(rng, &mut encoder)?,
            }
            encoder.finish()?;
            lines.finish()?;
        }
        armor::write_footer(&mut out, typ, crc)?;
        Ok(out.flush()?)
    }

    /// Writes the message to the file at `out_path`.
    ///
    /// # Errors
    ///
    /// If writing or renaming the temporary file fails. An existing
    /// destination is replaced only after the entire message is written.
    pub fn to_file<RAND, P>(self, rng: RAND, out_path: P) -> Result<()>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
        P: AsRef<Path>,
    {
        write_file(out_path.as_ref(), |out| self.to_writer(rng, out))
    }

    /// Writes the message armored to the file at `out_path`.
    ///
    /// # Errors
    ///
    /// If writing or renaming the temporary file fails. An existing
    /// destination is replaced only after the entire message is written.
    pub fn to_armored_file<RAND, P>(
        self,
        rng: RAND,
        out_path: P,
        opts: ArmorOptions<'_>,
    ) -> Result<()>
    where
        RAND: rand_core::CryptoRng + rand_core::RngCore,
        P: AsRef<Path>,
    {
        write_file(out_path.as_ref(), |out| {
            self.to_armored_writer(rng, opts, out)
        })
    }

    /// The message.
    ///
    /// # Errors
    ///
    /// If generating it fails.
    pub fn to_vec<RAND: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        rng: RAND,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.to_writer(rng, &mut out)?;
        Ok(out)
    }

    /// The message armored.
    ///
    /// # Errors
    ///
    /// If generating it fails.
    pub fn to_armored_string<RAND: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        rng: RAND,
        opts: ArmorOptions<'_>,
    ) -> Result<String> {
        let mut out = Vec::new();
        self.to_armored_writer(rng, opts, &mut out)?;
        Ok(String::from_utf8(out).map_err(|e| e.utf8_error())?)
    }
}

fn write_file(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<std::fs::File>) -> Result<()>,
) -> Result<()> {
    struct Pending<'a>(Option<&'a Path>);

    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            if let Some(path) = self.0 {
                drop(std::fs::remove_file(path));
            }
        }
    }

    let parent = path
        .parent()
        .ok_or_else(|| format_err!("missing output file name"))?;
    std::fs::create_dir_all(parent)?;
    let mut nonce = [0; 16];
    glomar::rand::fill(&mut nonce).map_err(|_| format_err!("temporary file name"))?;
    let temp = parent.join(format!(".glomar-{}.tmp", crate::util::hex(&nonce)));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);

    let file = options.open(&temp)?;
    let mut pending = Pending(Some(&temp));
    let mut out = BufWriter::new(file);
    write(&mut out)?;
    out.flush()?;
    out.get_ref().sync_all()?;
    drop(out);
    std::fs::rename(&temp, path)?;
    pending.0 = None;
    Ok(())
}

/// Writes to both.
struct Tee<'a, A, B>(&'a mut A, &'a mut B);

impl<A: Write, B: Write> Write for Tee<'_, A, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.1.write(buf)?;
        self.0.write_all(buf.get(..n).unwrap_or_default())?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()?;
        self.1.flush()
    }
}

/// Frames a body as one packet: with a fixed length when it is known, in
/// partial chunks otherwise.
struct PacketFramer<R> {
    source: R,
    tag: Tag,
    /// The source's length, when known.
    remaining: Option<u64>,
    chunk_size: usize,
    started: bool,
    /// [`HEADER_ROOM`], then a chunk; what is left to read starts at `pos`.
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

/// Room for a packet header in front of a chunk: the tag and a five-octet
/// length.
const HEADER_ROOM: usize = 6;

impl<R: Read> PacketFramer<R> {
    /// `prefix` starts the body.
    fn new(tag: Tag, prefix: &[u8], source: R, len: Option<u32>, chunk_size: u32) -> Self {
        let out = [&[0; HEADER_ROOM], prefix].concat();
        // The length field includes the prefix. Fall back to partial lengths
        // when only the source fits in a u32.
        let prefix_len = u32::try_from(prefix.len()).unwrap_or(u32::MAX);
        Self {
            source,
            tag,
            remaining: len
                .filter(|n| n.checked_add(prefix_len).is_some())
                .map(u64::from),
            chunk_size: usize::try_from(chunk_size).unwrap_or(usize::MAX),
            started: false,
            pos: out.len(),
            out,
            done: false,
        }
    }

    fn into_inner(self) -> R {
        self.source
    }

    /// The next framed output.
    fn next(&mut self) -> io::Result<()> {
        if self.started {
            self.out.truncate(HEADER_ROOM);
        }
        let len = self.out.len().saturating_sub(HEADER_ROOM);
        let length = if let Some(remaining) = self.remaining {
            let len = u64::try_from(len)
                .unwrap_or(u64::MAX)
                .saturating_add(remaining);
            PacketLength::Fixed(u32::try_from(len).map_err(io::Error::other)?)
        } else {
            let room = self.chunk_size.saturating_sub(len);
            self.source
                .by_ref()
                .take(u64::try_from(room).unwrap_or(u64::MAX))
                .read_to_end(&mut self.out)?;
            let len = self.out.len().saturating_sub(HEADER_ROOM);
            let octets = u32::try_from(len).map_err(io::Error::other)?;
            self.done = len < self.chunk_size;
            if self.done {
                PacketLength::Fixed(octets)
            } else {
                PacketLength::Partial(octets)
            }
        };
        let mut bytes = [0; HEADER_ROOM];
        let mut unused = bytes.as_mut_slice();
        if self.started {
            length.to_writer_new(&mut unused)
        } else {
            PacketHeader::from_parts(PacketHeaderVersion::New, self.tag, length)
                .and_then(|h| h.to_writer(&mut unused))
        }
        .map_err(io::Error::other)?;
        self.started = true;
        self.pos = unused.len();
        let written = HEADER_ROOM.saturating_sub(self.pos);
        self.out
            .get_mut(self.pos..HEADER_ROOM)
            .unwrap_or_default()
            .copy_from_slice(bytes.get(..written).unwrap_or_default());
        Ok(())
    }

    /// Writes the whole packet, a chunk at a time.
    fn write_to(mut self, out: &mut impl Write) -> io::Result<()> {
        while !self.done && self.remaining.is_none() {
            self.next()?;
            out.write_all(self.out.get(self.pos..).unwrap_or_default())?;
            self.pos = self.out.len();
        }
        io::copy(&mut self, out)?;
        Ok(())
    }
}

#[test]
fn fixed_length_includes_the_prefix() {
    let frame = |len| PacketFramer::new(Tag::LiteralData, &[0; 6], io::empty(), Some(len), 512);
    assert!(frame(u32::MAX - 6).remaining.is_some());
    assert!(frame(u32::MAX - 5).remaining.is_none());
}

impl<R: Read> Read for PacketFramer<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            if self.started
                && let Some(remaining) = self.remaining
            {
                let limit = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .max(1)
                    .min(buf.len());
                let n = self.source.read(buf.get_mut(..limit).unwrap_or_default())?;
                if (n == 0) != (remaining == 0) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "input length changed while reading",
                    ));
                }
                self.remaining =
                    Some(remaining.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX)));
                self.done = n == 0;
                return Ok(n);
            }
            self.next()?;
        }
        let available = self.out.get(self.pos..).unwrap_or_default();
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        self.pos = self.pos.saturating_add(n);
        Ok(n)
    }
}

/// Hashes what it reads; for UTF-8 data, checks it is UTF-8 with CR LF line
/// endings.
struct Hashing<R> {
    source: R,
    hashers: Vec<SignatureHasher>,
    utf8: Option<Utf8Check>,
}

#[derive(Default)]
struct Utf8Check {
    partial: Vec<u8>,
    last_was_cr: bool,
}

impl Utf8Check {
    fn check(&mut self, mut data: &[u8]) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 data");
        let mut last_was_cr = self.last_was_cr;
        for line in data.split_inclusive(|&b| b == b'\n') {
            let content = line.strip_suffix(b"\n");
            if content.is_some_and(|c| c.last().map_or(!last_was_cr, |&b| b != b'\r')) {
                return Err(io::Error::other(
                    "Illegal line ending (LF without preceding CR)",
                ));
            }
            last_was_cr = line.ends_with(b"\r");
        }
        self.last_was_cr = last_was_cr;
        // A character split between reads.
        while !self.partial.is_empty() {
            let Some((&b, rest)) = data.split_first() else {
                return Ok(());
            };
            data = rest;
            self.partial.push(b);
            match std::str::from_utf8(&self.partial) {
                Ok(_) => self.partial.clear(),
                Err(e) if e.error_len().is_none() => {}
                Err(_) => return Err(invalid()),
            }
        }
        match std::str::from_utf8(data) {
            Ok(_) => Ok(()),
            Err(e) if e.error_len().is_none() => {
                let tail = data.get(e.valid_up_to()..).unwrap_or_default();
                self.partial.extend_from_slice(tail);
                Ok(())
            }
            Err(_) => Err(invalid()),
        }
    }

    fn finish(&self) -> io::Result<()> {
        if self.partial.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid UTF-8 data",
            ))
        }
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.source.read(buf)?;
        let data = buf.get(..n).unwrap_or_default();
        if let Some(check) = &mut self.utf8 {
            if n == 0 {
                check.finish()?;
            } else {
                check.check(data)?;
            }
        }
        for hasher in &mut self.hashers {
            hasher.update(data);
        }
        Ok(n)
    }
}

/// One-pass signatures, the literal data packet, then the signatures.
struct Signed<'a, R> {
    pre: Cursor<Vec<u8>>,
    header: LiteralDataHeader,
    body: Option<PacketFramer<Hashing<R>>>,
    signers: Vec<SigningConfig<'a>>,
    post: Cursor<Vec<u8>>,
}

impl<'a, R: Read> Signed<'a, R> {
    fn new<RAND: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: RAND,
        typ: SignatureType,
        mode: DataMode,
        source: R,
        len: Option<u32>,
        signers: Vec<SigningConfig<'a>>,
        chunk_size: u32,
    ) -> Result<Self> {
        let mut pre = Vec::new();
        let mut hashers = Vec::with_capacity(signers.len());
        let last = signers.len().saturating_sub(1);
        for (i, signer) in signers.iter().enumerate() {
            let config = document_config(
                &mut rng,
                typ,
                signer.key,
                signer.hash_algorithm,
                &signer.subpackets,
            )?;
            let (alg, hash) = (signer.key.algorithm(), signer.hash_algorithm);
            let mut ops = match (
                signer.key.version(),
                &config.version_specific,
                signer.key.fingerprint(),
            ) {
                // LibrePGP defines no v5 one-pass packet; GnuPG writes v3.
                (KeyVersion::V4 | KeyVersion::V5, _, _) => {
                    OnePassSignature::v3(typ, hash, alg, signer.key.legacy_key_id())
                }
                (KeyVersion::V6, SignatureVersionSpecific::V6 { salt }, Fingerprint::V6(fp)) => {
                    OnePassSignature::v6(typ, hash, alg, salt.clone(), fp)
                }
                (v, ..) => bail!("unsupported key version {v:?}"),
            };
            if i != last {
                ops.set_is_nested();
            }
            ops.to_writer_with_header(&mut pre)?;
            hashers.push(config.into_hasher()?);
        }
        let header = LiteralDataHeader::new(mode);
        let utf8 = (mode == DataMode::Utf8).then(Utf8Check::default);
        let body = PacketFramer::new(
            Tag::LiteralData,
            &header.to_bytes()?,
            Hashing {
                source,
                hashers,
                utf8,
            },
            len,
            chunk_size,
        );
        Ok(Self {
            pre: Cursor::new(pre),
            header,
            body: Some(body),
            signers,
            post: Cursor::new(Vec::new()),
        })
    }
}

impl<R: Read> Read for Signed<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.pre.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        if let Some(body) = &mut self.body {
            let n = body.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let hashers = self
                .body
                .take()
                .map(|b| b.into_inner().hashers)
                .unwrap_or_default();
            let mut post = Vec::new();
            // The signatures bracket the one-pass signatures: last first.
            for (hasher, signer) in hashers.into_iter().zip(&self.signers).rev() {
                hasher
                    .sign_document(signer.key, &signer.key_pw, V5Literal::Header(&self.header))
                    .and_then(|sig| sig.to_writer_with_header(&mut post))
                    .map_err(io::Error::other)?;
            }
            self.post = Cursor::new(post);
        }
        self.post.read(buf)
    }
}

/// The Compressed Data packet of `source`.
fn compressed<'r, R: Read + 'r>(
    alg: CompressionAlgorithm,
    source: R,
    chunk_size: u32,
) -> Result<Box<dyn Read + 'r>> {
    let format = Format::of(alg)
        .ok_or_else(|| unsupported_err!("CompressionAlgorithm {alg:?} is unsupported"))?;
    Ok(Box::new(PacketFramer::new(
        Tag::CompressedData,
        &[u8::from(alg)],
        Deflater::new(source, format),
        None,
        chunk_size,
    )))
}

fn write_esks(
    out: &mut impl Write,
    sym: Vec<SymKeyEncryptedSessionKey>,
    public: Vec<PublicKeyEncryptedSessionKey>,
) -> Result<()> {
    sym.into_iter()
        .map(Esk::from)
        .chain(public.into_iter().map(Esk::from))
        .try_for_each(|esk| esk.to_writer(out))
}

impl Encryption for NoEncryption {
    fn encrypt<R, READ, W>(
        self,
        _rng: R,
        mut generator: READ,
        _chunk: u32,
        _len: Option<u32>,
        mut out: W,
    ) -> Result<()>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        READ: Read,
        W: Write,
    {
        io::copy(&mut generator, &mut out)?;
        Ok(())
    }

    fn is_plaintext(&self) -> bool {
        true
    }
}

impl Encryption for EncryptionSeipdV1 {
    fn encrypt<R, READ, W>(
        self,
        rng: R,
        generator: READ,
        chunk: u32,
        _len: Option<u32>,
        mut out: W,
    ) -> Result<()>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        READ: Read,
        W: Write,
    {
        self.sym_alg.check_encryption()?;
        write_esks(&mut out, self.sym_esks, self.pub_esks)?;
        let encrypted = self
            .sym_alg
            .stream_encryptor(rng, self.session_key.as_ref(), generator)?;
        let prefix = SymEncryptedProtectedDataConfig::V1.to_bytes()?;
        let tag = Tag::SymEncryptedProtectedData;
        Ok(PacketFramer::new(tag, &prefix, encrypted, None, chunk).write_to(&mut out)?)
    }

    fn is_plaintext(&self) -> bool {
        false
    }
}

impl Encryption for EncryptionSeipdV2 {
    fn permits_checksum(&self) -> bool {
        false
    }

    fn encrypt<R, READ, W>(
        self,
        rng: R,
        generator: READ,
        chunk: u32,
        _len: Option<u32>,
        mut out: W,
    ) -> Result<()>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        READ: Read,
        W: Write,
    {
        let Self {
            session_key,
            sym_esks,
            pub_esks,
            sym_alg,
            aead,
            chunk_size,
            salt,
            padding,
        } = self;
        ensure!(
            session_key.len() == sym_alg.key_size(),
            "Unexpected session key length for {sym_alg:?}"
        );
        write_esks(&mut out, sym_esks, pub_esks)?;
        let config = SymEncryptedProtectedDataConfig::V2 {
            sym_alg,
            aead,
            chunk_size,
            salt,
        };
        let mut trailer = Vec::new();
        if padding > 0 {
            Padding::new(rng, PacketHeaderVersion::New, padding)?
                .to_writer_with_header(&mut trailer)?;
        }
        let encrypted = StreamEncryptor::new(
            sym_alg,
            aead,
            chunk_size,
            session_key.as_ref(),
            salt,
            generator.chain(Cursor::new(trailer)),
        )?;
        let (tag, prefix) = (Tag::SymEncryptedProtectedData, config.to_bytes()?);
        Ok(PacketFramer::new(tag, &prefix, encrypted, None, chunk).write_to(&mut out)?)
    }

    fn is_plaintext(&self) -> bool {
        false
    }
}

impl Encryption for EncryptionGnupgOcb {
    fn encrypt<R, READ, W>(
        self,
        _rng: R,
        generator: READ,
        chunk: u32,
        _len: Option<u32>,
        mut out: W,
    ) -> Result<()>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        READ: Read,
        W: Write,
    {
        let (sym_alg, chunk_size) = (self.sym_alg, self.chunk_size);
        let session_key = self.session_key.as_ref();
        let encrypted =
            StreamEncryptor::new_gnupg(sym_alg, chunk_size, session_key, &self.iv, generator)?;
        write_esks(&mut out, self.sym_esks, self.pub_esks)?;
        let prefix = GnupgAeadDataConfig {
            sym_alg,
            aead: AeadAlgorithm::Ocb,
            chunk_size,
            iv: self.iv.to_vec().into(),
        }
        .to_bytes()?;
        let tag = Tag::GnupgAeadData;
        Ok(PacketFramer::new(tag, &prefix, encrypted, None, chunk).write_to(&mut out)?)
    }

    fn is_plaintext(&self) -> bool {
        false
    }
}
