//! AEAD modes (RFC 9580 §9.6) and the chunked encryption of SEIPDv2
//! (§5.13.2) and LibrePGP's OCB Encrypted Data packet.

use std::fmt;
use std::io::{self, BufRead, Read};

use bytes::BytesMut;
use glomar::aead::{self as gaead, Aad, LessSafeKey, Nonce, UnboundKey};
use glomar::zeroize::{Zeroize as _, Zeroizing};

use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::util::{code_enum, extend_wiped};

code_enum! {
    /// An AEAD mode.
    #[non_exhaustive]
    pub enum AeadAlgorithm {
        /// None: 0.
        None = 0,
        /// EAX.
        Eax = 1,
        /// OCB (RFC 7253).
        Ocb = 2,
        /// GCM (SP 800-38D).
        Gcm = 3,
        /// Private code point 100.
        Private100 = 100,
        /// Private code point 101.
        Private101 = 101,
        /// Private code point 102.
        Private102 = 102,
        /// Private code point 103.
        Private103 = 103,
        /// Private code point 104.
        Private104 = 104,
        /// Private code point 105.
        Private105 = 105,
        /// Private code point 106.
        Private106 = 106,
        /// Private code point 107.
        Private107 = 107,
        /// Private code point 108.
        Private108 = 108,
        /// Private code point 109.
        Private109 = 109,
        /// Private code point 110.
        Private110 = 110,
        ;
        /// Any other mode.
        Other(u8),
    }
}

/// Why an AEAD operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Decryption failed: the ciphertext was not authentic.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Decrypt { alg: AeadAlgorithm },
    /// Encryption failed.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    Encrypt { alg: AeadAlgorithm },
    /// A session key of the wrong length.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    InvalidSessionKey {
        alg: SymmetricKeyAlgorithm,
        session_key_size: usize,
    },
    /// The mode or cipher is not supported.
    #[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
    UnsupporedAlgorithm { alg: AeadAlgorithm },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decrypt { alg } => write!(f, "{alg:?} decryption failed"),
            Self::Encrypt { alg } => write!(f, "{alg:?} encryption failed"),
            Self::InvalidSessionKey {
                alg,
                session_key_size,
            } => {
                write!(f, "a {session_key_size}-byte session key for {alg:?}")
            }
            Self::UnsupporedAlgorithm { alg } => write!(f, "unsupported AEAD algorithm {alg:?}"),
        }
    }
}

impl std::error::Error for Error {}

impl AeadAlgorithm {
    /// The nonce length.
    #[must_use]
    pub const fn nonce_size(&self) -> usize {
        match self {
            Self::Eax => 16,
            Self::Ocb => 15,
            Self::Gcm => 12,
            _ => 0,
        }
    }

    /// The IV length: the nonce length.
    #[must_use]
    pub const fn iv_size(&self) -> usize {
        self.nonce_size()
    }

    /// The tag length.
    #[must_use]
    pub const fn tag_size(&self) -> Option<usize> {
        match self {
            Self::Eax | Self::Ocb | Self::Gcm => Some(16),
            _ => None,
        }
    }

    fn glomar(self, sym: SymmetricKeyAlgorithm) -> Result<&'static gaead::Algorithm, Error> {
        use SymmetricKeyAlgorithm::{
            AES128, AES192, AES256, Camellia128, Camellia192, Camellia256, Twofish,
        };
        Ok(match (self, sym) {
            (Self::Ocb, AES128) => &gaead::AES_128_OCB,
            (Self::Ocb, AES192) => &gaead::AES_192_OCB,
            (Self::Ocb, AES256) => &gaead::AES_256_OCB,
            (Self::Ocb, Camellia128) => &gaead::CAMELLIA_128_OCB,
            (Self::Ocb, Camellia192) => &gaead::CAMELLIA_192_OCB,
            (Self::Ocb, Camellia256) => &gaead::CAMELLIA_256_OCB,
            (Self::Ocb, Twofish) => &gaead::TWOFISH_256_OCB,
            (Self::Eax, AES128) => &gaead::AES_128_EAX,
            (Self::Eax, AES192) => &gaead::AES_192_EAX,
            (Self::Eax, AES256) => &gaead::AES_256_EAX,
            (Self::Eax, Camellia128) => &gaead::CAMELLIA_128_EAX,
            (Self::Eax, Camellia192) => &gaead::CAMELLIA_192_EAX,
            (Self::Eax, Camellia256) => &gaead::CAMELLIA_256_EAX,
            (Self::Eax, Twofish) => &gaead::TWOFISH_256_EAX,
            (Self::Gcm, AES128) => &gaead::AES_128_GCM,
            (Self::Gcm, AES192) => &gaead::AES_192_GCM,
            (Self::Gcm, AES256) => &gaead::AES_256_GCM,
            (Self::Gcm, Camellia128) => &gaead::CAMELLIA_128_GCM,
            (Self::Gcm, Camellia192) => &gaead::CAMELLIA_192_GCM,
            (Self::Gcm, Camellia256) => &gaead::CAMELLIA_256_GCM,
            (Self::Gcm, Twofish) => &gaead::TWOFISH_256_GCM,
            _ => return Err(Error::UnsupporedAlgorithm { alg: self }),
        })
    }

    pub(crate) fn key(self, sym: SymmetricKeyAlgorithm, key: &[u8]) -> Result<LessSafeKey, Error> {
        let alg = self.glomar(sym)?;
        if key.len() != sym.key_size() {
            return Err(Error::InvalidSessionKey {
                alg: sym,
                session_key_size: key.len(),
            });
        }
        UnboundKey::new(alg, key)
            .map(LessSafeKey::new)
            .map_err(|_| Error::InvalidSessionKey {
                alg: sym,
                session_key_size: key.len(),
            })
    }

    /// Encrypts `buffer` in place and appends the tag.
    ///
    /// # Errors
    ///
    /// For an unsupported mode, a key or nonce of the wrong length.
    pub fn encrypt_in_place(
        &self,
        sym: &SymmetricKeyAlgorithm,
        key: &[u8],
        nonce: &[u8],
        associated_data: &[u8],
        buffer: &mut BytesMut,
    ) -> Result<(), Error> {
        let key = self.key(*sym, key)?;
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Encrypt { alg: *self })?;
        // Sized up front so neither plaintext copy is left behind by a
        // reallocation.
        let tag_len = self.tag_size().unwrap_or(16);
        let mut data = Zeroizing::new(Vec::with_capacity(buffer.len().saturating_add(tag_len)));
        data.extend_from_slice(buffer);
        buffer.as_mut().zeroize();
        key.seal_in_place_append_tag(nonce, Aad::from(associated_data), &mut *data)
            .map_err(|_| Error::Encrypt { alg: *self })?;
        buffer.clear();
        buffer.extend_from_slice(&data);
        Ok(())
    }

    /// Decrypts `buffer`, ciphertext and tag, in place.
    ///
    /// # Errors
    ///
    /// For an unsupported mode, a key or nonce of the wrong length, or a
    /// ciphertext that is not authentic.
    pub fn decrypt_in_place(
        &self,
        sym: &SymmetricKeyAlgorithm,
        key: &[u8],
        nonce: &[u8],
        associated_data: &[u8],
        buffer: &mut BytesMut,
    ) -> Result<(), Error> {
        let key = self.key(*sym, key)?;
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Decrypt { alg: *self })?;
        let len = key
            .open_in_place(nonce, Aad::from(associated_data), buffer)
            .map_err(|_| Error::Decrypt { alg: *self })?
            .len();
        buffer.truncate(len);
        Ok(())
    }
}

/// The chunk size of chunked AEAD: `1 << (c + 6)` octets for the octet
/// `c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[allow(missing_docs, reason = "rPGP's fields, named as in the RFCs")]
pub enum ChunkSize {
    C64B,
    C128B,
    C256B,
    C512B,
    C1KiB,
    C2KiB,
    #[default]
    C4KiB,
    C8KiB,
    C16KiB,
    C32KiB,
    C64KiB,
    C128KiB,
    C256KiB,
    C512KiB,
    C1MiB,
    C2MiB,
    C4MiB,
}

const CHUNK_SIZES: [ChunkSize; 17] = [
    ChunkSize::C64B,
    ChunkSize::C128B,
    ChunkSize::C256B,
    ChunkSize::C512B,
    ChunkSize::C1KiB,
    ChunkSize::C2KiB,
    ChunkSize::C4KiB,
    ChunkSize::C8KiB,
    ChunkSize::C16KiB,
    ChunkSize::C32KiB,
    ChunkSize::C64KiB,
    ChunkSize::C128KiB,
    ChunkSize::C256KiB,
    ChunkSize::C512KiB,
    ChunkSize::C1MiB,
    ChunkSize::C2MiB,
    ChunkSize::C4MiB,
];

impl TryFrom<u8> for ChunkSize {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, u8> {
        CHUNK_SIZES.get(usize::from(value)).copied().ok_or(value)
    }
}

impl From<ChunkSize> for u8 {
    fn from(c: ChunkSize) -> Self {
        let index = CHUNK_SIZES.iter().position(|&x| x == c).unwrap_or(0);
        Self::try_from(index).unwrap_or(0)
    }
}

impl ChunkSize {
    /// The chunk size in octets.
    #[must_use]
    pub const fn as_byte_size(self) -> u32 {
        let exponent = match self {
            Self::C64B => 6,
            Self::C128B => 7,
            Self::C256B => 8,
            Self::C512B => 9,
            Self::C1KiB => 10,
            Self::C2KiB => 11,
            Self::C4KiB => 12,
            Self::C8KiB => 13,
            Self::C16KiB => 14,
            Self::C32KiB => 15,
            Self::C64KiB => 16,
            Self::C128KiB => 17,
            Self::C256KiB => 18,
            Self::C512KiB => 19,
            Self::C1MiB => 20,
            Self::C2MiB => 21,
            Self::C4MiB => 22,
        };
        1u32.wrapping_shl(exponent)
    }
}

/// The two chunked-AEAD constructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flavor {
    /// RFC 9580's SEIPDv2: an HKDF-derived key, `IV || index` nonces.
    Rfc9580,
    /// LibrePGP's OCB Encrypted Data: the session key, `IV ^ index` nonces
    /// and the index in the associated data.
    Gnupg,
}

/// The state of a chunked AEAD encryption or decryption.
struct Chunks {
    key: LessSafeKey,
    alg: AeadAlgorithm,
    flavor: Flavor,
    /// The nonce of chunk 0; RFC 9580's ends in zeros, for the index.
    iv: Vec<u8>,
    header: [u8; 5],
    chunk_size: usize,
    index: u64,
    total: u64,
}

impl Chunks {
    fn new_rfc9580(
        sym: SymmetricKeyAlgorithm,
        alg: AeadAlgorithm,
        chunk_size: ChunkSize,
        salt: &[u8; 32],
        session_key: &[u8],
    ) -> Result<Self, Error> {
        let header = [0xd2, 2, sym.into(), alg.into(), chunk_size.into()];
        let mut okm = Zeroizing::new(vec![
            0;
            sym.key_size()
                .saturating_add(alg.nonce_size())
                .saturating_sub(8)
        ]);
        hkdf_sha256(session_key, salt, &header, &mut okm).map_err(|_| {
            Error::InvalidSessionKey {
                alg: sym,
                session_key_size: session_key.len(),
            }
        })?;
        // An unknown AEAD's nonce size is 0, leaving `okm` short of a key.
        let (key, iv) = okm
            .split_at_checked(sym.key_size())
            .ok_or(Error::Decrypt { alg })?;
        Ok(Self {
            key: alg.key(sym, key)?,
            alg,
            flavor: Flavor::Rfc9580,
            iv: [iv, &[0; 8]].concat(),
            header,
            chunk_size: usize::try_from(chunk_size.as_byte_size()).unwrap_or(usize::MAX),
            index: 0,
            total: 0,
        })
    }

    fn new_gnupg(
        sym: SymmetricKeyAlgorithm,
        alg: AeadAlgorithm,
        chunk_size: ChunkSize,
        iv: &[u8],
        session_key: &[u8],
    ) -> Result<Self, Error> {
        if iv.len() != alg.nonce_size() {
            return Err(Error::Decrypt { alg });
        }
        Ok(Self {
            key: alg.key(sym, session_key)?,
            alg,
            flavor: Flavor::Gnupg,
            iv: iv.to_vec(),
            header: [0xd4, 1, sym.into(), alg.into(), chunk_size.into()],
            chunk_size: usize::try_from(chunk_size.as_byte_size()).unwrap_or(usize::MAX),
            index: 0,
            total: 0,
        })
    }

    fn tag_len(&self) -> usize {
        self.alg.tag_size().unwrap_or(16)
    }

    fn nonce(&self) -> Result<Nonce, Error> {
        let mut nonce = [0; 16];
        let nonce = nonce.get_mut(..self.iv.len()).unwrap_or_default();
        nonce.copy_from_slice(&self.iv);
        let index = self.index.to_be_bytes();
        nonce
            .iter_mut()
            .rev()
            .zip(index.iter().rev())
            .for_each(|(n, i)| *n ^= i);
        Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Decrypt { alg: self.alg })
    }

    fn aad(&self, final_total: Option<u64>) -> Aad<Vec<u8>> {
        let mut aad = Vec::with_capacity(21);
        aad.extend_from_slice(&self.header);
        if self.flavor == Flavor::Gnupg {
            aad.extend_from_slice(&self.index.to_be_bytes());
        }
        if let Some(total) = final_total {
            aad.extend_from_slice(&total.to_be_bytes());
        }
        Aad::from(aad)
    }

    /// Counts a chunk of `len` octets of plaintext.
    fn advance(&mut self, len: usize) -> Option<()> {
        self.index = self.index.checked_add(1)?;
        self.total = self
            .total
            .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        Some(())
    }

    fn seal_chunk(&mut self, chunk: &mut [u8]) -> Result<gaead::Tag, Error> {
        let alg = self.alg;
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce()?, self.aad(None), chunk)
            .map_err(|_| Error::Encrypt { alg })?;
        self.advance(chunk.len()).ok_or(Error::Encrypt { alg })?;
        Ok(tag)
    }

    fn seal_final(&self) -> Result<gaead::Tag, Error> {
        self.key
            .seal_in_place_separate_tag(self.nonce()?, self.aad(Some(self.total)), &mut [])
            .map_err(|_| Error::Encrypt { alg: self.alg })
    }

    /// Opens a chunk, ciphertext and tag, in place; returns the plaintext's
    /// length.
    fn open_chunk(&mut self, chunk: &mut [u8]) -> Result<usize, Error> {
        let alg = self.alg;
        let len = self
            .key
            .open_in_place(self.nonce()?, self.aad(None), chunk)
            .map_err(|_| Error::Decrypt { alg })?
            .len();
        self.advance(len).ok_or(Error::Decrypt { alg })?;
        Ok(len)
    }

    fn open_final(&self, tag: &mut [u8]) -> Result<(), Error> {
        self.key
            .open_in_place(self.nonce()?, self.aad(Some(self.total)), tag)
            .map(|_| ())
            .map_err(|_| Error::Decrypt { alg: self.alg })
    }
}

pub(crate) fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), glomar::error::Unspecified> {
    struct Len(usize);
    impl glomar::hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let prk = glomar::hkdf::Salt::new(glomar::hkdf::HKDF_SHA256, salt).extract(ikm);
    prk.expand(&[info], Len(out.len()))?.fill(out)
}

/// The state of a chunked AEAD decryption, apart from its source.
pub(crate) struct AeadDecryption {
    chunks: Chunks,
    /// Opened chunks up to `end`, then ciphertext, which is opened in place.
    buffer: Zeroizing<Vec<u8>>,
    pos: usize,
    end: usize,
    done: bool,
    /// Something was not authentic: every later read fails too.
    failed: bool,
}

impl AeadDecryption {
    pub(crate) fn rfc9580(
        sym: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        salt: &[u8; 32],
        session_key: &[u8],
    ) -> Result<Self, Error> {
        Ok(Self::with(Chunks::new_rfc9580(
            sym,
            aead,
            chunk_size,
            salt,
            session_key,
        )?))
    }

    pub(crate) fn gnupg(
        sym: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        iv: &[u8],
        session_key: &[u8],
    ) -> Result<Self, Error> {
        Ok(Self::with(Chunks::new_gnupg(
            sym,
            aead,
            chunk_size,
            iv,
            session_key,
        )?))
    }

    const fn with(chunks: Chunks) -> Self {
        Self {
            chunks,
            buffer: Zeroizing::new(Vec::new()),
            pos: 0,
            end: 0,
            done: false,
            failed: false,
        }
    }

    pub(crate) fn decrypt_last(&mut self, source: &mut impl BufRead) -> io::Result<()> {
        while !self.done {
            self.next_chunk(source)?;
        }
        Ok(())
    }

    /// Decrypts the next chunk after the plaintext held, and the final tag
    /// at the end of input.
    fn next_chunk(&mut self, source: &mut impl BufRead) -> io::Result<()> {
        let alg = self.chunks.alg;
        if self.failed {
            return Err(io::Error::other(Error::Decrypt { alg }));
        }
        let tag = self.chunks.tag_len();
        // A full chunk is safe to open once one more tag's worth follows it:
        // the final tag, or the start of the next chunk.
        let sealed = self
            .end
            .saturating_add(self.chunks.chunk_size)
            .saturating_add(tag);
        let want = sealed.saturating_add(tag);
        while self.buffer.len() < want {
            let input = source.fill_buf()?;
            if input.is_empty() {
                break;
            }
            let n = input.len().min(want.saturating_sub(self.buffer.len()));
            extend_wiped(&mut self.buffer, input.get(..n).unwrap_or_default());
            source.consume(n);
        }
        let last = self.buffer.len() < want;
        let sealed = if last {
            self.buffer.len().saturating_sub(tag)
        } else {
            sealed
        };
        let opened = self.open(sealed, last);
        self.failed = opened.is_err();
        self.end = opened.map_err(io::Error::other)?;
        self.done = last;
        Ok(())
    }

    /// Opens the chunk between `end` and `sealed` and, when it is the last,
    /// the final tag after it; returns where the plaintext now ends.
    fn open(&mut self, sealed: usize, last: bool) -> Result<usize, Error> {
        let alg = self.chunks.alg;
        let (held, final_tag) = self
            .buffer
            .split_at_mut_checked(sealed)
            .ok_or(Error::Decrypt { alg })?;
        let chunk = held.get_mut(self.end..).ok_or(Error::Decrypt { alg })?;
        let len = if last && chunk.is_empty() {
            0
        } else {
            self.chunks.open_chunk(chunk)?
        };
        let end = self.end.saturating_add(len);
        if last {
            self.chunks.open_final(final_tag)?;
            self.buffer.truncate(end);
        } else {
            self.buffer.drain(end..sealed);
        }
        Ok(end)
    }

    pub(crate) fn fill_buf<'a>(&'a mut self, source: &mut impl BufRead) -> io::Result<&'a [u8]> {
        while self.pos >= self.end && !self.done {
            self.buffer.drain(..self.end);
            (self.pos, self.end) = (0, 0);
            self.next_chunk(source)?;
        }
        Ok(self.buffer.get(self.pos..self.end).unwrap_or_default())
    }

    pub(crate) fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.end);
    }

    pub(crate) const fn is_done(&self) -> bool {
        self.done && self.pos >= self.end
    }
}

/// A reader of the plaintext of a chunked AEAD body.
pub struct StreamDecryptor<R: BufRead> {
    source: R,
    state: AeadDecryption,
}

impl<R: BufRead> fmt::Debug for StreamDecryptor<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamDecryptor")
            .field("chunk", &self.state.chunks.index)
            .field("done", &self.state.done)
            .finish_non_exhaustive()
    }
}

impl<R: BufRead> StreamDecryptor<R> {
    /// Decrypts a SEIPDv2 body.
    ///
    /// # Errors
    ///
    /// For an unsupported mode or a session key of the wrong length.
    pub fn new_rfc9580(
        sym: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        salt: &[u8; 32],
        session_key: &[u8],
        source: R,
    ) -> Result<Self, Error> {
        Ok(Self {
            source,
            state: AeadDecryption::rfc9580(sym, aead, chunk_size, salt, session_key)?,
        })
    }

    /// Decrypts the body of LibrePGP's OCB Encrypted Data packet.
    ///
    /// # Errors
    ///
    /// For an unsupported mode, an IV or session key of the wrong length.
    pub fn new_gnupg(
        sym: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        iv: &[u8],
        session_key: &[u8],
        source: R,
    ) -> Result<Self, Error> {
        Ok(Self {
            source,
            state: AeadDecryption::gnupg(sym, aead, chunk_size, iv, session_key)?,
        })
    }

    /// The ciphertext source.
    pub const fn get_ref(&self) -> &R {
        &self.source
    }

    /// The ciphertext source.
    pub const fn get_mut(&mut self) -> &mut R {
        &mut self.source
    }

    /// The ciphertext source.
    pub fn into_inner(self) -> R {
        self.source
    }

    /// Decrypts the rest of the input, checking the final tag; the
    /// plaintext stays readable.
    ///
    /// # Errors
    ///
    /// If a chunk or the final tag is not authentic.
    pub fn decrypt_last(&mut self) -> io::Result<()> {
        self.state.decrypt_last(&mut self.source)
    }
}

impl<R: BufRead> Read for StreamDecryptor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        crate::util::read_buffered(self, buf)
    }
}

impl<R: BufRead> BufRead for StreamDecryptor<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.state.fill_buf(&mut self.source)
    }

    fn consume(&mut self, amt: usize) {
        self.state.consume(amt);
    }
}

/// A reader of the chunked AEAD body (after its header) for a plaintext
/// source.
pub struct StreamEncryptor<R> {
    source: R,
    chunks: Chunks,
    /// The chunk, sealed in place, then its tag and the final one.
    buffer: Zeroizing<Vec<u8>>,
    pos: usize,
    end: usize,
    done: bool,
}

impl<R> fmt::Debug for StreamEncryptor<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamEncryptor")
            .field("chunk", &self.chunks.index)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: Read> StreamEncryptor<R> {
    pub(crate) fn new(
        sym: SymmetricKeyAlgorithm,
        aead: AeadAlgorithm,
        chunk_size: ChunkSize,
        session_key: &[u8],
        salt: [u8; 32],
        source: R,
    ) -> Result<Self, Error> {
        let chunks = Chunks::new_rfc9580(sym, aead, chunk_size, &salt, session_key)?;
        Ok(Self::with(chunks, source))
    }

    /// For LibrePGP's OCB Encrypted Data packet.
    pub(crate) fn new_gnupg(
        sym: SymmetricKeyAlgorithm,
        chunk_size: ChunkSize,
        session_key: &[u8],
        iv: &[u8],
        source: R,
    ) -> Result<Self, Error> {
        let chunks = Chunks::new_gnupg(sym, AeadAlgorithm::Ocb, chunk_size, iv, session_key)?;
        Ok(Self::with(chunks, source))
    }

    const fn with(chunks: Chunks, source: R) -> Self {
        Self {
            source,
            chunks,
            buffer: Zeroizing::new(Vec::new()),
            pos: 0,
            end: 0,
            done: false,
        }
    }

    /// Reads a chunk of plaintext to the start of the buffer, leaving room
    /// for two tags; returns its length. The buffer grows with what the
    /// source has, so a large chunk size costs a short message nothing.
    fn read_chunk(&mut self) -> io::Result<usize> {
        const FIRST_READ: usize = 8 << 10;
        let tags = self.chunks.tag_len().saturating_mul(2);
        let mut filled = 0usize;
        while filled < self.chunks.chunk_size {
            let room = self.buffer.len().saturating_sub(tags);
            if filled >= room {
                let room = room
                    .saturating_mul(2)
                    .max(FIRST_READ)
                    .min(self.chunks.chunk_size);
                let mut grown = Zeroizing::new(vec![0; room.saturating_add(tags)]);
                if let (Some(to), Some(from)) = (grown.get_mut(..filled), self.buffer.get(..filled))
                {
                    to.copy_from_slice(from);
                }
                self.buffer = grown;
                continue;
            }
            let free = self.buffer.get_mut(filled..room).unwrap_or_default();
            match self.source.read(free) {
                Ok(0) => break,
                Ok(n) => filled = filled.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(filled)
    }

    fn append(&mut self, tag: &gaead::Tag) {
        let end = self.end.saturating_add(tag.as_ref().len());
        if let Some(room) = self.buffer.get_mut(self.end..end) {
            room.copy_from_slice(tag.as_ref());
            self.end = end;
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        (self.pos, self.end) = (0, 0);
        let len = self.read_chunk()?;
        if len > 0 || self.chunks.index == 0 {
            let chunk = self.buffer.get_mut(..len).unwrap_or_default();
            let tag = self.chunks.seal_chunk(chunk).map_err(io::Error::other)?;
            self.end = len;
            self.append(&tag);
        }
        if len < self.chunks.chunk_size {
            let tag = self.chunks.seal_final().map_err(io::Error::other)?;
            self.append(&tag);
            self.done = true;
        }
        Ok(())
    }
}

impl<R: Read> Read for StreamEncryptor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.end {
            if self.done {
                return Ok(0);
            }
            self.refill()?;
        }
        let available = self.buffer.get(self.pos..self.end).unwrap_or_default();
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        self.pos = self.pos.saturating_add(n);
        Ok(n)
    }
}
