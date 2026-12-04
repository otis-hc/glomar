//! Symmetric ciphers (RFC 9580 §9.3) and OpenPGP's CFB (§5.7, §5.13.1).

use std::io::{self, BufRead, Read};

use glomar::cipher::{
    self, DecryptionContext, EncryptingKey, EncryptionContext, StreamingDecryptingKey,
    StreamingEncryptingKey, UnboundCipherKey,
};
use glomar::constant_time::verify_slices_are_equal;
use glomar::digest::Sha1CheckedContext;
use glomar::zeroize::Zeroizing;

use crate::composed::RawSessionKey;
use crate::errors::{Error, Result};
use crate::types::Seipdv1ReadMode;
use crate::util::{code_enum, extend_wiped};

code_enum! {
    /// A symmetric cipher.
    #[non_exhaustive]
    #[derive(Default)]
    pub enum SymmetricKeyAlgorithm {
        /// Unencrypted.
        Plaintext = 0,
        /// IDEA. Legacy: CFB only, 64-bit block.
        IDEA = 1,
        /// Three-key Triple DES (3TDEA). Legacy: CFB only, 64-bit block.
        TripleDES = 2,
        /// CAST5 with a 128-bit key. Legacy: CFB only, 64-bit block.
        CAST5 = 3,
        /// Blowfish with a 128-bit key. Legacy: CFB only, 64-bit block.
        Blowfish = 4,
        /// AES-128.
        #[default]
        AES128 = 7,
        /// AES-192.
        AES192 = 8,
        /// AES-256.
        AES256 = 9,
        /// Twofish with a 256-bit key. CFB only: no AEAD.
        Twofish = 10,
        /// Camellia-128. CFB only: no AEAD.
        Camellia128 = 11,
        /// Camellia-192. CFB only: no AEAD.
        Camellia192 = 12,
        /// Camellia-256. CFB only: no AEAD.
        Camellia256 = 13,
        /// GnuPG's private code point 110.
        Private10 = 110,
        ;
        /// Any other cipher.
        Other(u8),
    }
}

/// The length of the SEIPDv1 Modification Detection Code packet: its
/// two-octet header and a SHA-1 digest (RFC 9580 §5.13.1).
const MDC_LEN: usize = 22;
const MDC_HEADER: [u8; 2] = [0xd3, 0x14];

impl zeroize::DefaultIsZeroes for SymmetricKeyAlgorithm {}

impl SymmetricKeyAlgorithm {
    /// The block size in octets, 0 for plaintext.
    #[must_use]
    pub const fn block_size(self) -> usize {
        match self {
            Self::AES128
            | Self::AES192
            | Self::AES256
            | Self::Twofish
            | Self::Camellia128
            | Self::Camellia192
            | Self::Camellia256 => 16,
            Self::IDEA | Self::TripleDES | Self::CAST5 | Self::Blowfish => 8,
            Self::Plaintext | Self::Private10 | Self::Other(_) => 0,
        }
    }

    /// The key size in octets, 0 for plaintext.
    #[must_use]
    pub const fn key_size(self) -> usize {
        match self {
            Self::AES128 | Self::IDEA | Self::CAST5 | Self::Blowfish | Self::Camellia128 => 16,
            Self::AES192 | Self::TripleDES | Self::Camellia192 => 24,
            Self::AES256 | Self::Twofish | Self::Camellia256 => 32,
            Self::Plaintext | Self::Private10 | Self::Other(_) => 0,
        }
    }

    /// glomar's cipher, for the supported ones.
    pub(crate) fn glomar(self) -> Result<&'static cipher::Algorithm> {
        match self {
            Self::AES128 => Ok(&cipher::AES_128),
            Self::AES192 => Ok(&cipher::AES_192),
            Self::AES256 => Ok(&cipher::AES_256),
            Self::Twofish => Ok(&cipher::TWOFISH_256),
            Self::Camellia128 => Ok(&cipher::CAMELLIA_128),
            Self::Camellia192 => Ok(&cipher::CAMELLIA_192),
            Self::Camellia256 => Ok(&cipher::CAMELLIA_256),
            Self::IDEA => Ok(&cipher::IDEA_128_FOR_LEGACY_USE_ONLY),
            Self::TripleDES => Ok(&cipher::DES_EDE3_FOR_LEGACY_USE_ONLY),
            Self::CAST5 => Ok(&cipher::CAST5_128_FOR_LEGACY_USE_ONLY),
            Self::Blowfish => Ok(&cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY),
            other => Err(unsupported_err!("symmetric algorithm {other:?}")),
        }
    }

    /// A fresh session key of the right length.
    pub fn new_session_key<R: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: R,
    ) -> RawSessionKey {
        let mut key = Zeroizing::new(vec![0; self.key_size()]);
        rng.fill_bytes(&mut key);
        RawSessionKey::from(core::mem::take(&mut *key))
    }

    /// CFB-decrypts `ciphertext` in place with `iv`.
    ///
    /// # Errors
    ///
    /// For an unsupported cipher, or a key or IV of the wrong length.
    pub fn decrypt_with_iv_regular(
        self,
        key: &[u8],
        iv: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<()> {
        Cfb::decrypting(self, key, iv)?.apply(ciphertext)
    }

    /// CFB-encrypts `plaintext` in place with `iv`.
    ///
    /// # Errors
    ///
    /// As [`Self::decrypt_with_iv_regular`].
    pub fn encrypt_with_iv_regular(
        self,
        key: &[u8],
        iv: &[u8],
        plaintext: &mut [u8],
    ) -> Result<()> {
        Cfb::encrypting(self, key, iv)?.apply(plaintext)
    }

    /// As [`Self::encrypt_with_iv_resync`].
    ///
    /// # Errors
    ///
    /// As [`Self::encrypt_with_iv_resync`].
    pub fn encrypt_with_iv(self, key: &[u8], iv: &[u8], plaintext: &mut [u8]) -> Result<()> {
        self.encrypt_with_iv_resync(key, iv, plaintext)
    }

    /// OpenPGP CFB with the resynchronization of the legacy Symmetrically
    /// Encrypted Data packet (RFC 4880 §13.9): `plaintext` starts with the
    /// `block_size + 2` octets of random prefix.
    ///
    /// # Errors
    ///
    /// As [`Self::decrypt_with_iv_regular`], or for a `plaintext` shorter
    /// than its prefix.
    pub fn encrypt_with_iv_resync(self, key: &[u8], iv: &[u8], plaintext: &mut [u8]) -> Result<()> {
        let bs = self.block_size();
        let split = bs.saturating_add(2);
        ensure!(
            plaintext.len() >= split,
            "plaintext shorter than its prefix"
        );
        let (prefix, rest) = plaintext.split_at_mut(split);
        Cfb::encrypting(self, key, iv)?.apply(prefix)?;
        let resync = prefix.get(2..split).ok_or(Error::BlockMode)?;
        Cfb::encrypting(self, key, resync)?.apply(rest)
    }

    /// Encrypts `plaintext` as the body of a legacy Symmetrically Encrypted
    /// Data packet, with no integrity protection.
    ///
    /// # Errors
    ///
    /// As [`Self::decrypt_with_iv_regular`].
    pub fn encrypt<R: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: R,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut data = self.prefix(&mut rng);
        data.extend_from_slice(plaintext);
        self.encrypt_with_iv_resync(key, &vec![0; self.block_size()], &mut data)?;
        Ok(data)
    }

    /// Encrypts `plaintext` as the body of a version 1 Symmetrically
    /// Encrypted Integrity Protected Data packet (RFC 9580 §5.13.1).
    ///
    /// # Errors
    ///
    /// As [`Self::decrypt_with_iv_regular`].
    pub fn encrypt_protected<R: rand_core::CryptoRng + rand_core::RngCore>(
        self,
        mut rng: R,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut data = self.prefix(&mut rng);
        data.extend_from_slice(plaintext);
        data.extend_from_slice(&MDC_HEADER);
        let mut sha1 = Sha1CheckedContext::new();
        sha1.update(&data);
        let mdc = sha1
            .finish()
            .map_err(|_| crate::crypto::checksum::Sha1HashCollision)?;
        data.extend_from_slice(mdc.as_ref());
        self.encrypt_with_iv_regular(key, &vec![0; self.block_size()], &mut data)?;
        Ok(data)
    }

    /// The random prefix: a block, then its last two octets again.
    fn prefix<R: rand_core::RngCore>(self, rng: &mut R) -> Vec<u8> {
        let bs = self.block_size();
        let mut prefix = vec![0; bs];
        rng.fill_bytes(&mut prefix);
        let repeat = prefix
            .get(bs.saturating_sub(2)..)
            .unwrap_or_default()
            .to_vec();
        prefix.extend_from_slice(&repeat);
        prefix
    }

    /// The length of a SEIPDv1 body for `plaintext_len` octets.
    #[must_use]
    pub const fn encrypted_protected_len(&self, plaintext_len: usize) -> usize {
        plaintext_len.saturating_add(self.encrypted_protected_overhead())
    }

    /// What SEIPDv1 adds to the plaintext: prefix and MDC.
    #[must_use]
    pub const fn encrypted_protected_overhead(&self) -> usize {
        self.block_size().saturating_add(2).saturating_add(MDC_LEN)
    }

    /// A decrypting reader of a SEIPDv1 body.
    ///
    /// # Errors
    ///
    /// As [`StreamDecryptor::new`].
    pub fn stream_decryptor_protected<R: BufRead>(
        self,
        mode: Seipdv1ReadMode,
        key: &[u8],
        ciphertext: R,
    ) -> Result<StreamDecryptor<R>> {
        StreamDecryptor::new(self, true, mode, key, ciphertext)
    }

    /// A decrypting reader of a legacy Symmetrically Encrypted Data body.
    ///
    /// # Errors
    ///
    /// As [`StreamDecryptor::new`].
    pub fn stream_decryptor_unprotected<R: BufRead>(
        self,
        key: &[u8],
        ciphertext: R,
    ) -> Result<StreamDecryptor<R>> {
        StreamDecryptor::new(self, false, Seipdv1ReadMode::Streaming, key, ciphertext)
    }

    /// An encrypting reader that turns `plaintext` into a SEIPDv1 body.
    ///
    /// # Errors
    ///
    /// As [`StreamEncryptor::new`].
    pub fn stream_encryptor<R, I>(
        self,
        rng: R,
        key: &[u8],
        plaintext: I,
    ) -> Result<StreamEncryptor<I>>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
        I: Read,
    {
        StreamEncryptor::new(rng, self, key, plaintext)
    }
}

/// OpenPGP's CFB: glomar's streaming CFB128 for the 128-bit ciphers, and
/// [`Cfb64`] for the 64-bit ones, which glomar does not stream.
pub(crate) enum Cfb {
    // Boxed: glomar's keys have room for Blowfish's 4 KiB of S-boxes.
    Encrypt(Box<StreamingEncryptingKey>),
    Decrypt(Box<StreamingDecryptingKey>),
    Block64(Box<Cfb64>),
}

impl Cfb {
    fn key(alg: SymmetricKeyAlgorithm, key: &[u8]) -> Result<UnboundCipherKey> {
        UnboundCipherKey::new(alg.glomar()?, key).map_err(|_| Error::CfbInvalidKeyIvLength)
    }

    fn iv<const N: usize>(iv: &[u8]) -> Result<[u8; N]> {
        iv.try_into().map_err(|_| Error::CfbInvalidKeyIvLength)
    }

    fn new(alg: SymmetricKeyAlgorithm, key: &[u8], iv: &[u8], encrypt: bool) -> Result<Self> {
        let key = Self::key(alg, key)?;
        if alg.block_size() == 8 {
            return Cfb64::new(key, Self::iv(iv)?, encrypt).map(|c| Self::Block64(Box::new(c)));
        }
        let iv = glomar::iv::FixedLength::from(Self::iv::<16>(iv)?);
        if encrypt {
            StreamingEncryptingKey::less_safe_cfb128(key, EncryptionContext::Iv128(iv))
                .map(|k| Self::Encrypt(Box::new(k)))
        } else {
            StreamingDecryptingKey::cfb128(key, DecryptionContext::Iv128(iv))
                .map(|k| Self::Decrypt(Box::new(k)))
        }
        .map_err(|_| Error::CfbInvalidKeyIvLength)
    }

    pub(crate) fn encrypting(alg: SymmetricKeyAlgorithm, key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::new(alg, key, iv, true)
    }

    pub(crate) fn decrypting(alg: SymmetricKeyAlgorithm, key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::new(alg, key, iv, false)
    }

    /// Encrypts or decrypts `data` in place, continuing the stream.
    pub(crate) fn apply(&mut self, data: &mut [u8]) -> Result<()> {
        let mut out = Zeroizing::new(vec![0; data.len().saturating_add(16)]);
        let written = match self {
            Self::Encrypt(k) => k.update(data, &mut out).map(|u| u.written().len()),
            Self::Decrypt(k) => k.update(data, &mut out).map(|u| u.written().len()),
            Self::Block64(cfb) => return cfb.apply(data),
        }
        .map_err(|_| Error::BlockMode)?;
        let out = out.get(..written).ok_or(Error::BlockMode)?;
        ensure!(out.len() == data.len(), "CFB output length mismatch");
        data.copy_from_slice(out);
        Ok(())
    }
}

/// CFB over a 64-bit block cipher, one block at a time.
pub(crate) struct Cfb64 {
    ecb: EncryptingKey,
    register: [u8; 8],
    keystream: Zeroizing<[u8; 8]>,
    /// Keystream octets used; 8 means a new block is due.
    pos: usize,
    encrypt: bool,
}

impl Cfb64 {
    fn new(key: UnboundCipherKey, iv: [u8; 8], encrypt: bool) -> Result<Self> {
        Ok(Self {
            ecb: EncryptingKey::ecb(key).map_err(|_| Error::CfbInvalidKeyIvLength)?,
            register: iv,
            keystream: Zeroizing::new([0; 8]),
            pos: 8,
            encrypt,
        })
    }

    fn apply(&mut self, data: &mut [u8]) -> Result<()> {
        for byte in data {
            if self.pos == 8 {
                *self.keystream = self.register;
                self.ecb
                    .less_safe_encrypt(self.keystream.as_mut_slice(), EncryptionContext::None)
                    .map_err(|_| Error::BlockMode)?;
                self.pos = 0;
            }
            let (Some(k), Some(r)) = (
                self.keystream.get(self.pos),
                self.register.get_mut(self.pos),
            ) else {
                return Err(Error::BlockMode);
            };
            let input = *byte;
            *byte ^= k;
            *r = if self.encrypt { *byte } else { input };
            self.pos = self.pos.saturating_add(1);
        }
        Ok(())
    }
}

impl std::fmt::Debug for Cfb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cfb")
    }
}

/// The state of a SEIPDv1 or legacy SED decryption, apart from its source.
pub(crate) struct CfbDecryption {
    alg: SymmetricKeyAlgorithm,
    key: Zeroizing<Vec<u8>>,
    cfb: Cfb,
    /// With an MDC: SEIPDv1.
    protected: bool,
    mode: Seipdv1ReadMode,
    started: bool,
    sha1: Option<Sha1CheckedContext>,
    /// Plaintext that may be released.
    ready: Zeroizing<Vec<u8>>,
    pos: usize,
    /// The last [`MDC_LEN`] octets decrypted, held back for the MDC.
    tail: Zeroizing<Vec<u8>>,
    done: bool,
}

impl std::fmt::Debug for CfbDecryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CfbDecryption")
            .field("protected", &self.protected)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl CfbDecryption {
    /// Checks the cipher and key; the prefix is read on first use.
    pub(crate) fn new(
        alg: SymmetricKeyAlgorithm,
        protected: bool,
        mode: Seipdv1ReadMode,
        key: &[u8],
    ) -> Result<Self> {
        ensure!(
            key.len() == alg.key_size(),
            "session key of the wrong length"
        );
        let cfb = Cfb::decrypting(alg, key, &vec![0; alg.block_size()])?;
        Ok(Self {
            alg,
            key: Zeroizing::new(key.to_vec()),
            cfb,
            protected,
            mode,
            started: false,
            sha1: None,
            ready: Zeroizing::new(Vec::new()),
            pos: 0,
            tail: Zeroizing::new(Vec::new()),
            done: false,
        })
    }

    /// Reads the random prefix and, in [`Seipdv1ReadMode::CheckFirst`],
    /// the whole body.
    fn start(&mut self, source: &mut impl BufRead) -> Result<()> {
        self.started = true;
        let mut prefix = Zeroizing::new(vec![0; self.alg.block_size().saturating_add(2)]);
        source.read_exact(&mut prefix)?;
        let ciphertext_prefix = prefix.to_vec();
        self.cfb.apply(&mut prefix)?;
        if self.protected {
            let mut sha1 = Sha1CheckedContext::new();
            sha1.update(&prefix);
            self.sha1 = Some(sha1);
        } else {
            // The legacy packet resynchronizes on the prefix's ciphertext.
            let resync = ciphertext_prefix.get(2..).ok_or(Error::BlockMode)?;
            self.cfb = Cfb::decrypting(self.alg, &self.key, resync)?;
        }
        if let (true, Seipdv1ReadMode::CheckFirst { max_message_size }) =
            (self.protected, self.mode)
        {
            while !self.done {
                self.decrypt_chunk(source)?;
                ensure!(
                    self.ready.len() <= max_message_size,
                    "message larger than the {max_message_size} bytes allowed to check first"
                );
            }
        }
        Ok(())
    }

    /// Decrypts the next chunk of `source` into `ready`.
    fn decrypt_chunk(&mut self, source: &mut impl BufRead) -> Result<()> {
        let chunk = {
            let buf = source.fill_buf()?;
            buf.get(..buf.len().min(1 << 16))
                .unwrap_or_default()
                .to_vec()
        };
        source.consume(chunk.len());
        if chunk.is_empty() {
            return self.finish();
        }
        let mut chunk = Zeroizing::new(chunk);
        self.cfb.apply(&mut chunk)?;
        if !self.protected {
            extend_wiped(&mut self.ready, &chunk);
            return Ok(());
        }
        extend_wiped(&mut self.tail, &chunk);
        let release = self.tail.len().saturating_sub(MDC_LEN);
        let released = self.tail.get(..release).unwrap_or_default();
        if let Some(sha1) = self.sha1.as_mut() {
            sha1.update(released);
        }
        extend_wiped(&mut self.ready, released);
        self.tail.drain(..release);
        Ok(())
    }

    /// At the end of the source: checks the MDC.
    fn finish(&mut self) -> Result<()> {
        self.done = true;
        let Some(mut sha1) = self.sha1.take() else {
            return Ok(());
        };
        let (header, digest) = self.tail.split_at_checked(2).ok_or(Error::MdcError)?;
        sha1.update(&MDC_HEADER);
        let expected = sha1.finish().map_err(|_| Error::MdcError)?;
        let header_ok = verify_slices_are_equal(header, &MDC_HEADER).is_ok();
        let digest_ok = verify_slices_are_equal(digest, expected.as_ref()).is_ok();
        if !(header_ok & digest_ok) {
            self.ready.clear();
            self.pos = 0;
            return Err(Error::MdcError);
        }
        Ok(())
    }

    pub(crate) fn fill_buf<'a>(&'a mut self, source: &mut impl BufRead) -> io::Result<&'a [u8]> {
        if !self.started {
            self.start(source).map_err(io::Error::other)?;
        }
        while self.pos >= self.ready.len() && !self.done {
            self.ready.clear();
            self.pos = 0;
            self.decrypt_chunk(source).map_err(io::Error::other)?;
        }
        Ok(self.ready.get(self.pos..).unwrap_or_default())
    }

    pub(crate) fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.ready.len());
    }

    pub(crate) fn is_done(&self) -> bool {
        self.done && self.pos >= self.ready.len()
    }
}

/// A reader of the plaintext of a SEIPDv1 or legacy SED body.
pub struct StreamDecryptor<R: BufRead> {
    source: R,
    state: CfbDecryption,
}

impl<R: BufRead> std::fmt::Debug for StreamDecryptor<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamDecryptor")
            .field("protected", &self.state.protected)
            .field("done", &self.state.done)
            .finish_non_exhaustive()
    }
}

impl<R: BufRead> StreamDecryptor<R> {
    /// Decrypts `source` with `key`; `protected` for SEIPDv1. The prefix,
    /// and in [`Seipdv1ReadMode::CheckFirst`] the whole body, are read on
    /// the first read.
    ///
    /// # Errors
    ///
    /// For an unsupported cipher or a key of the wrong length.
    pub fn new(
        alg: SymmetricKeyAlgorithm,
        protected: bool,
        mode: Seipdv1ReadMode,
        key: &[u8],
        source: R,
    ) -> Result<Self> {
        Ok(Self {
            source,
            state: CfbDecryption::new(alg, protected, mode, key)?,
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
}

impl<R: BufRead> Read for StreamDecryptor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.state.fill_buf(&mut self.source)?;
        let n = available.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(available.get(..n).unwrap_or_default());
        self.state.consume(n);
        Ok(n)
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

/// A reader of the SEIPDv1 body for a plaintext source.
pub struct StreamEncryptor<R: Read> {
    source: R,
    cfb: Cfb,
    sha1: Option<Sha1CheckedContext>,
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: Read> std::fmt::Debug for StreamEncryptor<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamEncryptor")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: Read> StreamEncryptor<R> {
    /// Starts encrypting `source` with `key`.
    ///
    /// # Errors
    ///
    /// For an unsupported cipher or a key of the wrong length.
    pub fn new<G: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: G,
        alg: SymmetricKeyAlgorithm,
        key: &[u8],
        source: R,
    ) -> Result<Self> {
        ensure!(
            key.len() == alg.key_size(),
            "session key of the wrong length"
        );
        let mut cfb = Cfb::encrypting(alg, key, &vec![0; alg.block_size()])?;
        let mut prefix = alg.prefix(&mut rng);
        let mut sha1 = Sha1CheckedContext::new();
        sha1.update(&prefix);
        cfb.apply(&mut prefix)?;
        Ok(Self {
            source,
            cfb,
            sha1: Some(sha1),
            out: prefix,
            pos: 0,
            done: false,
        })
    }

    fn refill(&mut self) -> Result<()> {
        let mut chunk = Zeroizing::new(vec![0; 1 << 16]);
        let n = self.source.read(&mut chunk)?;
        chunk.truncate(n);
        let mut data = chunk.to_vec();
        if n == 0 {
            self.done = true;
            data.extend_from_slice(&MDC_HEADER);
            let mut sha1 = self.sha1.take().ok_or(Error::BlockMode)?;
            sha1.update(&MDC_HEADER);
            let mdc = sha1
                .finish()
                .map_err(|_| crate::crypto::checksum::Sha1HashCollision)?;
            data.extend_from_slice(mdc.as_ref());
        } else if let Some(sha1) = self.sha1.as_mut() {
            sha1.update(&data);
        }
        self.cfb.apply(&mut data)?;
        self.out = data;
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for StreamEncryptor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.refill()?;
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
