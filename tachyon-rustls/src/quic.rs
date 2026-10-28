use rustls::Error;
use rustls::crypto::cipher::{AeadKey, Iv, NONCE_LEN, Nonce};
use rustls::quic;
use tachyon_crypto::aead;

/// QUIC packet and header protection for a TLS 1.3 suite (RFC 9001 section 5).
pub(crate) struct KeyBuilder {
    pub(crate) packet_alg: &'static aead::Algorithm,
    pub(crate) header_alg: &'static aead::quic::Algorithm,
    /// RFC 9001 section 6.6, in packets.
    pub(crate) confidentiality_limit: u64,
    pub(crate) integrity_limit: u64,
}

impl quic::Algorithm for KeyBuilder {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey {
            // rustls hands over exactly `aead_key_len()` bytes, so only a
            // broken caller gets `None`, and then every packet fails.
            key: aead::UnboundKey::new(self.packet_alg, key.as_ref())
                .ok()
                .map(aead::LessSafeKey::new),
            iv,
            tag_len: self.packet_alg.tag_len(),
            confidentiality_limit: self.confidentiality_limit,
            integrity_limit: self.integrity_limit,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey {
            key: aead::quic::HeaderProtectionKey::new(self.header_alg, key.as_ref()).ok(),
            sample_len: self.header_alg.sample_len(),
        })
    }

    fn aead_key_len(&self) -> usize {
        self.packet_alg.key_len()
    }
}

struct HeaderProtectionKey {
    key: Option<aead::quic::HeaderProtectionKey>,
    sample_len: usize,
}

impl HeaderProtectionKey {
    /// RFC 9001 section 5.4.1. Changes nothing unless it succeeds.
    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), Error> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| Error::General("unusable header protection key".into()))?;
        let [first_mask, pn_mask @ ..] = key
            .new_mask(sample)
            .map_err(|_| Error::General("sample of invalid length".into()))?;
        if packet_number.len() > pn_mask.len() {
            return Err(Error::General("packet number too long".into()));
        }

        // Long headers protect the low 4 bits of the first byte, short ones 5.
        let bits = if *first & 0x80 == 0 { 0x1f } else { 0x0f };
        // The packet number length is in the unprotected first byte.
        let first_plain = if masked {
            *first ^ (first_mask & bits)
        } else {
            *first
        };
        let pn_len = usize::from(first_plain & 0x03).saturating_add(1);

        *first ^= first_mask & bits;
        for (byte, mask) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *byte ^= mask;
        }
        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        self.sample_len
    }
}

struct PacketKey {
    key: Option<aead::LessSafeKey>,
    iv: Iv,
    tag_len: usize,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl PacketKey {
    /// RFC 9001 section 5.3: the packet header is the AAD.
    fn seal(
        &self,
        nonce: [u8; NONCE_LEN],
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let key = self.key.as_ref().ok_or(Error::EncryptError)?;
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(header),
                payload,
            )
            .map_err(|_| Error::EncryptError)?;
        Ok(quic::Tag::from(tag.as_ref()))
    }

    fn open<'a>(
        &self,
        nonce: [u8; NONCE_LEN],
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let key = self.key.as_ref().ok_or(Error::DecryptError)?;
        let plain = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(header),
                payload,
            )
            .map_err(|_| Error::DecryptError)?;
        Ok(plain)
    }
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.seal(Nonce::new(&self.iv, packet_number).0, header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.seal(
            Nonce::for_path(path_id, &self.iv, packet_number).0,
            header,
            payload,
        )
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.open(Nonce::new(&self.iv, packet_number).0, header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.open(
            Nonce::for_path(path_id, &self.iv, packet_number).0,
            header,
            payload,
        )
    }

    fn tag_len(&self) -> usize {
        self.tag_len
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}
