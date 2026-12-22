//! PKCS#8 (RFC 5958) documents in the encodings `ring` reads and writes:
//! Ed25519 and Ed448 (RFC 8410), EC private keys (RFC 5915, SEC 1 §C.4) for
//! ECDSA, and (read only) RSA private keys (RFC 8017 §A.1.2).
//!
//! ML-DSA (RFC 9881) and SLH-DSA (RFC 9909) keys are written as
//! `aws-lc-rs` writes them, and read in every form the RFCs allow.
//!
//! `EdDSA` documents are matched against two fixed byte layouts each, not
//! parsed as general DER. EC documents are parsed as DER, accepting only
//! `ring`'s structure: version 1, the named curve, and the public key.

use crate::der::{self, Reader, Writer};
use crate::error::{KeyRejected, Unspecified};
use crate::field::MAX_LEN;
use crate::platform::array::ArrayBuf;
use crate::platform::zeroize::Zeroizing;
use crate::weierstrass::MAX_POINT_LEN;

/// The longest document: a P-521 EC private key.
const MAX_DOCUMENT_LEN: usize = 241;
/// The longest `EdDSA` seed or public key (Ed448's).
pub(crate) const MAX_EDDSA_LEN: usize = 57;

/// A serialized PKCS#8 private key.
///
/// Contains the secret key: store it as securely as the key itself.
#[derive(Clone)]
pub struct Document(Zeroizing<ArrayBuf<MAX_DOCUMENT_LEN>>);

impl Document {
    pub(crate) fn from_writer(write: impl FnOnce(&mut Writer<'_>)) -> Result<Self, Unspecified> {
        Writer::collect(write)
            .map(|bytes| Self(Zeroizing(bytes)))
            .ok_or(Unspecified)
    }
}

impl AsRef<[u8]> for Document {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl core::fmt::Debug for Document {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Document").finish_non_exhaustive()
    }
}

/// The two RFC 8410 layouts of one `EdDSA` algorithm: v1 `PrivateKeyInfo`
/// and v2 `OneAsymmetricKey`, each up to the seed, and the v2 public key's
/// implicitly tagged `[1] BIT STRING` header.
pub(crate) struct EdTemplate {
    v1_prefix: &'static [u8],
    v2_prefix: &'static [u8],
    public_key_tag: [u8; 3],
    key_len: usize,
}

pub(crate) static ED25519: EdTemplate = EdTemplate {
    v1_prefix: &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ],
    v2_prefix: &[
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ],
    public_key_tag: [0x81, 0x21, 0x00],
    key_len: 32,
};

pub(crate) static ED448: EdTemplate = EdTemplate {
    v1_prefix: &[
        0x30, 0x47, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x04, 0x3b, 0x04,
        0x39,
    ],
    v2_prefix: &[
        0x30, 0x81, 0x83, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x04, 0x3b,
        0x04, 0x39,
    ],
    public_key_tag: [0x81, 0x3a, 0x00],
    key_len: 57,
};

impl EdTemplate {
    /// A v2 document with `public_key`, or else a v1 document. `seed` and
    /// `public_key` are `key_len` bytes.
    pub(crate) fn write(&self, w: &mut Writer<'_>, seed: &[u8], public_key: Option<&[u8]>) {
        if let Some(public_key) = public_key {
            w.bytes(self.v2_prefix);
            w.bytes(seed);
            w.bytes(&self.public_key_tag);
            w.bytes(public_key);
        } else {
            w.bytes(self.v1_prefix);
            w.bytes(seed);
        }
    }

    pub(crate) fn document(
        &self,
        seed: &[u8],
        public_key: Option<&[u8]>,
    ) -> Result<Document, Unspecified> {
        Document::from_writer(|w| self.write(w, seed, public_key))
    }

    /// Parses a v2 document, or also a v1 document when `allow_v1` is set.
    pub(crate) fn parse(&self, input: &[u8], allow_v1: bool) -> Result<EdParsed, KeyRejected> {
        let take = |prefix| input.strip_prefix(prefix)?.split_at_checked(self.key_len);
        if let Some((seed, [])) = take(self.v1_prefix) {
            return if allow_v1 {
                EdParsed::new(seed, None)
            } else {
                Err(KeyRejected::version_not_supported())
            };
        }
        let (seed, rest) = take(self.v2_prefix).ok_or_else(KeyRejected::invalid_encoding)?;
        let public_key = rest
            .strip_prefix(&self.public_key_tag)
            .filter(|key| key.len() == self.key_len)
            .ok_or_else(KeyRejected::invalid_encoding)?;
        EdParsed::new(seed, Some(public_key))
    }
}

/// The parts of a parsed `EdDSA` document.
pub(crate) struct EdParsed {
    seed: Zeroizing<ArrayBuf<MAX_EDDSA_LEN>>,
    public_key: Option<ArrayBuf<MAX_EDDSA_LEN>>,
}

impl EdParsed {
    fn new(seed: &[u8], public_key: Option<&[u8]>) -> Result<Self, KeyRejected> {
        let copy = |src| ArrayBuf::from_slice(src).ok_or_else(KeyRejected::invalid_encoding);
        Ok(Self {
            seed: Zeroizing(copy(seed)?),
            public_key: public_key.map(copy).transpose()?,
        })
    }

    pub(crate) fn seed(&self) -> &[u8] {
        self.seed.as_ref()
    }

    /// Present in v2 documents only.
    pub(crate) fn public_key(&self) -> Option<&[u8]> {
        self.public_key.as_ref().map(AsRef::as_ref)
    }
}

/// The private key of a v1 `PrivateKeyInfo` whose `AlgorithmIdentifier` is
/// exactly `algorithm`, as `ring` reads RSA documents: attributes are
/// ignored, and v2 documents rejected.
pub(crate) fn unwrap_v1<'a>(input: &'a [u8], algorithm: &[u8]) -> Result<&'a [u8], KeyRejected> {
    let bad = KeyRejected::invalid_encoding;
    let mut outer = Reader::new(input);
    let mut info = Reader::new(outer.read(der::SEQUENCE).ok_or_else(bad)?);
    if !outer.is_empty() {
        return Err(bad());
    }
    let v1 = match info.read(der::INTEGER) {
        Some([0]) => true,
        Some([1]) => false,
        Some([v]) if v & 0x80 == 0 => return Err(KeyRejected::version_not_supported()),
        _ => return Err(bad()),
    };
    if info.read(der::SEQUENCE).ok_or_else(bad)? != algorithm {
        return Err(KeyRejected::wrong_algorithm());
    }
    if !v1 {
        return Err(KeyRejected::version_not_supported());
    }
    let key = info.read(der::OCTET_STRING).ok_or_else(bad)?;
    if info.peek(der::CONTEXT_0) {
        info.read(der::CONTEXT_0).ok_or_else(bad)?;
    }
    if info.is_empty() { Ok(key) } else { Err(bad()) }
}

/// A v1 `PrivateKeyInfo` for `algorithm`, an encoded `OBJECT IDENTIFIER`
/// and its parameters, whose `privateKey` holds `private_key`.
pub(crate) fn v1_document(
    algorithm: [&[u8]; 2],
    private_key: &[u8],
) -> Result<Document, Unspecified> {
    let [oid, parameters] = algorithm;
    let identifier_len = oid.len().saturating_add(parameters.len());
    let algorithm_len = der::tlv_len(identifier_len);
    let key_len = der::tlv_len(private_key.len());
    Document::from_writer(|w| {
        w.header(
            der::SEQUENCE,
            3usize.saturating_add(algorithm_len).saturating_add(key_len),
        );
        w.bytes(&[der::INTEGER, 1, 0]);
        w.header(der::SEQUENCE, identifier_len);
        w.bytes(oid);
        w.bytes(parameters);
        w.header(der::OCTET_STRING, private_key.len());
        w.bytes(private_key);
    })
}

/// The `privateKey` of a v1 or v2 document whose `AlgorithmIdentifier` is
/// exactly `algorithm`, and the v2 public key if present. Attributes are
/// ignored.
pub(crate) fn unwrap_pq<'a>(
    input: &'a [u8],
    algorithm: &[u8],
) -> Result<(&'a [u8], Option<&'a [u8]>), KeyRejected> {
    let (key, public_key) = unwrap_if(input, |actual| actual == algorithm)?;
    let public_key = public_key
        .map(|bits| bits.strip_prefix(&[0]))
        .map(|key| key.ok_or_else(KeyRejected::invalid_encoding))
        .transpose()?;
    Ok((key, public_key))
}

/// [`unwrap_pq`] for an `AlgorithmIdentifier` whose contents `is_algorithm`
/// accepts, with the public key still after its count of unused bits.
pub(crate) fn unwrap_if(
    input: &[u8],
    is_algorithm: impl FnOnce(&[u8]) -> bool,
) -> Result<(&[u8], Option<&[u8]>), KeyRejected> {
    let bad = KeyRejected::invalid_encoding;
    let mut outer = Reader::new(input);
    let mut info = Reader::new(outer.read(der::SEQUENCE).ok_or_else(bad)?);
    let v2 = match info.read(der::INTEGER) {
        Some([0]) => false,
        Some([1]) => true,
        Some([v]) if v & 0x80 == 0 => return Err(KeyRejected::version_not_supported()),
        _ => return Err(bad()),
    };
    if !is_algorithm(info.read(der::SEQUENCE).ok_or_else(bad)?) {
        return Err(KeyRejected::wrong_algorithm());
    }
    let key = info.read(der::OCTET_STRING).ok_or_else(bad)?;
    if info.peek(der::CONTEXT_0) {
        info.read(der::CONTEXT_0).ok_or_else(bad)?;
    }
    // `[1] IMPLICIT BIT STRING`, primitive.
    let public_key = if v2 && info.peek(0x81) {
        Some(info.read(0x81).ok_or_else(bad)?)
    } else {
        None
    };
    if info.is_empty() && outer.is_empty() {
        Ok((key, public_key))
    } else {
        Err(bad())
    }
}

/// `id-ecPublicKey` (RFC 5480 §2.1.1), as an encoded `OBJECT IDENTIFIER`.
pub(crate) const EC_PUBLIC_KEY: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// The longest RFC 5915 `ECPrivateKey` with parameters: P-521's.
pub(crate) const MAX_EC_PRIVATE_KEY_LEN: usize =
    der::tlv_len(ec_private_key_len(7, MAX_LEN, MAX_POINT_LEN));

/// The private key and public point of an EC document.
pub(crate) struct EcParsed {
    private_key: Zeroizing<[u8; MAX_LEN]>,
    public_key: [u8; MAX_POINT_LEN],
    private_len: usize,
    public_len: usize,
}

impl EcParsed {
    pub(crate) fn private_key(&self) -> &[u8] {
        self.private_key.get(..self.private_len).unwrap_or_default()
    }

    /// Empty if the document has none.
    pub(crate) fn public_key(&self) -> &[u8] {
        self.public_key.get(..self.public_len).unwrap_or_default()
    }
}

/// The value length of an RFC 5915 `ECPrivateKey`; `curve_len` is 0 to
/// omit `parameters`.
const fn ec_private_key_len(curve_len: usize, private_len: usize, public_len: usize) -> usize {
    let parameters = if curve_len == 0 {
        0
    } else {
        der::tlv_len(curve_len)
    };
    3usize
        .saturating_add(der::tlv_len(private_len))
        .saturating_add(parameters)
        .saturating_add(der::tlv_len(der::tlv_len(public_len.saturating_add(1))))
}

/// An RFC 5915 `ECPrivateKey` with its public key, and `parameters` naming
/// `curve` unless it is empty.
pub(crate) fn write_ec_private_key(
    w: &mut Writer<'_>,
    curve: &[u8],
    private_key: &[u8],
    public_key: &[u8],
) {
    let bit_string_len = public_key.len().saturating_add(1);
    w.header(
        der::SEQUENCE,
        ec_private_key_len(curve.len(), private_key.len(), public_key.len()),
    );
    w.bytes(&[der::INTEGER, 1, 1]);
    w.header(der::OCTET_STRING, private_key.len());
    w.bytes(private_key);
    if !curve.is_empty() {
        w.header(der::CONTEXT_0, curve.len());
        w.bytes(curve);
    }
    w.header(der::CONTEXT_1, der::tlv_len(bit_string_len));
    w.header(der::BIT_STRING, bit_string_len);
    w.bytes(&[0]);
    w.bytes(public_key);
}

/// A v1 `PrivateKeyInfo` holding an RFC 5915 `ECPrivateKey` with its public
/// key and no parameters, as `ring` writes. `curve` is the encoded curve
/// `OBJECT IDENTIFIER`.
pub(crate) fn ec_document(
    curve: &[u8],
    private_key: &[u8],
    public_key: &[u8],
) -> Result<Document, Unspecified> {
    let algorithm_len = EC_PUBLIC_KEY.len().saturating_add(curve.len());
    let wrapped_len = der::tlv_len(ec_private_key_len(0, private_key.len(), public_key.len()));
    let info_len = 3usize
        .saturating_add(der::tlv_len(algorithm_len))
        .saturating_add(der::tlv_len(wrapped_len));
    Document::from_writer(|w| {
        w.header(der::SEQUENCE, info_len);
        w.bytes(&[der::INTEGER, 1, 0]);
        w.header(der::SEQUENCE, algorithm_len);
        w.bytes(&EC_PUBLIC_KEY);
        w.bytes(curve);
        w.header(der::OCTET_STRING, wrapped_len);
        write_ec_private_key(w, &[], private_key, public_key);
    })
}

/// Parses an EC document for `curve` (an encoded `OBJECT IDENTIFIER`) with
/// a `private_len`-byte private key. As in `ring`, the public key must be
/// present, and `parameters`, if present, must name `curve`.
pub(crate) fn parse_ec(
    input: &[u8],
    curve: &[u8],
    private_len: usize,
) -> Result<EcParsed, KeyRejected> {
    let parsed = parse_ec_private_key(unwrap_ec(input, curve)?, curve, private_len)?;
    if parsed.public_key().is_empty() {
        return Err(KeyRejected::invalid_encoding());
    }
    Ok(parsed)
}

/// An RFC 5915 `ECPrivateKey`, bare or in a v1 `PrivateKeyInfo`, as
/// `aws-lc-rs` reads it: the public key is optional.
pub(crate) fn parse_ec_der(
    input: &[u8],
    curve: &[u8],
    private_len: usize,
) -> Result<EcParsed, KeyRejected> {
    match unwrap_ec(input, curve) {
        Ok(wrapped) => parse_ec_private_key(wrapped, curve, private_len),
        Err(e) if e == KeyRejected::wrong_algorithm() => Err(e),
        Err(_) => parse_ec_private_key(input, curve, private_len),
    }
}

/// The `privateKey` of a v1 `PrivateKeyInfo` for `curve`.
fn unwrap_ec<'a>(input: &'a [u8], curve: &[u8]) -> Result<&'a [u8], KeyRejected> {
    let bad = KeyRejected::invalid_encoding;
    let mut outer = Reader::new(input);
    let mut info = Reader::new(outer.read(der::SEQUENCE).ok_or_else(bad)?);
    if !outer.is_empty() {
        return Err(bad());
    }
    match info.read(der::INTEGER) {
        Some([0]) => {}
        Some([1]) => return Err(KeyRejected::version_not_supported()),
        _ => return Err(bad()),
    }
    let algorithm = info.read(der::SEQUENCE).ok_or_else(bad)?;
    if algorithm.strip_prefix(&EC_PUBLIC_KEY) != Some(curve) {
        return Err(KeyRejected::wrong_algorithm());
    }
    let wrapped = info.read(der::OCTET_STRING).ok_or_else(bad)?;
    if info.is_empty() {
        Ok(wrapped)
    } else {
        Err(bad())
    }
}

/// An RFC 5915 `ECPrivateKey` for `curve` with a `private_len`-byte private
/// key. `parameters`, if present, must name `curve`; `publicKey` may be
/// absent.
fn parse_ec_private_key(
    input: &[u8],
    curve: &[u8],
    private_len: usize,
) -> Result<EcParsed, KeyRejected> {
    let bad = KeyRejected::invalid_encoding;
    let mut octets = Reader::new(input);
    let mut key = Reader::new(octets.read(der::SEQUENCE).ok_or_else(bad)?);
    if !octets.is_empty() || key.read(der::INTEGER) != Some(&[1]) {
        return Err(bad());
    }
    let private_key = key
        .read(der::OCTET_STRING)
        .filter(|d| d.len() == private_len)
        .ok_or_else(bad)?;
    if key.peek(der::CONTEXT_0) && key.read(der::CONTEXT_0) != Some(curve) {
        return Err(KeyRejected::wrong_algorithm());
    }
    let public_key = if key.peek(der::CONTEXT_1) {
        Reader::new(key.read(der::CONTEXT_1).ok_or_else(bad)?)
            .read(der::BIT_STRING)
            .and_then(|bits| bits.strip_prefix(&[0]))
            .filter(|point| !point.is_empty() && point.len() <= MAX_POINT_LEN)
            .ok_or_else(bad)?
    } else {
        &[]
    };
    if !key.is_empty() {
        return Err(bad());
    }

    let mut parsed = EcParsed {
        private_key: Zeroizing([0; MAX_LEN]),
        public_key: [0; MAX_POINT_LEN],
        private_len,
        public_len: public_key.len(),
    };
    parsed
        .private_key
        .iter_mut()
        .zip(private_key)
        .for_each(|(o, &b)| *o = b);
    parsed
        .public_key
        .iter_mut()
        .zip(public_key)
        .for_each(|(o, &b)| *o = b);
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eddsa_round_trips_and_rejects_every_truncation() {
        for template in [&ED25519, &ED448] {
            let len = template.key_len;
            let (seed, public_key): (std::vec::Vec<u8>, std::vec::Vec<u8>) = (
                (0..len).map(|_| rand::random()).collect(),
                (0..len).map(|_| rand::random()).collect(),
            );
            let doc = template.document(&seed, Some(&public_key)).unwrap();
            let parsed = template.parse(doc.as_ref(), false).unwrap();
            assert_eq!(
                (parsed.seed(), parsed.public_key()),
                (&seed[..], Some(&public_key[..]))
            );
            let v1 = template.document(&seed, None).unwrap();
            assert!(template.parse(v1.as_ref(), false).is_err());
            let parsed = template.parse(v1.as_ref(), true).unwrap();
            assert_eq!((parsed.seed(), parsed.public_key()), (&seed[..], None));
            for cut in 0..doc.as_ref().len() {
                assert!(
                    template.parse(&doc.as_ref()[..cut], true).is_err(),
                    "len {cut}"
                );
            }
        }
    }

    #[test]
    fn ec_round_trips_and_rejects_every_truncation() {
        // P-521's sizes, the longest; the contents need not be a key here.
        let curve = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
        let private_key: [u8; 66] = core::array::from_fn(|_| rand::random());
        let public_key: [u8; 133] = core::array::from_fn(|_| rand::random());
        let doc = ec_document(&curve, &private_key, &public_key).unwrap();
        assert_eq!(doc.as_ref().len(), MAX_DOCUMENT_LEN);
        let parsed = parse_ec(doc.as_ref(), &curve, 66).unwrap();
        assert_eq!(parsed.private_key(), private_key);
        assert_eq!(parsed.public_key(), public_key);
        assert!(parse_ec(doc.as_ref(), &curve, 32).is_err());
        assert!(
            parse_ec(
                doc.as_ref(),
                &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
                66
            )
            .is_err()
        );
        for cut in 0..doc.as_ref().len() {
            assert!(
                parse_ec(&doc.as_ref()[..cut], &curve, 66).is_err(),
                "len {cut}"
            );
        }
    }
}
