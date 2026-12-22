//! The DER (ITU-T X.690 §10) that ECDSA signatures, PKCS#8 documents and
//! X.509 public keys need: definite lengths in minimal form, and nothing
//! else.

use crate::error::KeyRejected;
use crate::platform::array::{ArrayBuf, copy};
use crate::platform::ct;

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const BIT_STRING: u8 = 0x03;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const SEQUENCE: u8 = 0x30;
/// `[0]` and `[1]`, constructed (RFC 5915's `parameters` and `publicKey`).
pub(crate) const CONTEXT_0: u8 = 0xa0;
pub(crate) const CONTEXT_1: u8 = 0xa1;

/// Reads elements off the front of its input.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self(input)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn peek(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }

    /// The value of the next element, which must have tag `tag`.
    pub(crate) fn read(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&actual, rest) = self.0.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => {
                let (&len, rest) = rest.split_first()?;
                (len >= 0x80).then_some((usize::from(len), rest))?
            }
            0x82 => {
                let (&[hi, lo], rest) = rest.split_first_chunk()?;
                let len = u16::from_be_bytes([hi, lo]);
                (len >= 0x100).then_some((usize::from(len), rest))?
            }
            _ => return None,
        };
        let (value, rest) = rest.split_at_checked(len)?;
        if actual != tag {
            return None;
        }
        self.0 = rest;
        Some(value)
    }

    /// The value of a non-negative `INTEGER`, without its sign byte.
    pub(crate) fn read_unsigned(&mut self) -> Option<&'a [u8]> {
        match self.read(INTEGER)? {
            [] => None,
            [first, ..] if first & 0x80 != 0 => None,
            [0, rest @ ..] => match rest.first() {
                Some(next) if next & 0x80 == 0 => None,
                _ => Some(rest),
            },
            value => Some(value),
        }
    }
}

/// Writes elements into a fixed buffer. Anything that does not fit, in the
/// buffer or in a length field, fails [`Self::finish`]: the output is then
/// incomplete, never silently truncated.
pub(crate) struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
    overflowed: bool,
}

impl<'a> Writer<'a> {
    pub(crate) const fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            len: 0,
            overflowed: false,
        }
    }

    /// What `write` writes, into at most `N` bytes.
    pub(crate) fn collect<const N: usize>(
        write: impl FnOnce(&mut Writer<'_>),
    ) -> Option<ArrayBuf<N>> {
        ArrayBuf::from_fn(|out| {
            let mut w = Writer::new(out);
            write(&mut w);
            w.finish()
        })
    }

    /// The length written, or `None` if any write did not fit.
    pub(crate) const fn finish(self) -> Option<usize> {
        if self.overflowed {
            None
        } else {
            Some(self.len)
        }
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        let free = self.out.get_mut(self.len..).unwrap_or_default();
        let written = free.len().min(bytes.len());
        copy(free, bytes);
        self.len = self.len.wrapping_add(written);
        self.overflowed |= written != bytes.len();
    }

    /// A tag and the length of the value that follows it.
    pub(crate) fn header(&mut self, tag: u8, len: usize) {
        self.bytes(&[tag]);
        match (u8::try_from(len), u16::try_from(len)) {
            (Ok(short @ 0..0x80), _) => self.bytes(&[short]),
            (Ok(byte), _) => self.bytes(&[0x81, byte]),
            (_, Ok(word)) => {
                self.bytes(&[0x82]);
                self.bytes(&word.to_be_bytes());
            }
            _ => self.overflowed = true,
        }
    }

    /// A non-negative `INTEGER` from its big-endian magnitude. The leading
    /// zeros are counted in constant time, as `be` may be an RSA private
    /// key's; only the length the encoding reveals anyway leaks.
    pub(crate) fn unsigned(&mut self, be: &[u8]) {
        let (start, _) = be.iter().fold((0usize, 1u8), |(count, leading), &b| {
            let leading = leading & ct::Choice::equal(b, 0).bit();
            (count.wrapping_add(usize::from(leading)), leading)
        });
        let magnitude = be.get(start..).unwrap_or_default();
        let sign = magnitude.first().is_none_or(|&b| b & 0x80 != 0);
        self.header(INTEGER, unsigned_len(magnitude.len(), sign));
        if sign {
            self.bytes(&[0]);
        }
        self.bytes(magnitude);
    }

    /// An X.509 `SubjectPublicKeyInfo` (RFC 5280 §4.1.2.7) whose
    /// `AlgorithmIdentifier` holds the concatenated `algorithm`.
    pub(crate) fn spki(&mut self, algorithm: [&[u8]; 2], key: &[u8]) {
        self.spki_prefixed(algorithm, &[], key);
    }

    /// [`Self::spki`] whose `BIT STRING` holds `prefix || key`.
    pub(crate) fn spki_prefixed(&mut self, algorithm: [&[u8]; 2], prefix: &[u8], key: &[u8]) {
        let [oid, params] = algorithm;
        let algorithm_len = oid.len().saturating_add(params.len());
        let bit_string_len = prefix.len().saturating_add(key.len()).saturating_add(1);
        self.header(
            SEQUENCE,
            tlv_len(algorithm_len).saturating_add(tlv_len(bit_string_len)),
        );
        self.header(SEQUENCE, algorithm_len);
        self.bytes(oid);
        self.bytes(params);
        self.header(BIT_STRING, bit_string_len);
        self.bytes(&[0]);
        self.bytes(prefix);
        self.bytes(key);
    }
}

/// The key of an X.509 `SubjectPublicKeyInfo` whose `AlgorithmIdentifier`
/// holds exactly the concatenated `algorithm`.
pub(crate) fn spki_key<'a>(
    input: &'a [u8],
    algorithm: [&[u8]; 2],
) -> Result<&'a [u8], KeyRejected> {
    let [oid, params] = algorithm;
    spki_key_if(input, |actual| {
        actual
            .split_at_checked(oid.len())
            .is_some_and(|(o, p)| ct::public_equal(o, oid) && ct::public_equal(p, params))
    })
}

/// [`spki_key`] for an `AlgorithmIdentifier` whose contents `is_algorithm`
/// accepts.
pub(crate) fn spki_key_if(
    input: &[u8],
    is_algorithm: impl FnOnce(&[u8]) -> bool,
) -> Result<&[u8], KeyRejected> {
    let bad = KeyRejected::invalid_encoding;
    let mut outer = Reader::new(input);
    let mut info = Reader::new(outer.read(SEQUENCE).ok_or_else(bad)?);
    if !is_algorithm(info.read(SEQUENCE).ok_or_else(bad)?) {
        return Err(KeyRejected::wrong_algorithm());
    }
    let key = info
        .read(BIT_STRING)
        .and_then(|bits| match bits {
            [0, key @ ..] => Some(key),
            _ => None,
        })
        .ok_or_else(bad)?;
    if outer.is_empty() && info.is_empty() {
        Ok(key)
    } else {
        Err(bad())
    }
}

/// The encoded length of an element whose value is `len` bytes.
pub(crate) const fn tlv_len(len: usize) -> usize {
    let header = if len < 0x80 {
        2
    } else if len < 0x100 {
        3
    } else {
        4
    };
    len.saturating_add(header)
}

/// The value length of an `INTEGER` with a `magnitude`-byte magnitude, plus
/// a zero sign byte if `sign`.
const fn unsigned_len(magnitude: usize, sign: bool) -> usize {
    if sign {
        magnitude.saturating_add(1)
    } else {
        magnitude
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_and_reject_non_minimal_forms() {
        for _ in 0..64 {
            let mut value: [u8; 66] = core::array::from_fn(|_| rand::random());
            let zeros = rand::random_range(0..=66);
            value.iter_mut().take(zeros).for_each(|b| *b = 0);
            let mut buf = [0; 80];
            let mut w = Writer::new(&mut buf);
            w.unsigned(&value);
            let len = w.finish().unwrap();
            let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
            assert_eq!(
                Reader::new(&buf[..len]).read_unsigned(),
                Some(&value[start..])
            );
        }
        for bad in [
            &[0x02, 0x00][..],         // empty
            &[0x02, 0x01, 0x80],       // negative
            &[0x02, 0x02, 0x00, 0x01], // needless sign byte
            &[0x02, 0x81, 0x01, 0x01], // long-form short length
            &[0x02, 0x02, 0x01],       // truncated
            &[0x04, 0x01, 0x01],       // wrong tag
        ] {
            assert!(Reader::new(bad).read_unsigned().is_none(), "{bad:x?}");
        }
    }

    #[test]
    fn writes_that_do_not_fit_fail() {
        let value: [u8; 32] = core::array::from_fn(|_| rand::random::<u8>() | 0x01);
        let mut buf = [0; 40];
        let room = rand::random_range(0..=33);
        let mut w = Writer::new(&mut buf[..room]);
        w.unsigned(&value);
        assert_eq!(w.finish(), None, "room {room}");

        let mut w = Writer::new(&mut buf);
        w.header(SEQUENCE, rand::random_range(0x1_0000..usize::MAX));
        assert_eq!(w.finish(), None);
    }
}
