//! The SSH data types of RFC 4251 §5.

use crate::Error;

/// Reads SSH data types from the front of a buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(Error::Inconsistent)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes(N)?.try_into().map_err(|_| Error::Inconsistent)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub(crate) fn bool(&mut self) -> Result<bool, Error> {
        Ok(self.u8()? != 0)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn string(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::try_from(self.u32()?).map_err(|_| Error::Inconsistent)?;
        self.bytes(len)
    }

    pub(crate) fn utf8(&mut self) -> Result<&'a str, Error> {
        Ok(core::str::from_utf8(self.string()?)?)
    }

    pub(crate) fn name_list(&mut self) -> Result<Vec<&'a str>, Error> {
        let list = self.utf8()?;
        Ok(if list.is_empty() {
            Vec::new()
        } else {
            list.split(',').collect()
        })
    }

    /// A non-negative `mpint`, without its sign byte.
    pub(crate) fn mpint(&mut self) -> Result<&'a [u8], Error> {
        let raw = self.string()?;
        match raw {
            [0, rest @ ..] if rest.first().is_some_and(|&b| b >= 0x80) => Ok(rest),
            [0, ..] => Err(Error::Inconsistent),
            [first, ..] if *first >= 0x80 => Err(Error::Inconsistent),
            _ => Ok(raw),
        }
    }

    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.0
    }

    pub(crate) const fn finish(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Inconsistent)
        }
    }
}

/// Appends SSH data types.
pub(crate) trait Writer {
    fn put_u8(&mut self, value: u8);
    fn put_bool(&mut self, value: bool);
    fn put_u32(&mut self, value: u32);
    fn put_bytes(&mut self, value: &[u8]);
    fn put_string(&mut self, value: impl AsRef<[u8]>);
    fn put_name_list<S: AsRef<str>>(&mut self, names: &[S]);
    /// `value` as a non-negative `mpint`, given big-endian.
    fn put_mpint(&mut self, value: &[u8]);
}

impl Writer for Vec<u8> {
    fn put_u8(&mut self, value: u8) {
        self.push(value);
    }

    fn put_bool(&mut self, value: bool) {
        self.push(u8::from(value));
    }

    fn put_u32(&mut self, value: u32) {
        self.extend_from_slice(&value.to_be_bytes());
    }

    fn put_bytes(&mut self, value: &[u8]) {
        self.extend_from_slice(value);
    }

    fn put_string(&mut self, value: impl AsRef<[u8]>) {
        let value = value.as_ref();
        self.put_u32(len_u32(value.len()));
        self.extend_from_slice(value);
    }

    fn put_name_list<S: AsRef<str>>(&mut self, names: &[S]) {
        let joined = names
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join(",");
        self.put_string(joined);
    }

    fn put_mpint(&mut self, value: &[u8]) {
        let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
        let value = value.get(start..).unwrap_or_default();
        let pad = value.first().is_some_and(|&b| b >= 0x80);
        self.put_u32(len_u32(value.len().saturating_add(usize::from(pad))));
        if pad {
            self.push(0);
        }
        self.extend_from_slice(value);
    }
}

/// Lengths here are bounded by the packet size limit, far below `u32::MAX`.
pub(crate) fn len_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpint_round_trip() {
        // RFC 4251 §5 examples.
        let cases: [(&[u8], &[u8]); 4] = [
            (&[], &[0, 0, 0, 0]),
            (
                &[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7],
                &[0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7],
            ),
            (&[0x80], &[0, 0, 0, 2, 0, 0x80]),
            (&[0, 0, 0x7f], &[0, 0, 0, 1, 0x7f]),
        ];
        for (value, encoded) in cases {
            let mut out = Vec::new();
            out.put_mpint(value);
            assert_eq!(out, encoded);
            let trimmed = &value[value.iter().position(|&b| b != 0).unwrap_or(value.len())..];
            assert_eq!(Reader::new(&out).mpint().unwrap(), trimmed);
        }
        assert!(Reader::new(&[0, 0, 0, 1, 0x80]).mpint().is_err());
        assert!(Reader::new(&[0, 0, 0, 2, 0, 0x7f]).mpint().is_err());
    }
}
