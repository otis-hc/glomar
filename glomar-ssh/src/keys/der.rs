//! Just enough DER (X.690) for PKCS#8, with contents under 64 KiB.

pub(super) const INTEGER: u8 = 0x02;
pub(super) const OCTET_STRING: u8 = 0x04;
pub(super) const NULL: u8 = 0x05;
pub(super) const OID: u8 = 0x06;
pub(super) const SEQUENCE: u8 = 0x30;

pub(super) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(super) const fn new(input: &'a [u8]) -> Self {
        Self(input)
    }

    /// The contents of the next element, which must be tagged `tag`.
    pub(super) fn read(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&[actual, first], rest) = self.0.split_first_chunk()?;
        if actual != tag {
            return None;
        }
        // Long-form lengths must be minimal.
        let (len, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => {
                let (&[len], rest) = rest.split_first_chunk()?;
                (len >= 0x80).then_some((usize::from(len), rest))?
            }
            0x82 => {
                let (&len, rest) = rest.split_first_chunk()?;
                let len = u16::from_be_bytes(len);
                (len >= 0x100).then_some((usize::from(len), rest))?
            }
            _ => return None,
        };
        let (contents, rest) = rest.split_at_checked(len)?;
        self.0 = rest;
        Some(contents)
    }

    /// A non-negative `INTEGER`, big-endian without its sign byte.
    pub(super) fn unsigned(&mut self) -> Option<&'a [u8]> {
        match self.read(INTEGER)? {
            [] => None,
            [first, ..] if first & 0x80 != 0 => None,
            [0, rest @ ..] => rest.first().is_none_or(|b| b & 0x80 != 0).then_some(rest),
            value => Some(value),
        }
    }

    /// A non-negative `INTEGER` that fits a `u32`.
    pub(super) fn u32(&mut self) -> Option<u32> {
        let value = self.unsigned()?;
        let mut be = [0; 4];
        be.get_mut(4usize.checked_sub(value.len())?..)?
            .copy_from_slice(value);
        Some(u32::from_be_bytes(be))
    }

    pub(super) fn next_is(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }

    /// The contents of the next element if it's tagged `tag`.
    pub(super) fn optional(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.next_is(tag) {
            self.read(tag)
        } else {
            None
        }
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Appends an element. `None` if `contents` is 64 KiB or more.
pub(super) fn put(out: &mut Vec<u8>, tag: u8, contents: &[u8]) -> Option<()> {
    let len = u16::try_from(contents.len()).ok()?;
    out.push(tag);
    match len.to_be_bytes() {
        [0, short @ 0..=0x7f] => out.push(short),
        [0, long] => out.extend_from_slice(&[0x81, long]),
        [high, low] => out.extend_from_slice(&[0x82, high, low]),
    }
    out.extend_from_slice(contents);
    Some(())
}

/// Appends a non-negative `INTEGER`, given big-endian.
pub(super) fn put_unsigned(out: &mut Vec<u8>, value: &[u8]) -> Option<()> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let trimmed = value.get(start..).unwrap_or_default();
    let mut contents = Vec::with_capacity(trimmed.len().saturating_add(1));
    if trimmed.first().is_none_or(|b| b & 0x80 != 0) {
        contents.push(0);
    }
    contents.extend_from_slice(trimmed);
    put(out, INTEGER, &contents)
}
