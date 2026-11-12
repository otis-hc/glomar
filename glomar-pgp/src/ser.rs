//! Serialization to the OpenPGP wire format.

use std::io::Write;

use crate::errors::Result;

/// A value with an OpenPGP encoding.
pub trait Serialize {
    /// Writes the encoding to `writer`.
    ///
    /// # Errors
    ///
    /// If writing fails or the value has no valid encoding.
    fn to_writer<W: Write>(&self, writer: &mut W) -> Result<()>;

    /// The length of the encoding.
    fn write_len(&self) -> usize;

    /// The encoding.
    ///
    /// # Errors
    ///
    /// As [`Self::to_writer`].
    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(self.write_len());
        self.to_writer(&mut buf)?;
        Ok(buf)
    }
}

impl<T: Serialize> Serialize for [T] {
    fn to_writer<W: Write>(&self, writer: &mut W) -> Result<()> {
        self.iter().try_for_each(|x| x.to_writer(writer))
    }

    fn write_len(&self) -> usize {
        self.iter()
            .map(Serialize::write_len)
            .fold(0, usize::saturating_add)
    }
}

impl<T: Serialize> Serialize for Vec<T> {
    fn to_writer<W: Write>(&self, writer: &mut W) -> Result<()> {
        self.as_slice().to_writer(writer)
    }

    fn write_len(&self) -> usize {
        self.as_slice().write_len()
    }
}

impl<T: Serialize + ?Sized> Serialize for &T {
    fn to_writer<W: Write>(&self, writer: &mut W) -> Result<()> {
        (**self).to_writer(writer)
    }

    fn write_len(&self) -> usize {
        (**self).write_len()
    }
}
