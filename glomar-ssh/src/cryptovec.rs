//! A byte buffer wiped on drop, as russh's `CryptoVec`.

use core::fmt;
use core::ops::{Deref, DerefMut};

use glomar::zeroize::Zeroizing;

/// A byte vector zeroed when dropped or cleared. Unlike russh's, its memory
/// isn't locked into RAM, and `==` takes time independent of its contents.
#[derive(Clone, Default)]
pub struct CryptoVec(Zeroizing<Vec<u8>>);

impl PartialEq for CryptoVec {
    fn eq(&self, other: &Self) -> bool {
        glomar::constant_time::verify_slices_are_equal(self, other).is_ok()
    }
}

impl Eq for CryptoVec {}

impl CryptoVec {
    /// An empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty buffer with room for `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    /// `n` zero bytes.
    #[must_use]
    pub fn new_zeroed(n: usize) -> Self {
        Self(Zeroizing::new(vec![0; n]))
    }

    /// A copy of `s`.
    #[must_use]
    pub fn from_slice(s: &[u8]) -> Self {
        Self(Zeroizing::new(s.to_vec()))
    }

    /// The length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it's empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Appends one byte.
    pub fn push(&mut self, byte: u8) {
        self.grow(1);
        self.0.push(byte);
    }

    /// Appends `s`.
    pub fn extend(&mut self, s: &[u8]) {
        self.grow(s.len());
        self.0.extend_from_slice(s);
    }

    /// Resizes to `size`, zero-filling.
    pub fn resize(&mut self, size: usize) {
        self.grow(size.saturating_sub(self.0.len()));
        self.0.resize(size, 0);
    }

    /// Wipes and empties it.
    pub fn clear(&mut self) {
        glomar::zeroize::Zeroize::zeroize(&mut *self.0);
    }

    /// Reserves room for `extra` more bytes without leaving a copy of the
    /// old contents behind in a freed allocation.
    fn grow(&mut self, extra: usize) {
        let needed = self.0.len().saturating_add(extra);
        if needed > self.0.capacity() {
            let mut bigger = Vec::with_capacity(needed.max(self.0.capacity().saturating_mul(2)));
            bigger.extend_from_slice(&self.0);
            self.0 = Zeroizing::new(bigger);
        }
    }
}

impl fmt::Debug for CryptoVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CryptoVec({} bytes)", self.0.len())
    }
}

impl Deref for CryptoVec {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for CryptoVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl AsRef<[u8]> for CryptoVec {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for CryptoVec {
    fn from(v: Vec<u8>) -> Self {
        Self(Zeroizing::new(v))
    }
}

impl From<&[u8]> for CryptoVec {
    fn from(s: &[u8]) -> Self {
        Self::from_slice(s)
    }
}

impl From<&str> for CryptoVec {
    fn from(s: &str) -> Self {
        Self::from_slice(s.as_bytes())
    }
}

impl From<String> for CryptoVec {
    fn from(s: String) -> Self {
        Self::from(s.into_bytes())
    }
}
