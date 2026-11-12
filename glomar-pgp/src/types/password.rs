//! Passwords for locked keys and messages.

use std::fmt;

use zeroize::Zeroizing;

/// A password, given now or asked for when needed.
pub enum Password {
    /// Asked for on each use.
    Dynamic(Box<dyn Fn() -> Zeroizing<Vec<u8>> + Send + Sync>),
    /// Given up front.
    Static(Zeroizing<Vec<u8>>),
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dynamic(_) => "Dynamic(Box<Fn>)",
            Self::Static(_) => "Static(***)",
        })
    }
}

impl Password {
    /// The empty password, for unlocked keys.
    #[must_use]
    pub fn empty() -> Self {
        Self::Static(Zeroizing::new(Vec::new()))
    }

    /// The password's octets.
    #[must_use]
    pub fn read(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Dynamic(f) => f(),
            Self::Static(s) => s.clone(),
        }
    }
}

impl Default for Password {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<String> for Password {
    fn from(value: String) -> Self {
        Self::Static(Zeroizing::new(value.into_bytes()))
    }
}

impl From<&str> for Password {
    fn from(value: &str) -> Self {
        Self::Static(Zeroizing::new(value.as_bytes().to_vec()))
    }
}

impl From<&[u8]> for Password {
    fn from(value: &[u8]) -> Self {
        Self::Static(Zeroizing::new(value.to_vec()))
    }
}

impl<F: Fn() -> Zeroizing<Vec<u8>> + Send + Sync + 'static> From<F> for Password {
    fn from(f: F) -> Self {
        Self::Dynamic(Box::new(f))
    }
}
