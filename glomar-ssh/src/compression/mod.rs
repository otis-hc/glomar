//! Compression (RFC 4253 §6.2). `zlib` and OpenSSH's `zlib@openssh.com`
//! negotiate with the `zlib` feature; without it, only `none` does.
//!
//! Compressing before encrypting lets an observer learn how compressible
//! the plaintext is from packet lengths (as CRIME did to TLS), so
//! [`Preferred::DEFAULT`](crate::Preferred::DEFAULT) offers `none` alone
//! and [`Preferred::COMPRESSED`](crate::Preferred::COMPRESSED) opts in.

use crate::Error;

#[cfg(feature = "zlib")]
mod zlib;

crate::names::algorithm_names!(ALL_COMPRESSION_ALGORITHMS: "a compression algorithm");

/// No compression.
pub const NONE: Name = Name("none");
/// zlib (RFC 4253 §6.2), from the first key exchange on.
pub const ZLIB: Name = Name("zlib");
/// zlib from the end of user authentication on (OpenSSH's `PROTOCOL` §1.2),
/// which keeps the decompressor away from unauthenticated peers.
pub const ZLIB_LEGACY: Name = Name("zlib@openssh.com");

/// Every compression algorithm that negotiates.
pub static ALL_COMPRESSION_ALGORITHMS: &[&Name] = &[
    &NONE,
    #[cfg(feature = "zlib")]
    &ZLIB,
    #[cfg(feature = "zlib")]
    &ZLIB_LEGACY,
];

const COMPRESSING: &[(Name, Compression)] = &[
    #[cfg(feature = "zlib")]
    (ZLIB, Compression::Zlib),
    #[cfg(feature = "zlib")]
    (ZLIB_LEGACY, Compression::ZlibOpenSSH),
];

/// A negotiated compression algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Compression {
    /// No compression.
    #[default]
    None,
    /// [`ZLIB`].
    #[cfg(feature = "zlib")]
    #[cfg_attr(docsrs, doc(cfg(feature = "zlib")))]
    Zlib,
    /// [`ZLIB_LEGACY`].
    #[cfg(feature = "zlib")]
    #[cfg_attr(docsrs, doc(cfg(feature = "zlib")))]
    ZlibOpenSSH,
}

impl Compression {
    /// The algorithm `name` names; [`Self::None`] if it isn't supported.
    #[must_use]
    pub fn new(name: &Name) -> Self {
        COMPRESSING
            .iter()
            .find(|(n, _)| n == name)
            .map_or(Self::None, |&(_, c)| c)
    }

    /// Whether it starts only once the user is authenticated.
    #[must_use]
    pub const fn is_deferred(&self) -> bool {
        match self {
            Self::None => false,
            #[cfg(feature = "zlib")]
            Self::Zlib => false,
            #[cfg(feature = "zlib")]
            Self::ZlibOpenSSH => true,
        }
    }
}

/// One direction of a compression algorithm: deflating or inflating.
pub(crate) trait Codec: Sized {
    /// A fresh context; `None` without the `zlib` feature.
    fn start() -> Option<Self>;

    fn run(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error>;
}

#[cfg(feature = "zlib")]
pub(crate) use zlib::{Deflate, Inflate};

/// Without the `zlib` feature only `none` negotiates, so no codec starts.
#[cfg(not(feature = "zlib"))]
pub(crate) struct Never;

#[cfg(not(feature = "zlib"))]
pub(crate) type Deflate = Never;
#[cfg(not(feature = "zlib"))]
pub(crate) type Inflate = Never;

#[cfg(not(feature = "zlib"))]
impl Codec for Never {
    fn start() -> Option<Self> {
        None
    }

    fn run(&mut self, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Inconsistent)
    }
}

/// One direction's compression. Each `NEWKEYS` starts a fresh context
/// (RFC 4253 §6.2).
pub(crate) struct Stream<C> {
    algorithm: Compression,
    codec: Option<C>,
}

impl<C: Codec> Stream<C> {
    pub(crate) const fn none() -> Self {
        Self {
            algorithm: Compression::None,
            codec: None,
        }
    }

    /// Switches to `algorithm` at `NEWKEYS`.
    pub(crate) fn rekey(&mut self, algorithm: Compression, authenticated: bool) {
        self.algorithm = algorithm;
        self.codec = None;
        if authenticated || !algorithm.is_deferred() {
            self.start();
        }
    }

    /// Starts a deferred algorithm.
    pub(crate) fn authenticated(&mut self) {
        if self.codec.is_none() {
            self.start();
        }
    }

    fn start(&mut self) {
        if self.algorithm != Compression::None {
            self.codec = C::start();
        }
    }

    /// The payload, transformed; `None` if it passes unchanged.
    pub(crate) fn run(&mut self, payload: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.codec.as_mut().map(|c| c.run(payload)).transpose()
    }
}
