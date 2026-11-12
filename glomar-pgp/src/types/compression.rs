//! Compression algorithms (RFC 9580 §9.4).

use crate::util::code_enum;

code_enum! {
    /// A compression algorithm.
    #[non_exhaustive]
    pub enum CompressionAlgorithm {
        /// No compression.
        Uncompressed = 0,
        /// Raw DEFLATE (RFC 1951).
        ZIP = 1,
        /// ZLIB (RFC 1950).
        ZLIB = 2,
        /// BZip2. Recognized, but not supported.
        BZip2 = 3,
        /// GnuPG's private code point 110.
        Private10 = 110,
        ;
        /// Any other algorithm.
        Other(u8),
    }
}
