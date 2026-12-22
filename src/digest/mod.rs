//! Hash functions and XOFs.
//!
//! SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256 (FIPS
//! 180-4), and SHA3-224/256/384/512 (FIPS 202). SHA-1 is there for legacy
//! protocols only, as [`SHA1_FOR_LEGACY_USE_ONLY`]. [`KECCAK224`],
//! [`KECCAK256`], [`KECCAK384`] and [`KECCAK512`] are the pre-standard Keccak
//! (Ethereum uses Keccak-256), which `aws-lc-rs` has only behind its
//! `unstable` feature. [`BLAKE2B_256`], [`BLAKE2B_512`] and [`BLAKE2S_256`]
//! are unkeyed BLAKE2 (RFC 7693); [`blake2`](crate::blake2) has keys and
//! other lengths.
//!
//! [`Sha1CheckedContext`] is SHA-1 that refuses the near-collision blocks
//! of known attacks, as Git hashes objects.
//!
//! [`ASCON_HASH256`] is Ascon-Hash256 (SP 800-232), for constrained devices;
//! [`AsconXofContext`] does its XOFs, Ascon-XOF128 and Ascon-CXOF128.
//!
//! [`SM3`] is the Chinese national hash (GB/T 32905-2016), for SM2
//! signatures and RFC 8998's TLS suites.
//!
//! [`STREEBOG_256`] and [`STREEBOG_512`] are the Russian national hash (GOST
//! R 34.11-2012, RFC 6986), for GOST R 34.10-2012 signatures and RFC 9367's
//! TLS suites.
//!
//! [`MD5_FOR_LEGACY_USE_ONLY`] and [`RIPEMD160`] are for reading what older
//! protocols wrote (OpenPGP v3 and v4 keys and signatures, X.509, RADIUS);
//! see the warning on each.
//!
//! [`XofContext`] does SHAKE128/256 (FIPS 202), cSHAKE128/256 (SP 800-185)
//! and TurboSHAKE128/256 (RFC 9861). [`ParallelXofContext`] runs 4 or 8
//! SHAKE computations at once, in SIMD lanes.
//!
//! # Example
//!
//! ```
//! use glomar::digest;
//!
//! let one_shot = digest::digest(&digest::SHA256, b"hello, world");
//!
//! let mut ctx = digest::Context::new(&digest::SHA256);
//! ctx.update(b"hello");
//! ctx.update(b", world");
//! assert_eq!(one_shot.as_ref(), ctx.finish().as_ref());
//! ```

mod ascon;
mod checked;
mod parallel;
pub(crate) mod xof;

pub use ascon::{AsconXofContext, AsconXofReader};
pub use checked::{Sha1CheckedContext, sha1_checked};
pub use parallel::{ParallelXofContext, ParallelXofReader};
pub use xof::{SHAKE128, SHAKE256, XofAlgorithm, XofContext, XofReader};

use crate::ascon::hash::Sponge as AsconSponge;
use crate::blake2::engine::{Blake2b, Blake2s};
use crate::gost::streebog::Streebog;
use crate::keccak::sponge::{KECCAK_SUFFIX, SHA3_SUFFIX, Sponge, rate};
use crate::md5::Md5;
use crate::platform::array::copy;
use crate::ripemd160::Ripemd160;
use crate::sha1::Sha1;
use crate::sha2::{self, Sha256, Sha512};
use crate::sm3::Sm3;
use core::fmt;

/// The longest output of any [`Algorithm`] (SHA-512), in bytes.
pub const MAX_OUTPUT_LEN: usize = 64;

/// The longest block of any [`Algorithm`] (the SHA3-224 rate), in bytes.
pub const MAX_BLOCK_LEN: usize = SHA3_224_RATE;

/// The longest [`Algorithm::chaining_len`], in bytes.
pub const MAX_CHAINING_LEN: usize = MAX_OUTPUT_LEN;

/// The output length of [`MD5_FOR_LEGACY_USE_ONLY`], in bytes.
pub const MD5_OUTPUT_LEN: usize = 16;
/// The output length of [`RIPEMD160`], in bytes.
pub const RIPEMD160_OUTPUT_LEN: usize = 20;
/// The output length of [`SHA1_FOR_LEGACY_USE_ONLY`], in bytes.
pub const SHA1_OUTPUT_LEN: usize = 20;
/// The output length of [`SHA224`], in bytes.
pub const SHA224_OUTPUT_LEN: usize = 28;
/// The output length of [`SHA256`], in bytes.
pub const SHA256_OUTPUT_LEN: usize = 32;
/// The output length of [`SHA384`], in bytes.
pub const SHA384_OUTPUT_LEN: usize = 48;
/// The output length of [`SHA512`], in bytes.
pub const SHA512_OUTPUT_LEN: usize = 64;
/// The output length of [`SHA512_256`], in bytes.
pub const SHA512_256_OUTPUT_LEN: usize = 32;
/// The output length of [`SHA3_224`], in bytes.
pub const SHA3_224_OUTPUT_LEN: usize = 28;
/// The output length of [`SHA3_256`], in bytes.
pub const SHA3_256_OUTPUT_LEN: usize = 32;
/// The output length of [`SHA3_384`], in bytes.
pub const SHA3_384_OUTPUT_LEN: usize = 48;
/// The output length of [`SHA3_512`], in bytes.
pub const SHA3_512_OUTPUT_LEN: usize = 64;
/// The output length of [`KECCAK224`], in bytes.
pub const KECCAK224_OUTPUT_LEN: usize = 28;
/// The output length of [`KECCAK256`], in bytes.
pub const KECCAK256_OUTPUT_LEN: usize = 32;
/// The output length of [`KECCAK384`], in bytes.
pub const KECCAK384_OUTPUT_LEN: usize = 48;
/// The output length of [`KECCAK512`], in bytes.
pub const KECCAK512_OUTPUT_LEN: usize = 64;
/// The output length of [`BLAKE2B_256`], in bytes.
pub const BLAKE2B_256_OUTPUT_LEN: usize = 32;
/// The output length of [`BLAKE2B_512`], in bytes.
pub const BLAKE2B_512_OUTPUT_LEN: usize = 64;
/// The output length of [`BLAKE2S_256`], in bytes.
pub const BLAKE2S_256_OUTPUT_LEN: usize = 32;
/// The output length of [`SM3`], in bytes.
pub const SM3_OUTPUT_LEN: usize = 32;
/// The output length of [`STREEBOG_256`], in bytes.
pub const STREEBOG_256_OUTPUT_LEN: usize = 32;
/// The output length of [`STREEBOG_512`], in bytes.
pub const STREEBOG_512_OUTPUT_LEN: usize = 64;
/// The output length of [`ASCON_HASH256`], in bytes.
pub const ASCON_HASH256_OUTPUT_LEN: usize = 32;

const SHA3_224_RATE: usize = rate(SHA3_224_OUTPUT_LEN);
const SHA3_256_RATE: usize = rate(SHA3_256_OUTPUT_LEN);
const SHA3_384_RATE: usize = rate(SHA3_384_OUTPUT_LEN);
const SHA3_512_RATE: usize = rate(SHA3_512_OUTPUT_LEN);

/// A hash algorithm.
pub struct Algorithm {
    id: Id,
    name: &'static str,
    output_len: usize,
    block_len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Id {
    Md5,
    Ripemd160,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Keccak224,
    Keccak256,
    Keccak384,
    Keccak512,
    Blake2b256,
    Blake2b512,
    Blake2s256,
    AsconHash256,
    Sm3,
    Streebog256,
    Streebog512,
}

impl Algorithm {
    /// The digest length in bytes.
    #[must_use]
    pub const fn output_len(&self) -> usize {
        self.output_len
    }

    /// The block (or, for SHA-3, rate) length in bytes.
    #[must_use]
    pub const fn block_len(&self) -> usize {
        self.block_len
    }

    /// The length of the SHA-1/SHA-2 chaining value in bytes, as in `ring`.
    /// SHA-3 reports its output length, as `aws-lc-rs` does.
    #[must_use]
    pub const fn chaining_len(&self) -> usize {
        match self.id {
            Id::Sha224 | Id::Sha256 => SHA256_OUTPUT_LEN,
            Id::Sha384 | Id::Sha512 | Id::Sha512_224 | Id::Sha512_256 => SHA512_OUTPUT_LEN,
            Id::Blake2b256 | Id::Blake2b512 => Blake2b::MAX_LEN,
            Id::Blake2s256 => Blake2s::MAX_LEN,
            _ => self.output_len,
        }
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

macro_rules! algorithm {
    ($(#[$doc:meta])* $name:ident, $id:ident, $output:expr, $block:expr) => {
        $(#[$doc])*
        pub static $name: Algorithm = Algorithm {
            id: Id::$id,
            name: stringify!($name),
            output_len: $output,
            block_len: $block,
        };

        const _: () = assert!($output <= MAX_OUTPUT_LEN && $block <= MAX_BLOCK_LEN);
    };
}

algorithm!(
    /// MD5 (RFC 1321). Not in `ring` or `aws-lc-rs`.
    ///
    /// # Security
    ///
    /// **Broken.** Collisions take seconds on a laptop, and chosen-prefix
    /// collisions forged a rogue CA certificate in 2008 and Flame's
    /// Microsoft code-signing certificate in 2012. Never sign with it, name
    /// content by it, or hash anything an attacker can influence. Use it
    /// only where a legacy protocol requires it and a collision gains an
    /// attacker nothing. HMAC-MD5 is not broken the same way (RFC 6151).
    MD5_FOR_LEGACY_USE_ONLY,
    Md5,
    MD5_OUTPUT_LEN,
    64
);
algorithm!(
    /// RIPEMD-160 (ISO/IEC 10118-3), as in OpenPGP v4 signatures and
    /// Bitcoin addresses. Not in `ring` or `aws-lc-rs`.
    ///
    /// # Security
    ///
    /// **Legacy.** Not broken, but its 160 bits give only 80-bit collision
    /// resistance, below SP 800-131A's 112-bit floor, and RFC 9580 forbids
    /// it in new OpenPGP signatures. Use it only to verify what older
    /// software produced; prefer [`SHA256`] or [`SHA3_256`].
    RIPEMD160,
    Ripemd160,
    RIPEMD160_OUTPUT_LEN,
    64
);
algorithm!(
    /// SHA-1 (FIPS 180-4), broken for collision resistance: only for
    /// legacy protocols that require it, such as HMAC-SHA-1.
    SHA1_FOR_LEGACY_USE_ONLY,
    Sha1,
    SHA1_OUTPUT_LEN,
    64
);
algorithm!(
    /// SHA-224 (FIPS 180-4).
    SHA224,
    Sha224,
    SHA224_OUTPUT_LEN,
    64
);
algorithm!(
    /// SHA-256 (FIPS 180-4).
    SHA256,
    Sha256,
    SHA256_OUTPUT_LEN,
    64
);
algorithm!(
    /// SHA-384 (FIPS 180-4).
    SHA384,
    Sha384,
    SHA384_OUTPUT_LEN,
    128
);
algorithm!(
    /// SHA-512 (FIPS 180-4).
    SHA512,
    Sha512,
    SHA512_OUTPUT_LEN,
    128
);
algorithm!(
    /// SHA-512/224 (FIPS 180-4).
    SHA512_224,
    Sha512_224,
    28,
    128
);
algorithm!(
    /// SHA-512/256 (FIPS 180-4).
    SHA512_256,
    Sha512_256,
    SHA512_256_OUTPUT_LEN,
    128
);
algorithm!(
    /// SHA3-224 (FIPS 202).
    SHA3_224,
    Sha3_224,
    SHA3_224_OUTPUT_LEN,
    SHA3_224_RATE
);
algorithm!(
    /// SHA3-256 (FIPS 202).
    SHA3_256,
    Sha3_256,
    SHA3_256_OUTPUT_LEN,
    SHA3_256_RATE
);
algorithm!(
    /// SHA3-384 (FIPS 202).
    SHA3_384,
    Sha3_384,
    SHA3_384_OUTPUT_LEN,
    SHA3_384_RATE
);
algorithm!(
    /// SHA3-512 (FIPS 202).
    SHA3_512,
    Sha3_512,
    SHA3_512_OUTPUT_LEN,
    SHA3_512_RATE
);
algorithm!(
    /// Keccak-224, the pre-standard Keccak.
    ///
    /// Not SHA3-224: it pads with `0x01` rather than FIPS 202's `0x06`, so
    /// the digests differ. Prefer [`SHA3_224`] unless a protocol requires it.
    KECCAK224,
    Keccak224,
    KECCAK224_OUTPUT_LEN,
    SHA3_224_RATE
);
algorithm!(
    /// Keccak-256, the pre-standard Keccak used by Ethereum.
    ///
    /// Not SHA3-256: it pads with `0x01` rather than FIPS 202's `0x06`, so
    /// the digests differ. Prefer [`SHA3_256`] outside Ethereum.
    KECCAK256,
    Keccak256,
    KECCAK256_OUTPUT_LEN,
    SHA3_256_RATE
);
algorithm!(
    /// Keccak-384, the pre-standard Keccak.
    ///
    /// Not SHA3-384: it pads with `0x01` rather than FIPS 202's `0x06`, so
    /// the digests differ. Prefer [`SHA3_384`] unless a protocol requires it.
    KECCAK384,
    Keccak384,
    KECCAK384_OUTPUT_LEN,
    SHA3_384_RATE
);
algorithm!(
    /// Keccak-512, the pre-standard Keccak.
    ///
    /// Not SHA3-512: it pads with `0x01` rather than FIPS 202's `0x06`, so
    /// the digests differ. Prefer [`SHA3_512`] unless a protocol requires it.
    KECCAK512,
    Keccak512,
    KECCAK512_OUTPUT_LEN,
    SHA3_512_RATE
);
algorithm!(
    /// BLAKE2b-256 (RFC 7693), unkeyed. Not in `ring` or `aws-lc-rs`.
    BLAKE2B_256,
    Blake2b256,
    BLAKE2B_256_OUTPUT_LEN,
    Blake2b::BLOCK_LEN
);
algorithm!(
    /// BLAKE2b-512 (RFC 7693), unkeyed. Not in `ring` or `aws-lc-rs`.
    BLAKE2B_512,
    Blake2b512,
    BLAKE2B_512_OUTPUT_LEN,
    Blake2b::BLOCK_LEN
);
algorithm!(
    /// BLAKE2s-256 (RFC 7693), unkeyed. Not in `ring` or `aws-lc-rs`.
    BLAKE2S_256,
    Blake2s256,
    BLAKE2S_256_OUTPUT_LEN,
    Blake2s::BLOCK_LEN
);
algorithm!(
    /// Ascon-Hash256 (NIST SP 800-232 §5.1). Its block length is the
    /// 8-byte rate. Not in `ring` or `aws-lc-rs`.
    ASCON_HASH256,
    AsconHash256,
    ASCON_HASH256_OUTPUT_LEN,
    8
);

algorithm!(
    /// SM3 (GB/T 32905-2016, ISO/IEC 10118-3:2018), as SM2 and RFC 8998's
    /// TLS 1.3 suites use it. Not in `ring` or `aws-lc-rs`.
    SM3,
    Sm3,
    SM3_OUTPUT_LEN,
    64
);

algorithm!(
    /// Streebog-256 (GOST R 34.11-2012, RFC 6986). Not in `ring` or
    /// `aws-lc-rs`.
    ///
    /// The digest is in the byte order every implementation and protocol
    /// uses; RFC 6986 prints its examples the other way around.
    STREEBOG_256,
    Streebog256,
    STREEBOG_256_OUTPUT_LEN,
    64
);
algorithm!(
    /// Streebog-512 (GOST R 34.11-2012, RFC 6986), in the byte order of
    /// [`STREEBOG_256`]. Not in `ring` or `aws-lc-rs`.
    STREEBOG_512,
    Streebog512,
    STREEBOG_512_OUTPUT_LEN,
    64
);

/// The largest variant of [`State`].
const STATE_LEN: usize = {
    let (sponge, blake2b) = (size_of::<Sponge<SHA3_224_RATE>>(), size_of::<Blake2b>());
    if sponge > blake2b { sponge } else { blake2b }
};

/// Every variant fills [`STATE_LEN`] with initialised bytes: a shorter one
/// would leave its tail uninitialised, and each move would carry stale stack
/// (such as the SHA-1 schedule of an HMAC key) into it, past `Drop`. The
/// `u64` tag leaves no padding before the payload.
#[derive(Clone)]
#[repr(u64)]
enum State {
    Md5 {
        hash: Md5,
        _fill: [u8; STATE_LEN - size_of::<Md5>()],
    },
    Ripemd160 {
        hash: Ripemd160,
        _fill: [u8; STATE_LEN - size_of::<Ripemd160>()],
    },
    Sha1 {
        hash: Sha1,
        _fill: [u8; STATE_LEN - size_of::<Sha1>()],
    },
    Sha256 {
        hash: Sha256,
        _fill: [u8; STATE_LEN - size_of::<Sha256>()],
    },
    Sha512 {
        hash: Sha512,
        _fill: [u8; STATE_LEN - size_of::<Sha512>()],
    },
    Sha3_224 {
        hash: Sponge<SHA3_224_RATE>,
        _fill: [u8; STATE_LEN - size_of::<Sponge<SHA3_224_RATE>>()],
    },
    Sha3_256 {
        hash: Sponge<SHA3_256_RATE>,
        _fill: [u8; STATE_LEN - size_of::<Sponge<SHA3_256_RATE>>()],
    },
    Sha3_384 {
        hash: Sponge<SHA3_384_RATE>,
        _fill: [u8; STATE_LEN - size_of::<Sponge<SHA3_384_RATE>>()],
    },
    Sha3_512 {
        hash: Sponge<SHA3_512_RATE>,
        _fill: [u8; STATE_LEN - size_of::<Sponge<SHA3_512_RATE>>()],
    },
    Blake2b {
        hash: Blake2b,
        _fill: [u8; STATE_LEN - size_of::<Blake2b>()],
    },
    Blake2s {
        hash: Blake2s,
        _fill: [u8; STATE_LEN - size_of::<Blake2s>()],
    },
    AsconHash256 {
        hash: AsconSponge,
        _fill: [u8; STATE_LEN - size_of::<AsconSponge>()],
    },
    Sm3 {
        hash: Sm3,
        _fill: [u8; STATE_LEN - size_of::<Sm3>()],
    },
    Streebog {
        hash: Streebog,
        _fill: [u8; STATE_LEN - size_of::<Streebog>()],
    },
}

const _: () = assert!(size_of::<State>() == size_of::<u64>() + STATE_LEN);

/// An in-progress hash computation.
#[derive(Clone)]
pub struct Context {
    algorithm: &'static Algorithm,
    state: State,
}

impl Context {
    /// Starts hashing with `algorithm`.
    #[must_use]
    pub const fn new(algorithm: &'static Algorithm) -> Self {
        let state = match algorithm.id {
            Id::Md5 => State::Md5 {
                hash: Md5::new(),
                _fill: [0; _],
            },
            Id::Ripemd160 => State::Ripemd160 {
                hash: Ripemd160::new(),
                _fill: [0; _],
            },
            Id::Sha1 => State::Sha1 {
                hash: Sha1::new(),
                _fill: [0; _],
            },
            Id::Sha224 => State::Sha256 {
                hash: Sha256::new(sha2::SHA224_IV),
                _fill: [0; _],
            },
            Id::Sha256 => State::Sha256 {
                hash: Sha256::new(sha2::SHA256_IV),
                _fill: [0; _],
            },
            Id::Sha384 => State::Sha512 {
                hash: Sha512::new(sha2::SHA384_IV),
                _fill: [0; _],
            },
            Id::Sha512 => State::Sha512 {
                hash: Sha512::new(sha2::SHA512_IV),
                _fill: [0; _],
            },
            Id::Sha512_224 => State::Sha512 {
                hash: Sha512::new(sha2::SHA512_224_IV),
                _fill: [0; _],
            },
            Id::Sha512_256 => State::Sha512 {
                hash: Sha512::new(sha2::SHA512_256_IV),
                _fill: [0; _],
            },
            Id::Sha3_224 | Id::Keccak224 => State::Sha3_224 {
                hash: Sponge::new(),
                _fill: [0; _],
            },
            Id::Sha3_256 | Id::Keccak256 => State::Sha3_256 {
                hash: Sponge::new(),
                _fill: [0; _],
            },
            Id::Sha3_384 | Id::Keccak384 => State::Sha3_384 {
                hash: Sponge::new(),
                _fill: [0; _],
            },
            Id::Sha3_512 | Id::Keccak512 => State::Sha3_512 {
                hash: Sponge::new(),
                _fill: [0; _],
            },
            Id::Blake2b256 | Id::Blake2b512 => State::Blake2b {
                hash: Blake2b::unkeyed(algorithm.output_len),
                _fill: [0; _],
            },
            Id::Blake2s256 => State::Blake2s {
                hash: Blake2s::unkeyed(algorithm.output_len),
                _fill: [0; _],
            },
            Id::AsconHash256 => State::AsconHash256 {
                hash: AsconSponge::hash256(),
                _fill: [0; _],
            },
            Id::Sm3 => State::Sm3 {
                hash: Sm3::new(),
                _fill: [0; _],
            },
            Id::Streebog256 => State::Streebog {
                hash: Streebog::new_256(),
                _fill: [0; _],
            },
            Id::Streebog512 => State::Streebog {
                hash: Streebog::new_512(),
                _fill: [0; _],
            },
        };
        Self { algorithm, state }
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        let _dit = crate::platform::dit::enable();
        match &mut self.state {
            State::Md5 { hash: s, .. } => s.update(data),
            State::Ripemd160 { hash: s, .. } => s.update(data),
            State::Sha1 { hash: s, .. } => s.update(data),
            State::Sha256 { hash: s, .. } => s.update(data),
            State::Sha512 { hash: s, .. } => s.update(data),
            State::Sha3_224 { hash: s, .. } => s.update(data),
            State::Sha3_256 { hash: s, .. } => s.update(data),
            State::Sha3_384 { hash: s, .. } => s.update(data),
            State::Sha3_512 { hash: s, .. } => s.update(data),
            State::Blake2b { hash: s, .. } => s.update(data),
            State::Blake2s { hash: s, .. } => s.update(data),
            State::AsconHash256 { hash: s, .. } => s.update(data),
            State::Sm3 { hash: s, .. } => s.update(data),
            State::Streebog { hash: s, .. } => s.update(data),
        }
    }

    /// Finishes the computation.
    #[must_use]
    pub fn finish(self) -> Digest {
        let _dit = crate::platform::dit::enable();
        let mut value = [0; MAX_OUTPUT_LEN];
        let sha3_suffix = self.sha3_suffix();
        match self.state {
            State::Md5 { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Ripemd160 { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Sha1 { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Sha256 { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Sha512 { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Sha3_224 { hash: s, .. } => s.finish(sha3_suffix).squeeze(&mut value),
            State::Sha3_256 { hash: s, .. } => s.finish(sha3_suffix).squeeze(&mut value),
            State::Sha3_384 { hash: s, .. } => s.finish(sha3_suffix).squeeze(&mut value),
            State::Sha3_512 { hash: s, .. } => s.finish(sha3_suffix).squeeze(&mut value),
            State::Blake2b { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Blake2s { hash: s, .. } => copy(&mut value, &s.finish()),
            State::AsconHash256 { hash: s, .. } => copy(&mut value, &s.finish_hash256()),
            State::Sm3 { hash: s, .. } => copy(&mut value, &s.finish()),
            State::Streebog { hash: s, .. } => copy(&mut value, &s.finish()),
        }
        self.algorithm.digest(value)
    }

    /// The digest of the input so far and then `data`, leaving `self` as it
    /// is. Copies only the hash engine, not the whole [`State`]: HMAC
    /// finishes its two precomputed states this way.
    pub(crate) fn digest_with(&self, data: &[u8]) -> Digest {
        macro_rules! with_data {
            ($engine:expr) => {{
                let mut engine = $engine.clone();
                engine.update(data);
                engine
            }};
        }
        let _dit = crate::platform::dit::enable();
        let mut value = [0; MAX_OUTPUT_LEN];
        let sha3_suffix = self.sha3_suffix();
        match &self.state {
            State::Md5 { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Ripemd160 { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Sha1 { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Sha256 { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Sha512 { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Sha3_224 { hash: s, .. } => {
                with_data!(s).finish(sha3_suffix).squeeze(&mut value);
            }
            State::Sha3_256 { hash: s, .. } => {
                with_data!(s).finish(sha3_suffix).squeeze(&mut value);
            }
            State::Sha3_384 { hash: s, .. } => {
                with_data!(s).finish(sha3_suffix).squeeze(&mut value);
            }
            State::Sha3_512 { hash: s, .. } => {
                with_data!(s).finish(sha3_suffix).squeeze(&mut value);
            }
            State::Blake2b { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Blake2s { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::AsconHash256 { hash: s, .. } => {
                copy(&mut value, &with_data!(s).finish_hash256());
            }
            State::Sm3 { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
            State::Streebog { hash: s, .. } => copy(&mut value, &with_data!(s).finish()),
        }
        self.algorithm.digest(value)
    }

    const fn sha3_suffix(&self) -> u8 {
        match self.algorithm.id {
            Id::Keccak224 | Id::Keccak256 | Id::Keccak384 | Id::Keccak512 => KECCAK_SUFFIX,
            _ => SHA3_SUFFIX,
        }
    }

    /// The algorithm in use.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl Algorithm {
    /// `value` as this algorithm's digest. Bytes past `output_len` are never
    /// exposed, but are zeroed so that `Digest` equality and copies do not
    /// depend on discarded state.
    fn digest(&'static self, mut value: [u8; MAX_OUTPUT_LEN]) -> Digest {
        value.iter_mut().skip(self.output_len).for_each(|b| *b = 0);
        Digest {
            value,
            algorithm: self,
        }
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("algorithm", self.algorithm)
            .finish_non_exhaustive()
    }
}

/// A computed digest.
#[derive(Clone, Copy)]
pub struct Digest {
    value: [u8; MAX_OUTPUT_LEN],
    algorithm: &'static Algorithm,
}

impl Digest {
    /// A digest from `digest`, a value computed elsewhere with `algorithm`.
    /// Nothing checks that it is one.
    ///
    /// # Errors
    ///
    /// [`Unspecified`](crate::error::Unspecified) if `digest` is not
    /// `algorithm.output_len()` bytes.
    pub fn import_less_safe(
        digest: &[u8],
        algorithm: &'static Algorithm,
    ) -> Result<Self, crate::error::Unspecified> {
        if digest.len() != algorithm.output_len {
            return Err(crate::error::Unspecified);
        }
        let mut value = [0; MAX_OUTPUT_LEN];
        copy(&mut value, digest);
        Ok(Self { value, algorithm })
    }

    /// The algorithm that produced this digest.
    #[must_use]
    pub const fn algorithm(&self) -> &'static Algorithm {
        self.algorithm
    }
}

impl crate::platform::zeroize::Zeroize for Digest {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        self.value
            .get(..self.algorithm.output_len)
            .unwrap_or_default()
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}:", self.algorithm)?;
        self.as_ref().iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Hashes `data` in one call.
#[must_use]
pub fn digest(algorithm: &'static Algorithm, data: &[u8]) -> Digest {
    let mut ctx = Context::new(algorithm);
    ctx.update(data);
    ctx.finish()
}

#[cfg(test)]
mod tests;
