//! Counter nonce sequences (RFC 5116 §3.2), API-compatible with
//! `aws_lc_rs::aead::nonce_sequence`.

use super::{NONCE_LEN, Nonce, NonceSequence};
use crate::error::Unspecified;

/// A counter sequence: each nonce is a fixed identifier, then a big-endian
/// counter that starts anywhere and wraps. At most `limit` nonces, never
/// more than the counter has values, so none repeats.
macro_rules! counter {
    ($(#[$doc:meta])* $name:ident, $builder:ident, $int:ty, $id_len:literal) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name {
            limit: $int,
            generated: $int,
            identifier: [u8; $id_len],
            counter: $int,
        }

        #[doc = concat!("Builds a [`", stringify!($name), "`].")]
        #[derive(Debug)]
        pub struct $builder {
            limit: $int,
            identifier: [u8; $id_len],
            counter: $int,
        }

        impl Default for $builder {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $builder {
            /// A zero identifier and counter, and the largest limit.
            #[must_use]
            pub const fn new() -> Self {
                Self {
                    limit: <$int>::MAX,
                    identifier: [0; $id_len],
                    counter: 0,
                }
            }

            /// The identifier, which tells sequences under one key apart.
            #[must_use]
            pub fn identifier<T: Into<[u8; $id_len]>>(mut self, identifier: T) -> Self {
                self.identifier = identifier.into();
                self
            }

            /// The first counter value.
            #[must_use]
            pub const fn counter(mut self, counter: $int) -> Self {
                self.counter = counter;
                self
            }

            /// The most nonces the sequence may produce.
            #[must_use]
            pub const fn limit(mut self, limit: $int) -> Self {
                self.limit = limit;
                self
            }

            /// The sequence.
            #[must_use]
            pub const fn build(self) -> $name {
                $name {
                    limit: self.limit,
                    generated: 0,
                    identifier: self.identifier,
                    counter: self.counter,
                }
            }
        }

        impl $name {
            /// The identifier.
            #[must_use]
            pub const fn identifier(&self) -> [u8; $id_len] {
                self.identifier
            }

            /// The next counter value.
            #[must_use]
            pub const fn counter(&self) -> $int {
                self.counter
            }

            /// How many nonces have been produced.
            #[must_use]
            pub const fn generated(&self) -> $int {
                self.generated
            }

            /// The most nonces the sequence may produce.
            #[must_use]
            pub const fn limit(&self) -> $int {
                self.limit
            }
        }

        impl NonceSequence for $name {
            fn advance(&mut self) -> Result<Nonce, Unspecified> {
                if self.generated >= self.limit {
                    return Err(Unspecified);
                }
                self.generated = self.generated.wrapping_add(1);
                let mut nonce = [0; NONCE_LEN];
                let (id, counter) = nonce.split_at_mut($id_len);
                id.copy_from_slice(&self.identifier);
                counter.copy_from_slice(&self.counter.to_be_bytes());
                self.counter = self.counter.wrapping_add(1);
                Ok(Nonce::assume_unique_for_key(nonce))
            }
        }
    };
}

counter!(
    /// A sequence of an 8-byte identifier and a 32-bit counter.
    Counter32,
    Counter32Builder,
    u32,
    8
);
counter!(
    /// A sequence of a 4-byte identifier and a 64-bit counter.
    Counter64,
    Counter64Builder,
    u64,
    4
);
