use glomar::{digest, hmac};
use rustls::crypto::{self, hash::HashAlgorithm};

pub(crate) static SHA256: Hash = Hash(&digest::SHA256, HashAlgorithm::SHA256);
pub(crate) static SHA384: Hash = Hash(&digest::SHA384, HashAlgorithm::SHA384);
/// TLS's `HashAlgorithm` registry has no Ascon-Hash256, so this takes a
/// private-use value: rustls only compares it, to keep transcripts and
/// resumption apart from SHA-256's.
pub(crate) static ASCON_HASH256: Hash = Hash(&digest::ASCON_HASH256, HashAlgorithm::Unknown(0xe0));
/// SM3 has no `HashAlgorithm` either (RFC 8998 is TLS 1.3 only); likewise.
pub(crate) static SM3: Hash = Hash(&digest::SM3, HashAlgorithm::Unknown(0xe1));
/// Nor has Streebog-256 (RFC 9367 is TLS 1.3 only).
pub(crate) static STREEBOG_256: Hash = Hash(&digest::STREEBOG_256, HashAlgorithm::Unknown(0xe2));

pub(crate) static HMAC_SHA256: Hmac = Hmac(hmac::HMAC_SHA256);
pub(crate) static HMAC_SHA384: Hmac = Hmac(hmac::HMAC_SHA384);
pub(crate) static HMAC_ASCON_HASH256: Hmac = Hmac(hmac::HMAC_ASCON_HASH256);
pub(crate) static HMAC_SM3: Hmac = Hmac(hmac::HMAC_SM3);
pub(crate) static HMAC_STREEBOG_256: Hmac = Hmac(hmac::HMAC_STREEBOG_256);

pub(crate) struct Hash(&'static digest::Algorithm, HashAlgorithm);

impl crypto::hash::Hash for Hash {
    fn start(&self) -> Box<dyn crypto::hash::Context> {
        Box::new(Context(digest::Context::new(self.0)))
    }

    fn hash(&self, bytes: &[u8]) -> crypto::hash::Output {
        crypto::hash::Output::new(digest::digest(self.0, bytes).as_ref())
    }

    fn output_len(&self) -> usize {
        self.0.output_len()
    }

    fn algorithm(&self) -> HashAlgorithm {
        self.1
    }
}

struct Context(digest::Context);

impl crypto::hash::Context for Context {
    fn fork_finish(&self) -> crypto::hash::Output {
        crypto::hash::Output::new(self.0.clone().finish().as_ref())
    }

    fn fork(&self) -> Box<dyn crypto::hash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> crypto::hash::Output {
        crypto::hash::Output::new(self.0.finish().as_ref())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

pub(crate) struct Hmac(hmac::Algorithm);

impl crypto::hmac::Hmac for Hmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn crypto::hmac::Key> {
        Box::new(Key(hmac::Key::new(self.0, key)))
    }

    fn hash_output_len(&self) -> usize {
        self.0.digest_algorithm().output_len()
    }
}

struct Key(hmac::Key);

impl crypto::hmac::Key for Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> crypto::hmac::Tag {
        let mut ctx = hmac::Context::with_key(&self.0);
        ctx.update(first);
        for part in middle {
            ctx.update(part);
        }
        ctx.update(last);
        crypto::hmac::Tag::new(ctx.sign().as_ref())
    }

    fn tag_len(&self) -> usize {
        self.0.algorithm().digest_algorithm().output_len()
    }
}
