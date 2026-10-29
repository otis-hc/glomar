//! FIPS 205's addresses (§4.2) and hash functions: `PRF`, `F`, `H`, `T_l`,
//! `PRF_msg` and `H_msg`, for SHAKE (§11.1) and SHA-2 (§11.2.1, §11.2.2).

use crate::digest::{self, SHA256, SHA512};
use crate::hmac;
use crate::keccak::sponge::{RATE_256, SHAKE_SUFFIX, Sponge};

/// A hash output; the first `n` bytes are used.
pub(super) type Node = [u8; 32];

pub(super) const WOTS_HASH: u32 = 0;
pub(super) const WOTS_PK: u32 = 1;
pub(super) const TREE: u32 = 2;
pub(super) const FORS_TREE: u32 = 3;
pub(super) const FORS_ROOTS: u32 = 4;
pub(super) const WOTS_PRF: u32 = 5;
pub(super) const FORS_PRF: u32 = 6;

/// `ADRS` (§4.2), as its eight big-endian words: layer, tree (three
/// words), type, key pair, chain or tree height, hash or tree index.
#[derive(Clone, Copy, Default)]
pub(super) struct Adrs([u32; 8]);

impl Adrs {
    pub(super) const fn set_layer_address(&mut self, layer: u32) {
        self.0[0] = layer;
    }

    /// The tree address is 12 bytes; trees have at most 64-bit indices.
    pub(super) const fn set_tree_address(&mut self, tree: u64) {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = tree.to_be_bytes();
        self.0[1] = 0;
        self.0[2] = u32::from_be_bytes([b0, b1, b2, b3]);
        self.0[3] = u32::from_be_bytes([b4, b5, b6, b7]);
    }

    pub(super) const fn set_type_and_clear(&mut self, kind: u32) {
        self.0[4] = kind;
        self.0[5] = 0;
        self.0[6] = 0;
        self.0[7] = 0;
    }

    /// `ADRS` with type `kind`, its key pair address kept and the words
    /// after it cleared: `setTypeAndClear` then `setKeyPairAddress` of the
    /// old key pair (FIPS 205 Algorithms 6, 8, 14, 17).
    pub(super) const fn keyed(&self, kind: u32) -> Self {
        let mut out = *self;
        out.0[4] = kind;
        out.0[6] = 0;
        out.0[7] = 0;
        out
    }

    pub(super) const fn set_key_pair_address(&mut self, i: u32) {
        self.0[5] = i;
    }

    pub(super) const fn set_chain_address(&mut self, i: u32) {
        self.0[6] = i;
    }

    pub(super) const fn set_tree_height(&mut self, z: u32) {
        self.0[6] = z;
    }

    pub(super) const fn set_hash_address(&mut self, i: u32) {
        self.0[7] = i;
    }

    pub(super) const fn set_tree_index(&mut self, i: u32) {
        self.0[7] = i;
    }

    pub(super) const fn tree_index(&self) -> u32 {
        self.0[7]
    }

    fn bytes(&self) -> [u8; 32] {
        let mut out = [0; 32];
        for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            *o = w.to_be_bytes();
        }
        out
    }

    /// `ADRS^c` (§11.2): bytes 3, 8 to 15, 19, and 20 to 31.
    fn compressed(&self) -> [u8; 22] {
        let full = self.bytes();
        let mut out = [0; 22];
        let parts = [&full[3..4], &full[8..16], &full[19..32]];
        for (o, &b) in out.iter_mut().zip(parts.into_iter().flatten()) {
            *o = b;
        }
        out
    }
}

/// The hash functions for one `PK.seed`.
pub(super) struct Hasher<'a> {
    n: usize,
    pk_seed: &'a [u8],
    sha2: Option<Sha2Prefixes>,
}

/// The SHA-256 and SHA-512 states after `PK.seed || toByte(0, 64 - n)`
/// and `PK.seed || toByte(0, 128 - n)`, a block each, shared by every call.
struct Sha2Prefixes {
    sha256: digest::Context,
    sha512: digest::Context,
}

/// A hash call in progress, after `PK.seed` and `ADRS`.
pub(super) enum Tweak {
    Shake(Sponge<RATE_256>),
    Sha2(digest::Context),
}

impl Tweak {
    pub(super) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Shake(sponge) => sponge.update(data),
            Self::Sha2(ctx) => ctx.update(data),
        }
    }

    /// The first `n` bytes of the output.
    pub(super) fn finish(self, n: usize) -> Node {
        let mut out = [0; 32];
        let used = out.get_mut(..n).unwrap_or_default();
        match self {
            Self::Shake(sponge) => sponge.finish(SHAKE_SUFFIX).squeeze(used),
            Self::Sha2(ctx) => {
                let digest = ctx.finish();
                used.iter_mut()
                    .zip(digest.as_ref())
                    .for_each(|(o, &d)| *o = d);
            }
        }
        out
    }
}

impl<'a> Hasher<'a> {
    pub(super) fn new(n: usize, sha2: bool, pk_seed: &'a [u8]) -> Self {
        let prefix = |algorithm, block: usize| {
            let mut ctx = digest::Context::new(algorithm);
            ctx.update(pk_seed);
            ctx.update([0; 128].get(..block.saturating_sub(n)).unwrap_or_default());
            ctx
        };
        Self {
            n,
            pk_seed,
            sha2: sha2.then(|| Sha2Prefixes {
                sha256: prefix(&SHA256, 64),
                sha512: prefix(&SHA512, 128),
            }),
        }
    }

    pub(super) const fn n(&self) -> usize {
        self.n
    }

    /// A call to `F` or `PRF` (`wide` false), or `H` or `T_l`: these use
    /// SHA-512 in place of SHA-256 for SHA-2 at categories 3 and 5.
    pub(super) fn tweak(&self, wide: bool, adrs: &Adrs) -> Tweak {
        self.sha2.as_ref().map_or_else(
            || {
                let mut sponge = Sponge::new();
                sponge.update(self.pk_seed);
                sponge.update(&adrs.bytes());
                Tweak::Shake(sponge)
            },
            |prefixes| {
                let mut ctx = if wide && self.n > 16 {
                    prefixes.sha512.clone()
                } else {
                    prefixes.sha256.clone()
                };
                ctx.update(&adrs.compressed());
                Tweak::Sha2(ctx)
            },
        )
    }

    pub(super) fn f(&self, adrs: &Adrs, m: &Node) -> Node {
        let mut t = self.tweak(false, adrs);
        t.update(m.get(..self.n).unwrap_or_default());
        t.finish(self.n)
    }

    pub(super) fn h(&self, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        let mut t = self.tweak(true, adrs);
        t.update(left.get(..self.n).unwrap_or_default());
        t.update(right.get(..self.n).unwrap_or_default());
        t.finish(self.n)
    }

    pub(super) fn prf(&self, adrs: &Adrs, sk_seed: &[u8]) -> Node {
        let mut t = self.tweak(false, adrs);
        t.update(sk_seed);
        t.finish(self.n)
    }

    /// `PRF_msg(SK.prf, opt_rand, M)`, `M` given in parts.
    pub(super) fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg: &[&[u8]]) -> Node {
        let mut out = [0; 32];
        let used = out.get_mut(..self.n).unwrap_or_default();
        if self.sha2.is_some() {
            let algorithm = if self.n > 16 {
                hmac::HMAC_SHA512
            } else {
                hmac::HMAC_SHA256
            };
            let mut ctx = hmac::Context::with_key(&hmac::Key::new(algorithm, sk_prf));
            ctx.update(opt_rand);
            for part in msg {
                ctx.update(part);
            }
            let tag = ctx.sign();
            used.iter_mut().zip(tag.as_ref()).for_each(|(o, &t)| *o = t);
        } else {
            let mut sponge = Sponge::<RATE_256>::new();
            for part in [sk_prf, opt_rand].iter().chain(msg) {
                sponge.update(part);
            }
            sponge.finish(SHAKE_SUFFIX).squeeze(used);
        }
        out
    }

    /// `H_msg(R, PK.seed, PK.root, M)`, filling `out` (`m` bytes).
    pub(super) fn h_msg(&self, r: &[u8], pk_root: &[u8], msg: &[&[u8]], out: &mut [u8]) {
        let head = [r, self.pk_seed, pk_root];
        if self.sha2.is_none() {
            let mut sponge = Sponge::<RATE_256>::new();
            for part in head.iter().chain(msg) {
                sponge.update(part);
            }
            sponge.finish(SHAKE_SUFFIX).squeeze(out);
            return;
        }
        let algorithm = if self.n > 16 { &SHA512 } else { &SHA256 };
        let mut inner = digest::Context::new(algorithm);
        for part in head.iter().chain(msg) {
            inner.update(part);
        }
        let inner = inner.finish();
        // MGF1 (RFC 8017 §B.2.1) on `R || PK.seed || inner`.
        let block_len = if self.n > 16 { 64 } else { 32 };
        for (counter, chunk) in (0u32..).zip(out.chunks_mut(block_len)) {
            let mut ctx = digest::Context::new(algorithm);
            for part in [r, self.pk_seed, inner.as_ref(), &counter.to_be_bytes()] {
                ctx.update(part);
            }
            let block = ctx.finish();
            chunk
                .iter_mut()
                .zip(block.as_ref())
                .for_each(|(o, &b)| *o = b);
        }
    }
}
