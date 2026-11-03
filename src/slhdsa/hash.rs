//! FIPS 205's addresses (§4.2) and hash functions: `PRF`, `F`, `H`, `T_l`,
//! `PRF_msg` and `H_msg`, for SHAKE (§11.1) and SHA-2 (§11.2.1, §11.2.2).

use crate::digest::{self, SHA256, SHA512};
use crate::hmac;
use crate::keccak::parallel::{self, Lanes};
use crate::keccak::sponge::{RATE_256, SHAKE_SUFFIX, Sponge};
use crate::platform::array::copy;
use crate::platform::ct::opaque;
use crate::platform::zeroize::overwrite;
use crate::sha2::{SHA256_IV, SHA512_IV, Sha256, Sha512};

/// A hash output; the first `n` bytes are used.
pub(super) type Node = [u8; 32];

/// Independent hash calls per batch: one AVX-512 pass, or two AVX2 ones.
pub(super) const WAYS: usize = 8;

/// One output per lane of a batch.
pub(super) type Nodes = [Node; WAYS];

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
    sha256: Sha256,
    sha512: Sha512,
}

/// A hash call in progress, after `PK.seed` and `ADRS`.
pub(super) enum Tweak {
    Shake(Sponge<RATE_256>),
    Sha256(Sha256),
    Sha512(Sha512),
}

impl Tweak {
    pub(super) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Shake(sponge) => sponge.update(data),
            Self::Sha256(ctx) => ctx.update(data),
            Self::Sha512(ctx) => ctx.update(data),
        }
    }

    /// The first `n` bytes of the output.
    pub(super) fn finish(self, n: usize) -> Node {
        let mut out = [0; 32];
        let used = out.get_mut(..n).unwrap_or_default();
        match self {
            Self::Shake(sponge) => sponge.finish(SHAKE_SUFFIX).squeeze(used),
            Self::Sha256(ctx) => copy(used, &ctx.finish()),
            Self::Sha512(ctx) => copy(used, &ctx.finish()),
        }
        out
    }
}

/// `WAYS` hash calls in progress, after `PK.seed` and `ADRS`.
pub(super) enum TweakX {
    Shake(parallel::Sponge<WAYS, RATE_256>),
    Sha2([Tweak; WAYS]),
}

impl TweakX {
    /// Appends `data[j]` to call `j`; the parts are of equal length.
    pub(super) fn update(&mut self, data: [&[u8]; WAYS]) {
        match self {
            Self::Shake(sponge) => {
                sponge.update(data);
            }
            Self::Sha2(tweaks) => tweaks.iter_mut().zip(data).for_each(|(t, d)| t.update(d)),
        }
    }

    pub(super) fn finish(self, n: usize) -> Nodes {
        let mut out = [[0; 32]; WAYS];
        match self {
            Self::Shake(sponge) => {
                sponge
                    .finish(SHAKE_SUFFIX)
                    .squeeze(out.each_mut().map(|o| o.get_mut(..n).unwrap_or_default()));
            }
            // Not `array::map`: its drain leaves a `div` at `opt-level = "z"`.
            Self::Sha2(tweaks) => {
                for (o, t) in out.iter_mut().zip(tweaks) {
                    *o = t.finish(n);
                }
            }
        }
        out
    }
}

impl<'a> Hasher<'a> {
    pub(super) fn new(n: usize, sha2: bool, pk_seed: &'a [u8]) -> Self {
        let zeros = |block: usize| [0; 128].get(..block.saturating_sub(n)).unwrap_or_default();
        Self {
            n,
            pk_seed,
            sha2: sha2.then(|| {
                let mut sha256 = Sha256::new(SHA256_IV);
                sha256.update(pk_seed);
                sha256.update(zeros(64));
                let mut sha512 = Sha512::new(SHA512_IV);
                sha512.update(pk_seed);
                sha512.update(zeros(128));
                Sha2Prefixes { sha256, sha512 }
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
                let mut tweak = if wide && self.n > 16 {
                    Tweak::Sha512(prefixes.sha512.clone())
                } else {
                    Tweak::Sha256(prefixes.sha256.clone())
                };
                tweak.update(&adrs.compressed());
                tweak
            },
        )
    }

    /// [`Self::tweak`] for `WAYS` calls, call `j` under `adrs[j]`.
    pub(super) fn tweak_x(&self, wide: bool, adrs: &[Adrs; WAYS]) -> TweakX {
        if self.sha2.is_some() {
            return TweakX::Sha2(adrs.each_ref().map(|a| self.tweak(wide, a)));
        }
        let mut sponge = parallel::Sponge::new();
        sponge.update([self.pk_seed; WAYS]);
        let bytes = adrs.map(|a| a.bytes());
        sponge.update(bytes.each_ref().map(<[u8; 32]>::as_slice));
        TweakX::Shake(sponge)
    }

    /// `WAYS` calls to `F`, `H` or `PRF` (`wide` as for [`Self::tweak`]):
    /// call `j` hashes `msgs[j]`, at most `2n` bytes, under `adrs[j]`.
    ///
    /// For SHAKE, `PK.seed || ADRS || msg` fits one block, which is padded
    /// and permuted here directly, without a sponge's buffering.
    fn one_block_x(&self, wide: bool, adrs: &[Adrs; WAYS], msgs: [&[u8]; WAYS]) -> Nodes {
        if self.sha2.is_some() {
            let mut out = [[0; 32]; WAYS];
            for ((o, a), msg) in out.iter_mut().zip(adrs).zip(msgs) {
                let mut t = self.tweak(wide, a);
                t.update(msg);
                *o = t.finish(self.n);
            }
            return out;
        }
        let mut lanes: Lanes<WAYS> = [[0; WAYS]; 25];
        let mut block = [0; RATE_256];
        for (j, (a, msg)) in adrs.iter().zip(msgs).enumerate() {
            block = [0; RATE_256];
            let mut len = 0usize;
            for part in [self.pk_seed, &a.bytes(), msg] {
                copy(block.get_mut(len..).unwrap_or_default(), part);
                len = len.wrapping_add(part.len());
            }
            // `len <= 32 + 32 + 64 < RATE_256 - 1`: the bytes are distinct.
            if let Some(b) = block.get_mut(len) {
                *b ^= SHAKE_SUFFIX;
            }
            if let Some(b) = block.last_mut() {
                *b ^= 0x80;
            }
            for (row, bytes) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
                if let Some(lane) = row.get_mut(j) {
                    *lane = opaque(u64::from_le_bytes(*bytes));
                }
            }
        }
        parallel::permute(&mut lanes);
        let mut out = [[0; 32]; WAYS];
        for (j, o) in out.iter_mut().enumerate() {
            for (chunk, row) in o.as_chunks_mut::<8>().0.iter_mut().zip(&lanes) {
                *chunk = opaque(row.get(j).copied().unwrap_or(0)).to_le_bytes();
            }
            o.iter_mut().skip(self.n).for_each(|b| *b = 0);
        }
        overwrite(&mut block, [0; RATE_256]);
        overwrite(&mut lanes, [[0; WAYS]; 25]);
        out
    }

    /// `WAYS` calls to `F`.
    pub(super) fn f_x(&self, adrs: &[Adrs; WAYS], m: &Nodes) -> Nodes {
        self.one_block_x(
            false,
            adrs,
            m.each_ref().map(|m| m.get(..self.n).unwrap_or_default()),
        )
    }

    /// `WAYS` calls to `PRF`, all on `sk_seed`.
    pub(super) fn prf_x(&self, adrs: &[Adrs; WAYS], sk_seed: &[u8]) -> Nodes {
        self.one_block_x(false, adrs, [sk_seed; WAYS])
    }

    /// `WAYS` calls to `H`.
    pub(super) fn h_x(&self, adrs: &[Adrs; WAYS], left: &Nodes, right: &Nodes) -> Nodes {
        let mut pairs = [[0; 64]; WAYS];
        for ((pair, l), r) in pairs.iter_mut().zip(left).zip(right) {
            let halves = [l.get(..self.n), r.get(..self.n)];
            let bytes = halves.into_iter().flatten().flatten();
            pair.iter_mut().zip(bytes).for_each(|(p, &b)| *p = b);
        }
        let len = self.n.wrapping_mul(2);
        self.one_block_x(
            true,
            adrs,
            pairs.each_ref().map(|p| p.get(..len).unwrap_or_default()),
        )
    }

    pub(super) fn h(&self, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        let mut t = self.tweak(true, adrs);
        t.update(left.get(..self.n).unwrap_or_default());
        t.update(right.get(..self.n).unwrap_or_default());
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
            let mut ctx = hmac::Context::start(&hmac::Key::unscrubbed(algorithm, sk_prf));
            ctx.absorb(opt_rand);
            for part in msg {
                ctx.absorb(part);
            }
            let tag = ctx.finish();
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
        for (counter, chunk) in (0..=u32::MAX).zip(out.chunks_mut(block_len)) {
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
