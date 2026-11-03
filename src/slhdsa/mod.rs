//! SLH-DSA (FIPS 205), behind [`crate::signature::PqdsaKeyPair`]: the
//! internal algorithms (§5 to §9), one function per algorithm, all twelve
//! parameter sets. Every secret-dependent step is a hash call; the tree
//! indices and chain lengths that steer the control flow are public (the
//! signature reveals them).

mod hash;
#[cfg(test)]
mod tests;

use crate::platform::array::copy;
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::ct::declassify;
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, overwrite};
use hash::{
    Adrs, FORS_PRF, FORS_ROOTS, FORS_TREE, Hasher, Node, Nodes, TREE, WAYS, WOTS_HASH, WOTS_PK,
    WOTS_PRF,
};

/// A FIPS 205 §11 parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParameterSet {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

/// FIPS 205 Table 2. `lg_w` is 4 throughout, so `w = 16` and `len2 = 3`.
struct Params {
    n: usize,
    /// `h`, the hypertree's height.
    h: u32,
    d: u32,
    /// `h'`, each XMSS tree's height.
    hp: u32,
    a: u32,
    k: usize,
    m: usize,
    sha2: bool,
}

pub(crate) const MAX_SEED_LEN: usize = 96;
const MAX_M: usize = 49;
/// The longest `len = 2n + len2`.
const MAX_WOTS_LEN: usize = 67;
const MAX_K: usize = 35;
/// The tallest XMSS or FORS tree, `max(h', a)`.
const MAX_TREE_HEIGHT: usize = 14;
/// `w - 1`, the longest chain.
const W_MAX: u32 = 15;
const LEN2: usize = 3;

impl ParameterSet {
    #[allow(clippy::many_single_char_names, reason = "FIPS 205's names")]
    const fn params(self) -> Params {
        let (n, h, d, hp, a, k, m) = match self {
            Self::Sha2_128s | Self::Shake128s => (16, 63, 7, 9, 12, 14, 30),
            Self::Sha2_128f | Self::Shake128f => (16, 66, 22, 3, 6, 33, 34),
            Self::Sha2_192s | Self::Shake192s => (24, 63, 7, 9, 14, 17, 39),
            Self::Sha2_192f | Self::Shake192f => (24, 66, 22, 3, 8, 33, 42),
            Self::Sha2_256s | Self::Shake256s => (32, 64, 8, 8, 14, 22, 47),
            Self::Sha2_256f | Self::Shake256f => (32, 68, 17, 4, 9, 35, 49),
        };
        let sha2 = matches!(
            self,
            Self::Sha2_128s
                | Self::Sha2_128f
                | Self::Sha2_192s
                | Self::Sha2_192f
                | Self::Sha2_256s
                | Self::Sha2_256f
        );
        Params {
            n,
            h,
            d,
            hp,
            a,
            k,
            m,
            sha2,
        }
    }

    pub(crate) const fn n(self) -> usize {
        self.params().n
    }

    /// Whether the set fits the fixed buffers here. One that did not would
    /// be cut short silently, so every exposed set is asserted at compile
    /// time.
    pub(crate) const fn fits(self) -> bool {
        let p = self.params();
        p.n <= size_of::<Node>()
            && p.m <= MAX_M
            && p.n.wrapping_mul(2).wrapping_add(LEN2) <= MAX_WOTS_LEN
            && p.k <= MAX_K
            && tree_fits(p.hp)
            && tree_fits(p.a)
            && self.seed_len() <= MAX_SEED_LEN
    }

    pub(crate) const fn seed_len(self) -> usize {
        self.n().wrapping_mul(3)
    }

    pub(crate) const fn sk_len(self) -> usize {
        self.n().wrapping_mul(4)
    }

    pub(crate) const fn pk_len(self) -> usize {
        self.n().wrapping_mul(2)
    }

    pub(crate) const fn sig_len(self) -> usize {
        match self {
            Self::Sha2_128s | Self::Shake128s => 7856,
            Self::Sha2_128f | Self::Shake128f => 17088,
            Self::Sha2_192s | Self::Shake192s => 16224,
            Self::Sha2_192f | Self::Shake192f => 35664,
            Self::Sha2_256s | Self::Shake256s => 29792,
            Self::Sha2_256f | Self::Shake256f => 49856,
        }
    }

    /// `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (Algorithm 18), from
    /// their concatenation, writing `SK`, which ends with `PK`.
    pub(crate) fn keygen(self, seed: &[u8], sk: &mut [u8], _: &Guard) {
        let p = self.params();
        let pk_seed = seed.get(p.n.wrapping_mul(2)..).unwrap_or_default();
        let hs = Hasher::new(p.n, p.sha2, pk_seed);
        let mut adrs = Adrs::default();
        adrs.set_layer_address(p.d.wrapping_sub(1));
        let sk_seed = seed.get(..p.n).unwrap_or_default();
        let mut root = xmss_sign(&p, &hs, &[0; 32], sk_seed, 0, &adrs, &mut []);
        let root = root.get_mut(..p.n).unwrap_or_default();
        declassify(root);
        let root = &*root;
        for (o, &b) in sk.iter_mut().zip(seed.iter().chain(root)) {
            *o = b;
        }
    }

    /// `slh_sign_internal(M, SK, addrnd)` (Algorithm 19), `M` given in
    /// parts, writing `sig_len` bytes.
    pub(crate) fn sign(self, sk: &[u8], msg: &[&[u8]], addrnd: &[u8], sig: &mut [u8], _: &Guard) {
        let p = self.params();
        let mut parts = blocks(sk, p.n);
        let mut next = || parts.next().unwrap_or_default();
        let (sk_seed, sk_prf, pk_seed, pk_root) = (next(), next(), next(), next());
        let hs = Hasher::new(p.n, p.sha2, pk_seed);

        let (r, rest) = sig.split_at_mut(p.n.min(sig.len()));
        let mut prf = hs.prf_msg(sk_prf, addrnd, msg);
        r.iter_mut().zip(prf.iter()).for_each(|(o, &b)| *o = b);
        prf.zeroize();
        // The signature reveals `R` and every part below, and the tree
        // indices and WOTS+ messages computed from them.
        declassify(r);
        let (md, idx_tree, idx_leaf) = digest(&p, &hs, r, pk_root, msg);

        let mut adrs = Adrs::default();
        adrs.set_tree_address(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair_address(idx_leaf);
        let fors_len = p.k.wrapping_mul(fors_tree_len(&p));
        let (sig_fors, sig_ht) = rest.split_at_mut(fors_len.min(rest.len()));
        let mut pk_fors = fors_sign(&p, &hs, &md, sk_seed, &adrs, sig_fors);
        declassify(sig_fors);
        declassify(&mut pk_fors);
        ht_sign(&p, &hs, &pk_fors, sk_seed, idx_tree, idx_leaf, sig_ht);
    }

    /// `slh_verify_internal(M, SIG, PK)` (Algorithm 20), `M` given in
    /// parts. Variable time: every input is public.
    pub(crate) fn verify(self, pk: &[u8], msg: &[&[u8]], sig: &[u8]) -> bool {
        let p = self.params();
        if sig.len() != self.sig_len() || pk.len() != self.pk_len() {
            return false;
        }
        let (pk_seed, pk_root) = pk.split_at(p.n.min(pk.len()));
        let hs = Hasher::new(p.n, p.sha2, pk_seed);
        let (r, rest) = sig.split_at(p.n.min(sig.len()));
        let (md, idx_tree, idx_leaf) = digest(&p, &hs, r, pk_root, msg);

        let mut adrs = Adrs::default();
        adrs.set_tree_address(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair_address(idx_leaf);
        let fors_len = p.k.wrapping_mul(fors_tree_len(&p));
        let (sig_fors, sig_ht) = rest.split_at(fors_len.min(rest.len()));
        let pk_fors = fors_pk_from_sig(&p, &hs, sig_fors, &md, &adrs);
        ht_verify(&p, &hs, &pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)
    }
}

/// Whether [`treehash`] takes a tree of height `z`: at least `log2(WAYS)`,
/// at most [`MAX_TREE_HEIGHT`].
const fn tree_fits(z: u32) -> bool {
    z >= WAYS.ilog2()
        && matches!(1usize.checked_shl(z), Some(leaves) if leaves <= 1 << MAX_TREE_HEIGHT)
}

/// Algorithms 19 and 20, steps 6 to 10: `H_msg`, split into `md`,
/// `idx_tree` and `idx_leaf`.
fn digest(
    p: &Params,
    hs: &Hasher<'_>,
    r: &[u8],
    pk_root: &[u8],
    msg: &[&[u8]],
) -> ([u8; MAX_M], u64, u32) {
    let mut digest = [0; MAX_M];
    hs.h_msg(r, pk_root, msg, digest.get_mut(..p.m).unwrap_or_default());
    let tree_bits = p.h.wrapping_sub(p.hp);
    let md_len = bytes_for(p.a.wrapping_mul(u32::try_from(p.k).unwrap_or(0)));
    let (tree_len, leaf_len) = (bytes_for(tree_bits), bytes_for(p.hp));
    let mut rest = digest.get(md_len..).unwrap_or_default().iter();
    let mut to_int = |len: usize| {
        rest.by_ref()
            .take(len)
            .fold(0u64, |acc, &b| acc.wrapping_shl(8) | u64::from(b))
    };
    let idx_tree = to_int(tree_len) & low_bits(tree_bits);
    let idx_leaf = to_int(leaf_len) & low_bits(p.hp);
    (digest, idx_tree, u32::try_from(idx_leaf).unwrap_or(0))
}

/// `ceil(bits / 8)`.
fn bytes_for(bits: u32) -> usize {
    usize::try_from(bits.wrapping_add(7) >> 3).unwrap_or(0)
}

/// `2^bits - 1`, for `bits` in 1 to 64.
const fn low_bits(bits: u32) -> u64 {
    u64::MAX.wrapping_shr(64u32.wrapping_sub(bits))
}

/// Algorithm 4, `base_2^b(X, b, out_len)`, into `out`.
fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut bytes = x.iter();
    let (mut total, mut bits) = (0u32, 0u32);
    for o in out {
        while bits < b {
            total = total.wrapping_shl(8) | u32::from(bytes.next().copied().unwrap_or(0));
            bits = bits.wrapping_add(8);
        }
        bits = bits.wrapping_sub(b);
        *o = total.wrapping_shr(bits) & u32::MAX.wrapping_shr(32u32.wrapping_sub(b));
    }
}

/// `len` WOTS+ digits of `M`: `len1 = 2n` base-16 digits, then the
/// checksum's `len2 = 3` (Algorithm 7, steps 1 to 9).
fn wots_digits(n: usize, m: &Node) -> ([u32; MAX_WOTS_LEN], usize) {
    let len1 = n.wrapping_mul(2);
    let mut digits = [0; MAX_WOTS_LEN];
    let (msg, checksum) = digits.split_at_mut(len1.min(MAX_WOTS_LEN));
    base_2b(m.get(..n).unwrap_or_default(), 4, msg);
    let csum = msg
        .iter()
        .fold(0u32, |acc, &d| acc.wrapping_add(W_MAX.wrapping_sub(d)));
    // `csum << ((8 - (len2 lg_w mod 8)) mod 8)`: 4 bits, into 2 bytes.
    let [_, _, hi, lo] = csum.wrapping_shl(4).to_be_bytes();
    base_2b(&[hi, lo], 4, checksum.get_mut(..LEN2).unwrap_or_default());
    (digits, len1.wrapping_add(LEN2))
}

/// A WOTS+ signature (Algorithm 7) to take, on the way, from the chains of
/// key pair `leaf`: the value at each digit. An empty `sig` takes nothing.
struct WotsSign<'a> {
    leaf: u32,
    digits: [u32; MAX_WOTS_LEN],
    sig: &'a mut [u8],
}

/// Algorithm 6, `wots_pkGen`, for the `WAYS` key pairs `leaves` of the
/// XMSS tree at `adrs`, a key pair per lane.
fn wots_pk_gen_x(
    hs: &Hasher<'_>,
    sk_seed: &[u8],
    adrs: &Adrs,
    leaves: &[u32; WAYS],
    sign: &mut WotsSign<'_>,
) -> Nodes {
    let n = hs.n();
    let lane = leaves.iter().position(|&leaf| leaf == sign.leaf);
    let mut chain_adrs = leaves.map(|leaf| {
        let mut a = *adrs;
        a.set_type_and_clear(WOTS_HASH);
        a.set_key_pair_address(leaf);
        a
    });
    let mut pk = hs.tweak_x(true, &chain_adrs.map(|a| a.keyed(WOTS_PK)));
    let len = n.wrapping_mul(2).wrapping_add(LEN2);
    for (i, &digit) in (0u32..).zip(&sign.digits).take(len) {
        let sk_adrs = chain_adrs.map(|a| {
            let mut sk = a.keyed(WOTS_PRF);
            sk.set_chain_address(i);
            sk
        });
        let mut value = hs.prf_x(&sk_adrs, sk_seed);
        for a in &mut chain_adrs {
            a.set_chain_address(i);
        }
        for step in 0..=W_MAX {
            if step == digit
                && let Some(v) = lane.and_then(|l| value.get(l))
            {
                put(sign.sig, n, i, v);
            }
            if step < W_MAX {
                for a in &mut chain_adrs {
                    a.set_hash_address(step);
                }
                value = hs.f_x(&chain_adrs, &value);
            }
        }
        pk.update(value.each_ref().map(|v| v.get(..n).unwrap_or_default()));
    }
    pk.finish(n)
}

/// Algorithm 8, `wots_pkFromSig(sig, M, PK.seed, ADRS)`. The chains run
/// `WAYS` at a time, sorted by start so each batch's lanes start close
/// together; a lane joins once the hash address reaches its start.
fn wots_pk_from_sig(hs: &Hasher<'_>, sig: &[u8], m: &Node, adrs: &Adrs) -> Node {
    let n = hs.n();
    let (digits, len) = wots_digits(n, m);
    let digit = |c: u32| {
        let c = usize::try_from(c).unwrap_or(usize::MAX);
        digits.get(c).copied().unwrap_or(0)
    };
    // A bucket pass over the 16 digits: `sort` keeps a panic path.
    let mut order = [0; MAX_WOTS_LEN];
    let by_digit =
        (0..=W_MAX).flat_map(|d| (0..=u32::MAX).take(len).filter(move |&c| digit(c) == d));
    order.iter_mut().zip(by_digit).for_each(|(o, c)| *o = c);
    let mut ends = [[0; 32]; MAX_WOTS_LEN];
    for batch in order.get(..len).unwrap_or_default().chunks(WAYS) {
        let chains = lanes_of(batch);
        let starts = chains.map(digit);
        let mut value = chains.map(|c| node(block(sig, n, c)));
        let mut chain_adrs = chains.map(|c| {
            let mut a = *adrs;
            a.set_chain_address(c);
            a
        });
        for address in starts.iter().min().copied().unwrap_or(0)..W_MAX {
            for a in &mut chain_adrs {
                a.set_hash_address(address);
            }
            let next = hs.f_x(&chain_adrs, &value);
            for ((v, next), &start) in value.iter_mut().zip(next).zip(&starts) {
                if start <= address {
                    *v = next;
                }
            }
        }
        for (&c, v) in chains.iter().zip(&value) {
            if let Some(end) = ends.get_mut(usize::try_from(c).unwrap_or(usize::MAX)) {
                *end = *v;
            }
        }
    }
    let mut pk = hs.tweak(true, &adrs.keyed(WOTS_PK));
    for end in ends.iter().take(len) {
        pk.update(end.get(..n).unwrap_or_default());
    }
    pk.finish(n)
}

/// `WAYS` items of a batch of at most `WAYS`, the first repeated in the
/// unused lanes.
fn lanes_of(batch: &[u32]) -> [u32; WAYS] {
    core::array::from_fn(|j| batch.get(j).or_else(|| batch.first()).copied().unwrap_or(0))
}

/// The root of the Merkle tree of height `z` (at least `log2(WAYS)`) whose
/// leaves, numbered from `first`, `leaves` makes `WAYS` at a time given
/// their numbers. Inner nodes hash under `adrs` with their height and
/// number. Writes leaf `target`'s authentication path to `auth`, unless it
/// is empty: Algorithms 9, 10 and 15, 16 as one treehash.
///
/// Lane `j` builds the `j`-th of the `WAYS` subtrees, all in lockstep, so
/// every hash but the last few joining their roots is a batched one.
fn treehash(
    hs: &Hasher<'_>,
    z: u32,
    first: u32,
    target: u32,
    adrs: &Adrs,
    auth: &mut [u8],
    mut leaves: impl FnMut(&[u32; WAYS]) -> Nodes,
) -> Node {
    let n = hs.n();
    let lane_height = z.wrapping_sub(WAYS.ilog2());
    let per_lane = 1u32.wrapping_shl(lane_height);
    // `levels[h]` holds each lane's pending left node at height `h`.
    let mut levels = [[[0; 32]; WAYS]; MAX_TREE_HEIGHT];
    let mut nodes = [[0; 32]; WAYS];
    for leaf in 0..per_lane {
        let mut index: [u32; WAYS] = core::array::from_fn(|j| {
            let j = u32::try_from(j).unwrap_or(0);
            first
                .wrapping_add(j.wrapping_mul(per_lane))
                .wrapping_add(leaf)
        });
        nodes = leaves(&index);
        for (h, left) in (0..lane_height).zip(&mut levels) {
            let sibling = target.wrapping_shr(h) ^ 1;
            if let Some((_, node)) = index.iter().zip(&nodes).find(|&(&i, _)| i == sibling) {
                put(auth, n, h, node);
            }
            if leaf.wrapping_shr(h) & 1 == 0 {
                *left = nodes;
                break;
            }
            index = index.map(|i| i >> 1);
            let parent = index.map(|i| {
                let mut a = *adrs;
                a.set_tree_height(h.wrapping_add(1));
                a.set_tree_index(i);
                a
            });
            nodes = hs.h_x(&parent, left, &nodes);
        }
    }
    // `nodes` are now the subtrees' roots, numbered from `first >> h`.
    let mut count = WAYS;
    for h in lane_height..z {
        let sibling = (target.wrapping_shr(h) ^ 1).wrapping_sub(first.wrapping_shr(h));
        if let Some(node) = usize::try_from(sibling)
            .ok()
            .filter(|&s| s < count)
            .and_then(|s| nodes.get(s))
        {
            put(auth, n, h, node);
        }
        count >>= 1;
        let pairs = nodes;
        let numbers = first.wrapping_shr(h.wrapping_add(1))..=u32::MAX;
        for ((i, out), [left, right]) in numbers
            .zip(&mut nodes)
            .zip(pairs.as_chunks::<2>().0)
            .take(count)
        {
            let mut a = *adrs;
            a.set_tree_height(h.wrapping_add(1));
            a.set_tree_index(i);
            *out = hs.h(&a, left, right);
        }
    }
    nodes.first().copied().unwrap_or_default()
}

/// The byte length of a WOTS+ signature, `len n`.
const fn wots_len(n: usize) -> usize {
    n.wrapping_mul(2).wrapping_add(LEN2).wrapping_mul(n)
}

/// Algorithm 10, `xmss_sign(M, SK.seed, idx, PK.seed, ADRS)`, into `sig`,
/// returning the tree's root, which the same treehash gives. An empty
/// `sig` gives the root alone, as `xmss_node(SK.seed, 0, h')`.
fn xmss_sign(
    p: &Params,
    hs: &Hasher<'_>,
    m: &Node,
    sk_seed: &[u8],
    idx: u32,
    adrs: &Adrs,
    sig: &mut [u8],
) -> Node {
    let (wots_sig, auth) = sig.split_at_mut(wots_len(p.n).min(sig.len()));
    let mut sign = WotsSign {
        leaf: idx,
        digits: wots_digits(p.n, m).0,
        sig: wots_sig,
    };
    let mut tree = *adrs;
    tree.set_type_and_clear(TREE);
    treehash(hs, p.hp, 0, idx, &tree, auth, |leaves| {
        wots_pk_gen_x(hs, sk_seed, adrs, leaves, &mut sign)
    })
}

/// Algorithm 11, `xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)`.
fn xmss_pk_from_sig(
    p: &Params,
    hs: &Hasher<'_>,
    idx: u32,
    sig: &[u8],
    m: &Node,
    adrs: &mut Adrs,
) -> Node {
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    let (wots_sig, auth) = sig.split_at(wots_len(p.n).min(sig.len()));
    let mut node0 = wots_pk_from_sig(hs, wots_sig, m, adrs);
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    for (k, auth) in (0..p.hp).zip(blocks(auth, p.n)) {
        adrs.set_tree_height(k.wrapping_add(1));
        node0 = climb(hs, adrs, idx.wrapping_shr(k), &node0, &node(auth));
    }
    node0
}

/// One step up an authentication path (Algorithm 11, steps 9 to 15):
/// `node` is a left child if `position` is even.
fn climb(hs: &Hasher<'_>, adrs: &mut Adrs, position: u32, node: &Node, auth: &Node) -> Node {
    if position & 1 == 0 {
        adrs.set_tree_index(adrs.tree_index() >> 1);
        hs.h(adrs, node, auth)
    } else {
        adrs.set_tree_index(adrs.tree_index().wrapping_sub(1) >> 1);
        hs.h(adrs, auth, node)
    }
}

/// The byte length of an XMSS signature, `(len + h') n`.
fn xmss_len(p: &Params) -> usize {
    wots_len(p.n).wrapping_add(usize::try_from(p.hp).unwrap_or(0).wrapping_mul(p.n))
}

/// Algorithm 12, `ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf)`, into
/// `sig`.
fn ht_sign(
    p: &Params,
    hs: &Hasher<'_>,
    m: &Node,
    sk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    sig: &mut [u8],
) {
    let mut adrs = Adrs::default();
    let (mut tree, mut leaf, mut root) = (idx_tree, idx_leaf, *m);
    for (j, sig_tmp) in (0..p.d).zip(blocks_mut(sig, xmss_len(p))) {
        if j > 0 {
            leaf = u32::try_from(tree & low_bits(p.hp)).unwrap_or(0);
            tree = tree.wrapping_shr(p.hp);
            adrs.set_layer_address(j);
        }
        adrs.set_tree_address(tree);
        root = xmss_sign(p, hs, &root, sk_seed, leaf, &adrs, sig_tmp);
        // The next layer signs it, and its signature reveals it.
        declassify(sig_tmp);
        declassify(&mut root);
    }
}

/// Algorithm 13, `ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf,
/// PK.root)`.
fn ht_verify(
    p: &Params,
    hs: &Hasher<'_>,
    m: &Node,
    sig: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let mut adrs = Adrs::default();
    let (mut tree, mut leaf, mut node) = (idx_tree, idx_leaf, *m);
    for (j, sig_tmp) in (0..p.d).zip(blocks(sig, xmss_len(p))) {
        if j > 0 {
            leaf = u32::try_from(tree & low_bits(p.hp)).unwrap_or(0);
            tree = tree.wrapping_shr(p.hp);
            adrs.set_layer_address(j);
        }
        adrs.set_tree_address(tree);
        node = xmss_pk_from_sig(p, hs, leaf, sig_tmp, &node, &mut adrs);
    }
    node.get(..p.n) == Some(pk_root)
}

/// `WAYS` FORS leaves, `F` of `fors_skGen` (Algorithms 14, 15 at `z = 0`),
/// leaf `i` of tree `t` numbered `t 2^a + i`; leaf `target`'s secret, if
/// among them, goes to `sk_out`.
fn fors_leaves(
    hs: &Hasher<'_>,
    sk_seed: &[u8],
    adrs: &Adrs,
    leaves: &[u32; WAYS],
    target: u32,
    sk_out: &mut [u8],
) -> Nodes {
    let leaf_adrs = leaves.map(|i| {
        let mut a = *adrs;
        a.set_tree_height(0);
        a.set_tree_index(i);
        a
    });
    let sk_adrs = leaf_adrs.map(|a| {
        let mut sk = a.keyed(FORS_PRF);
        sk.set_tree_index(a.tree_index());
        sk
    });
    let mut sk = hs.prf_x(&sk_adrs, sk_seed);
    if let Some((_, s)) = leaves.iter().zip(&sk).find(|&(&i, _)| i == target) {
        copy(sk_out, s.get(..hs.n()).unwrap_or_default());
    }
    let nodes = hs.f_x(&leaf_adrs, &sk);
    overwrite(&mut sk, [[0; 32]; WAYS]);
    nodes
}

/// `k` base-`2^a` indices of `md` (Algorithms 16, 17, step 1).
fn fors_indices(p: &Params, md: &[u8]) -> [u32; MAX_K] {
    let mut indices = [0; MAX_K];
    base_2b(md, p.a, indices.get_mut(..p.k).unwrap_or_default());
    indices
}

/// The byte length of one FORS tree's part of the signature, `(a + 1) n`.
fn fors_tree_len(p: &Params) -> usize {
    usize::try_from(p.a)
        .unwrap_or(0)
        .wrapping_add(1)
        .wrapping_mul(p.n)
}

/// Algorithm 16, `fors_sign(md, SK.seed, PK.seed, ADRS)`, into `sig`,
/// returning the FORS public key that Algorithm 17 would recompute: each
/// tree's treehash gives its root too.
fn fors_sign(
    p: &Params,
    hs: &Hasher<'_>,
    md: &[u8],
    sk_seed: &[u8],
    adrs: &Adrs,
    sig: &mut [u8],
) -> Node {
    let mut pk = hs.tweak(true, &adrs.keyed(FORS_ROOTS));
    let indices = fors_indices(p, md);
    for ((t, &index), tree) in (0u32..)
        .zip(&indices)
        .take(p.k)
        .zip(blocks_mut(sig, fors_tree_len(p)))
    {
        let (sk_out, auth) = tree.split_at_mut(p.n.min(tree.len()));
        let first = t.wrapping_shl(p.a);
        let target = first.wrapping_add(index);
        let root = treehash(hs, p.a, first, target, adrs, auth, |leaves| {
            fors_leaves(hs, sk_seed, adrs, leaves, target, sk_out)
        });
        pk.update(root.get(..p.n).unwrap_or_default());
    }
    pk.finish(p.n)
}

/// Algorithm 17, `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)`, the trees
/// climbed `WAYS` at a time, one per lane.
fn fors_pk_from_sig(p: &Params, hs: &Hasher<'_>, sig: &[u8], md: &[u8], adrs: &Adrs) -> Node {
    let (n, tree_len) = (p.n, fors_tree_len(p));
    let indices = fors_indices(p, md);
    let mut roots = [[0; 32]; MAX_K];
    let all: [u32; MAX_K] = core::array::from_fn(|t| u32::try_from(t).unwrap_or(0));
    for batch in all.get(..p.k).unwrap_or_default().chunks(WAYS) {
        let trees = lanes_of(batch);
        let tree = |t: u32| block(sig, tree_len, t);
        let leaf = trees.map(|t| {
            let index = indices.get(usize::try_from(t).unwrap_or(usize::MAX));
            t.wrapping_shl(p.a)
                .wrapping_add(index.copied().unwrap_or(0))
        });
        let lane_adrs = |h: u32| {
            leaf.map(|i| {
                let mut a = *adrs;
                a.set_tree_height(h);
                a.set_tree_index(i.wrapping_shr(h));
                a
            })
        };
        let mut nodes = hs.f_x(&lane_adrs(0), &trees.map(|t| node(tree(t))));
        for h in 0..p.a {
            let mut left = nodes;
            let mut right = trees.map(|t| {
                let auth = tree(t).get(n..).unwrap_or_default();
                node(block(auth, n, h))
            });
            for ((l, r), &i) in left.iter_mut().zip(&mut right).zip(&leaf) {
                if i.wrapping_shr(h) & 1 == 1 {
                    core::mem::swap(l, r);
                }
            }
            nodes = hs.h_x(&lane_adrs(h.wrapping_add(1)), &left, &right);
        }
        for (&t, root) in trees.iter().zip(&nodes) {
            if let Some(out) = roots.get_mut(usize::try_from(t).unwrap_or(usize::MAX)) {
                *out = *root;
            }
        }
    }
    let mut pk = hs.tweak(true, &adrs.keyed(FORS_ROOTS));
    for root in roots.iter().take(p.k) {
        pk.update(root.get(..n).unwrap_or_default());
    }
    pk.finish(n)
}

/// Block `i` of the `len`-byte blocks of `bytes`; empty if out of range.
fn block(bytes: &[u8], len: usize, i: u32) -> &[u8] {
    let start = usize::try_from(i).unwrap_or(usize::MAX).saturating_mul(len);
    bytes
        .get(start..)
        .and_then(|rest| rest.get(..len))
        .unwrap_or_default()
}

/// Writes `node`'s `n` bytes as block `i` of `out`, if in range.
fn put(out: &mut [u8], n: usize, i: u32, node: &Node) {
    let start = usize::try_from(i).unwrap_or(usize::MAX).saturating_mul(n);
    if let Some(dst) = out.get_mut(start..).and_then(|rest| rest.get_mut(..n)) {
        copy(dst, node.get(..n).unwrap_or_default());
    }
}

/// `bytes` (at most 32) as a [`Node`].
fn node(bytes: &[u8]) -> Node {
    let mut out = [0; 32];
    out.iter_mut().zip(bytes).for_each(|(o, &b)| *o = b);
    out
}
