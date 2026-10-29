//! SLH-DSA (FIPS 205), behind [`crate::signature::PqdsaKeyPair`]: the
//! internal algorithms (§5 to §9), one function per algorithm, all twelve
//! parameter sets. Every secret-dependent step is a hash call; the tree
//! indices and chain lengths that steer the control flow are public (the
//! signature reveals them).

mod hash;
#[cfg(test)]
mod tests;

use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::ct::declassify;
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use hash::{
    Adrs, FORS_PRF, FORS_ROOTS, FORS_TREE, Hasher, Node, TREE, WOTS_HASH, WOTS_PK, WOTS_PRF,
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
        let mut root = xmss_node(&hs, sk_seed, 0, p.hp, &mut adrs);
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
        let fors_len =
            p.k.wrapping_mul(usize::try_from(p.a).unwrap_or(0).wrapping_add(1))
                .wrapping_mul(p.n);
        let (sig_fors, sig_ht) = rest.split_at_mut(fors_len.min(rest.len()));
        fors_sign(&p, &hs, &md, sk_seed, &mut adrs, sig_fors);
        declassify(sig_fors);
        let pk_fors = fors_pk_from_sig(&p, &hs, sig_fors, &md, &mut adrs);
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
        let fors_len =
            p.k.wrapping_mul(usize::try_from(p.a).unwrap_or(0).wrapping_add(1))
                .wrapping_mul(p.n);
        let (sig_fors, sig_ht) = rest.split_at(fors_len.min(rest.len()));
        let pk_fors = fors_pk_from_sig(&p, &hs, sig_fors, &md, &mut adrs);
        ht_verify(&p, &hs, &pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)
    }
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

/// Algorithm 5, `chain(X, i, s, PK.seed, ADRS)`.
fn chain(hs: &Hasher<'_>, x: &Node, i: u32, s: u32, adrs: &mut Adrs) -> Node {
    let mut tmp = *x;
    for j in i..i.wrapping_add(s) {
        adrs.set_hash_address(j);
        tmp = hs.f(adrs, &tmp);
    }
    tmp
}

/// Algorithm 6, `wots_pkGen(SK.seed, PK.seed, ADRS)`.
fn wots_pk_gen(hs: &Hasher<'_>, sk_seed: &[u8], adrs: &mut Adrs) -> Node {
    let mut sk_adrs = adrs.keyed(WOTS_PRF);
    let mut pk = hs.tweak(true, &adrs.keyed(WOTS_PK));
    let len = hs.n().wrapping_mul(2).wrapping_add(LEN2);
    for i in (0u32..).take(len) {
        sk_adrs.set_chain_address(i);
        let mut sk = hs.prf(&sk_adrs, sk_seed);
        adrs.set_chain_address(i);
        let tmp = chain(hs, &sk, 0, W_MAX, adrs);
        sk.zeroize();
        pk.update(tmp.get(..hs.n()).unwrap_or_default());
    }
    pk.finish(hs.n())
}

/// Algorithm 7, `wots_sign(M, SK.seed, PK.seed, ADRS)`, into `sig`.
fn wots_sign(hs: &Hasher<'_>, m: &Node, sk_seed: &[u8], adrs: &mut Adrs, sig: &mut [u8]) {
    let (digits, len) = wots_digits(hs.n(), m);
    let mut sk_adrs = adrs.keyed(WOTS_PRF);
    for ((i, &digit), out) in (0u32..).zip(&digits).take(len).zip(blocks_mut(sig, hs.n())) {
        sk_adrs.set_chain_address(i);
        let mut sk = hs.prf(&sk_adrs, sk_seed);
        adrs.set_chain_address(i);
        let value = chain(hs, &sk, 0, digit, adrs);
        sk.zeroize();
        out.iter_mut().zip(value).for_each(|(o, v)| *o = v);
    }
}

/// Algorithm 8, `wots_pkFromSig(sig, M, PK.seed, ADRS)`.
fn wots_pk_from_sig(hs: &Hasher<'_>, sig: &[u8], m: &Node, adrs: &mut Adrs) -> Node {
    let (digits, len) = wots_digits(hs.n(), m);
    let mut pk = hs.tweak(true, &adrs.keyed(WOTS_PK));
    for ((i, &digit), value) in (0u32..).zip(&digits).take(len).zip(blocks(sig, hs.n())) {
        adrs.set_chain_address(i);
        let tmp = chain(hs, &node(value), digit, W_MAX.wrapping_sub(digit), adrs);
        pk.update(tmp.get(..hs.n()).unwrap_or_default());
    }
    pk.finish(hs.n())
}

/// Algorithm 9, `xmss_node(SK.seed, i, z, PK.seed, ADRS)`.
fn xmss_node(hs: &Hasher<'_>, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs) -> Node {
    if z == 0 {
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair_address(i);
        return wots_pk_gen(hs, sk_seed, adrs);
    }
    let left = xmss_node(hs, sk_seed, i.wrapping_mul(2), z.wrapping_sub(1), adrs);
    let right = xmss_node(
        hs,
        sk_seed,
        i.wrapping_mul(2).wrapping_add(1),
        z.wrapping_sub(1),
        adrs,
    );
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_height(z);
    adrs.set_tree_index(i);
    hs.h(adrs, &left, &right)
}

/// The byte length of a WOTS+ signature, `len n`.
const fn wots_len(n: usize) -> usize {
    n.wrapping_mul(2).wrapping_add(LEN2).wrapping_mul(n)
}

/// Algorithm 10, `xmss_sign(M, SK.seed, idx, PK.seed, ADRS)`, into `sig`.
fn xmss_sign(
    p: &Params,
    hs: &Hasher<'_>,
    m: &Node,
    sk_seed: &[u8],
    idx: u32,
    adrs: &mut Adrs,
    sig: &mut [u8],
) {
    let (wots_sig, auth) = sig.split_at_mut(wots_len(p.n).min(sig.len()));
    for (j, out) in (0..p.hp).zip(blocks_mut(auth, p.n)) {
        let k = idx.wrapping_shr(j) ^ 1;
        let node = xmss_node(hs, sk_seed, k, j, adrs);
        out.iter_mut().zip(node).for_each(|(o, b)| *o = b);
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    wots_sign(hs, m, sk_seed, adrs, wots_sig);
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

/// One step up an authentication path (Algorithm 11, steps 9 to 15, and
/// Algorithm 17, steps 11 to 17): `node` is a left child if `position` is
/// even.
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
        xmss_sign(p, hs, &root, sk_seed, leaf, &mut adrs, sig_tmp);
        declassify(sig_tmp);
        if j < p.d.wrapping_sub(1) {
            root = xmss_pk_from_sig(p, hs, leaf, sig_tmp, &root, &mut adrs);
        }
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

/// Algorithm 14, `fors_skGen(SK.seed, PK.seed, ADRS, idx)`.
fn fors_sk_gen(hs: &Hasher<'_>, sk_seed: &[u8], adrs: &Adrs, idx: u32) -> Node {
    let mut sk_adrs = adrs.keyed(FORS_PRF);
    sk_adrs.set_tree_index(idx);
    hs.prf(&sk_adrs, sk_seed)
}

/// Algorithm 15, `fors_node(SK.seed, i, z, PK.seed, ADRS)`.
fn fors_node(hs: &Hasher<'_>, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs) -> Node {
    if z == 0 {
        let mut sk = fors_sk_gen(hs, sk_seed, adrs, i);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        let node = hs.f(adrs, &sk);
        sk.zeroize();
        return node;
    }
    let left = fors_node(hs, sk_seed, i.wrapping_mul(2), z.wrapping_sub(1), adrs);
    let right = fors_node(
        hs,
        sk_seed,
        i.wrapping_mul(2).wrapping_add(1),
        z.wrapping_sub(1),
        adrs,
    );
    adrs.set_tree_height(z);
    adrs.set_tree_index(i);
    hs.h(adrs, &left, &right)
}

/// `k` base-`2^a` indices of `md` (Algorithms 16, 17, step 1).
fn fors_indices(p: &Params, md: &[u8]) -> [u32; MAX_K] {
    let mut indices = [0; MAX_K];
    base_2b(md, p.a, indices.get_mut(..p.k).unwrap_or_default());
    indices
}

/// Algorithm 16, `fors_sign(md, SK.seed, PK.seed, ADRS)`, into `sig`.
fn fors_sign(
    p: &Params,
    hs: &Hasher<'_>,
    md: &[u8],
    sk_seed: &[u8],
    adrs: &mut Adrs,
    sig: &mut [u8],
) {
    let tree_len = usize::try_from(p.a)
        .unwrap_or(0)
        .wrapping_add(1)
        .wrapping_mul(p.n);
    let indices = fors_indices(p, md);
    for ((i, &index), out) in (0u32..)
        .zip(&indices)
        .take(p.k)
        .zip(blocks_mut(sig, tree_len))
    {
        let (sk_out, auth) = out.split_at_mut(p.n.min(out.len()));
        let mut sk = fors_sk_gen(hs, sk_seed, adrs, i.wrapping_shl(p.a).wrapping_add(index));
        sk_out.iter_mut().zip(sk).for_each(|(o, b)| *o = b);
        sk.zeroize();
        for (j, out) in (0..p.a).zip(blocks_mut(auth, p.n)) {
            let s = index.wrapping_shr(j) ^ 1;
            let first = i.wrapping_shl(p.a.wrapping_sub(j));
            let node = fors_node(hs, sk_seed, first.wrapping_add(s), j, adrs);
            out.iter_mut().zip(node).for_each(|(o, b)| *o = b);
        }
    }
}

/// Algorithm 17, `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)`.
fn fors_pk_from_sig(p: &Params, hs: &Hasher<'_>, sig: &[u8], md: &[u8], adrs: &mut Adrs) -> Node {
    let tree_len = usize::try_from(p.a)
        .unwrap_or(0)
        .wrapping_add(1)
        .wrapping_mul(p.n);
    let mut pk = hs.tweak(true, &adrs.keyed(FORS_ROOTS));
    let indices = fors_indices(p, md);
    for ((i, &index), tree) in (0u32..).zip(&indices).take(p.k).zip(blocks(sig, tree_len)) {
        let (sk, auth) = tree.split_at(p.n.min(tree.len()));
        adrs.set_tree_height(0);
        adrs.set_tree_index(i.wrapping_shl(p.a).wrapping_add(index));
        let mut node0 = hs.f(adrs, &node(sk));
        for (j, auth) in (0..p.a).zip(blocks(auth, p.n)) {
            adrs.set_tree_height(j.wrapping_add(1));
            node0 = climb(hs, adrs, index.wrapping_shr(j), &node0, &node(auth));
        }
        pk.update(node0.get(..p.n).unwrap_or_default());
    }
    pk.finish(p.n)
}

/// `bytes` (at most 32) as a [`Node`].
fn node(bytes: &[u8]) -> Node {
    let mut out = [0; 32];
    out.iter_mut().zip(bytes).for_each(|(o, &b)| *o = b);
    out
}
