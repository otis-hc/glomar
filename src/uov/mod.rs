//! UOV (Unbalanced Oil and Vinegar), a candidate in NIST's third round of
//! additional signatures: uov-Ip, uov-Is, uov-III and uov-V of the
//! specification v3.0 (2026-08-30), ahead of any standard, in its
//! `pkc+skc` variant: the public key is `public_seed || P3`, the private key
//! `seed_sk`.
//!
//! Nothing is expanded ahead of time. `P1` and `P2`, AES-128-CTR of
//! `public_seed` (§3.2's `Expand_P`), stream through key generation, signing
//! and verification a row at a time, and the secret `O` is SHAKE256 of
//! `seed_sk` each time, so nothing here allocates or holds more than a few
//! rows. Key generation and signing run in constant time (bar the retry
//! when the linear system is singular, which the specification reveals as
//! well); verification sees public data only.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
mod gf;
#[cfg(test)]
mod tests;
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
mod vector;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::aes::Aes;
use crate::block::BlockCipher;
use crate::keccak::sponge::{RATE_256, SHAKE_SUFFIX, Sponge, shake256_into};
use crate::platform::array::copy;
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::cpu::UovTier;
use crate::platform::ct::{Choice, public_equal};
use crate::platform::zeroize::Zeroize;
use gf::{Field, axpy, combine, get, outer, set, unpack};

pub(crate) const SEED_LEN: usize = 32;
const SEED_PK_LEN: usize = 16;
pub(crate) const SALT_LEN: usize = 16;
/// Vinegar vectors tried before signing gives up (`MAX_ATTEMPT_VINEGAR`).
const ATTEMPTS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ParameterSet {
    Ip,
    Is,
    Three,
    Five,
}

#[derive(Clone, Copy)]
struct Params {
    field: Field,
    n: usize,
    /// Equations, and oil variables.
    m: usize,
}

impl Params {
    const fn n(self) -> usize {
        self.n
    }

    const fn m(self) -> usize {
        self.m
    }

    const fn v(self) -> usize {
        self.n.wrapping_sub(self.m)
    }

    /// Bytes of a vector of `m` elements: one entry of `P1`, `P2`, `P3`.
    const fn m_bytes(self) -> usize {
        self.field.bytes(self.m)
    }

    const fn v_bytes(self) -> usize {
        self.field.bytes(self.v())
    }

    const fn n_bytes(self) -> usize {
        self.field.bytes(self.n)
    }

    const fn p1_len(self) -> usize {
        self.m_bytes().wrapping_mul(triangle(self.v()))
    }
}

/// Entries of an upper-triangular `n x n` matrix.
const fn triangle(n: usize) -> usize {
    n.wrapping_mul(n.wrapping_add(1)) >> 1
}

impl ParameterSet {
    pub(crate) const ALL: [Self; 4] = [Self::Ip, Self::Is, Self::Three, Self::Five];

    /// The specification's Table 1.
    const fn params(self) -> Params {
        match self {
            Self::Ip => Params {
                field: Field::Gf256,
                n: 119,
                m: 45,
            },
            Self::Is => Params {
                field: Field::Gf16,
                n: 160,
                m: 64,
            },
            Self::Three => Params {
                field: Field::Gf256,
                n: 193,
                m: 72,
            },
            Self::Five => Params {
                field: Field::Gf256,
                n: 259,
                m: 96,
            },
        }
    }

    /// `public_seed || P3`.
    pub(crate) const fn pk_len(self) -> usize {
        let p = self.params();
        SEED_PK_LEN.wrapping_add(p.m_bytes().wrapping_mul(triangle(p.m)))
    }

    /// `s || salt`.
    pub(crate) const fn sig_len(self) -> usize {
        self.params().n_bytes().wrapping_add(SALT_LEN)
    }
}

/// The largest of every set's `$len()`.
macro_rules! max_len {
    ($len:ident) => {{
        let (mut max, mut rest): (usize, &[ParameterSet]) = (0, &ParameterSet::ALL);
        while let [set, more @ ..] = rest {
            if set.params().$len() > max {
                max = set.params().$len();
            }
            rest = more;
        }
        max
    }};
}

const MAX_N: usize = max_len!(n);
const MAX_M: usize = max_len!(m);
const MAX_V: usize = max_len!(v);
const MAX_M_BYTES: usize = max_len!(m_bytes);
const MAX_V_BYTES: usize = max_len!(v_bytes);
/// A row of `P1`, the longest stretch of `P1` or `P2` worked on at once.
const MAX_ROW: usize = MAX_V * MAX_M_BYTES;
/// `O`: `o` columns of `v` elements, or `v` rows of `o`.
const MAX_O_LEN: usize = MAX_M * MAX_V;
/// A row of the linear system: `m` coefficients and the constant, one
/// element per byte.
const MAX_SYSTEM_ROW: usize = MAX_M + 1;
/// The longest vector the vector tiers' `outer` and `combine` take.
const MAX_ITEM: usize = 192;
const _: () = assert!(MAX_M_BYTES <= MAX_ITEM && MAX_SYSTEM_ROW <= MAX_ITEM);
const _: () = assert!(MAX_V_BYTES <= MAX_ITEM);

/// AES-128-CTR keystream of `public_seed`, from a byte offset: block `i` is the
/// encryption of 12 zero bytes and `i` big-endian.
struct Keystream {
    aes: Aes,
    counter: u32,
    blocks: [[u8; 16]; 32],
    used: usize,
}

impl Keystream {
    const LEN: usize = 32 * 16;

    fn new(public_seed: &[u8; SEED_PK_LEN], offset: usize) -> Option<Self> {
        let mut stream = Self {
            aes: Aes::new(public_seed)?,
            counter: u32::try_from(offset >> 4).ok()?,
            blocks: [[0; 16]; 32],
            used: Self::LEN,
        };
        if offset & 15 != 0 {
            stream.refill();
            stream.used = offset & 15;
        }
        Some(stream)
    }

    fn refill(&mut self) {
        for block in &mut self.blocks {
            *block = [0; 16];
            if let Some(tail) = block.last_chunk_mut::<4>() {
                *tail = self.counter.to_be_bytes();
            }
            self.counter = self.counter.wrapping_add(1);
        }
        self.aes.encrypt_blocks(&mut self.blocks);
        self.used = 0;
    }

    fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.used == Self::LEN {
                self.refill();
            }
            let ready = self.blocks.as_flattened().get(self.used..);
            let ready = ready.unwrap_or_default();
            let (head, tail) = out.split_at_mut(ready.len().min(out.len()));
            copy(head, ready);
            self.used = self.used.wrapping_add(head.len());
            out = tail;
        }
    }
}

/// `public_seed` and `O`, `o` packed columns of `v` elements: SHAKE256 of
/// `seed_sk`.
fn expand_seed(p: Params, seed_sk: &[u8; SEED_LEN], o: &mut [u8; MAX_O_LEN]) -> [u8; SEED_PK_LEN] {
    let mut sponge = Sponge::<RATE_256>::new();
    sponge.update(seed_sk);
    let mut squeeze = sponge.finish(SHAKE_SUFFIX);
    let mut public_seed = [0; SEED_PK_LEN];
    squeeze.squeeze(&mut public_seed);
    let len = p.v_bytes().wrapping_mul(p.m);
    squeeze.squeeze(o.get_mut(..len).unwrap_or_default());
    public_seed
}

/// `O`'s rows, `o` elements of one byte each.
fn o_rows(p: Params, columns: &[u8], rows: &mut [u8; MAX_O_LEN]) {
    let (v, o) = (p.v(), p.m);
    let rows = rows.get_mut(..v.wrapping_mul(o)).unwrap_or_default();
    for (j, row) in (0..v).zip(blocks_mut(rows, o)) {
        let columns = blocks(columns, p.v_bytes());
        for (x, column) in row.iter_mut().zip(columns) {
            *x = get(p.field, column, j);
        }
    }
}

impl ParameterSet {
    /// Writes the public key for `seed_sk` to `pk`, of [`Self::pk_len`]
    /// bytes: `P3 = Upper(O^T (P1 O + P2))` (§3.2), accumulated a row `a`
    /// of `P1 O + P2` at a time.
    pub(crate) fn keygen(self, seed_sk: &[u8; SEED_LEN], pk: &mut [u8], tier: UovTier) {
        let p = self.params();
        let (field, v, o, mb) = (p.field, p.v(), p.m, p.m_bytes());
        let mut columns = [0; MAX_O_LEN];
        let public_seed = expand_seed(p, seed_sk, &mut columns);
        let mut rows = [0; MAX_O_LEN];
        o_rows(p, &columns, &mut rows);
        columns.zeroize();

        let Some((pk_seed, p3)) = pk.split_first_chunk_mut::<SEED_PK_LEN>() else {
            return;
        };
        *pk_seed = public_seed;
        p3.fill(0);
        let (Some(mut p1), Some(mut p2)) = (
            Keystream::new(&public_seed, 0),
            Keystream::new(&public_seed, p.p1_len()),
        ) else {
            return;
        };
        let mut row = [0; MAX_ROW];
        let mut s = [0; MAX_ROW];
        let s = s.get_mut(..o.wrapping_mul(mb)).unwrap_or_default();
        let o_rows = rows.get(..v.wrapping_mul(o)).unwrap_or_default();
        for (a, o_a) in (0..v).zip(blocks(o_rows, o)) {
            let row = row.get_mut(..v.wrapping_sub(a).wrapping_mul(mb));
            let row = row.unwrap_or_default();
            p1.read(row);
            p2.read(s);
            // S_a = P2_a + sum_b P1_ab O_b, over b >= a.
            let o_bs = blocks(o_rows, o).skip(a);
            for (entry, o_b) in blocks(row, mb).zip(o_bs) {
                outer(tier, field, s, entry, o_b);
            }
            // P3 += Upper(O_a^T S_a), a row k of P3 at a time.
            let mut rest = &mut *p3;
            let mut s_k = blocks(s, mb);
            for k in 0..o {
                let len = o.wrapping_sub(k).wrapping_mul(mb);
                let Some((p3_k, tail)) = rest.split_at_mut_checked(len) else {
                    break;
                };
                rest = tail;
                let o_ak = o_a.get(k).copied().unwrap_or(0);
                let s_from_k = s.get(k.wrapping_mul(mb)..).unwrap_or_default();
                axpy(tier, field, p3_k, s_from_k, o_ak);
                let p3_after_k = p3_k.get_mut(mb..).unwrap_or_default();
                let o_after_k = o_a.get(k.wrapping_add(1)..).unwrap_or_default();
                outer(
                    tier,
                    field,
                    p3_after_k,
                    s_k.next().unwrap_or_default(),
                    o_after_k,
                );
            }
        }
        rows.zeroize();
        s.zeroize();
    }

    /// Signs `msg` with `salt` into `out`, of [`Self::sig_len`] bytes
    /// (§3.3). `false`, with `out` untouched, if every vinegar vector gives
    /// a singular system (probability about `2^-1000` or below).
    pub(crate) fn sign(
        self,
        seed_sk: &[u8; SEED_LEN],
        msg: &[u8],
        salt: &[u8; SALT_LEN],
        out: &mut [u8],
        tier: UovTier,
    ) -> bool {
        let p = self.params();
        let (field, v, o, mb) = (p.field, p.v(), p.m, p.m_bytes());
        let mut columns = [0; MAX_O_LEN];
        let public_seed = expand_seed(p, seed_sk, &mut columns);
        let mut rows = [0; MAX_O_LEN];
        o_rows(p, &columns, &mut rows);

        let mut digest = [0; MAX_M_BYTES];
        let digest = digest.get_mut(..mb).unwrap_or_default();
        shake256_into(&[msg, salt], digest);
        let mut vinegar_hash = Sponge::<RATE_256>::new();
        vinegar_hash.update(msg);
        vinegar_hash.update(salt);
        vinegar_hash.update(seed_sk);

        let mut vinegar = [0; MAX_V_BYTES];
        let vinegar = vinegar.get_mut(..p.v_bytes()).unwrap_or_default();
        let mut vinegar_elements = [0; MAX_V];
        let vinegar_elements = vinegar_elements.get_mut(..v).unwrap_or_default();
        let mut x = [0; MAX_M];
        let x = x.get_mut(..o).unwrap_or_default();
        let mut signed = false;
        for ctr in (0..=u8::MAX).take(ATTEMPTS) {
            let mut hash = vinegar_hash.clone();
            hash.update(&[ctr]);
            hash.finish(SHAKE_SUFFIX).squeeze(vinegar);
            unpack(field, vinegar_elements, vinegar);
            let solved = solve(p, &public_seed, &rows, vinegar_elements, digest, x, tier);
            if solved.declassify() {
                signed = true;
                break;
            }
        }
        if signed {
            // s = (v + O x, x) || salt.
            let (s_v, rest) = out.split_at_mut(p.v_bytes().min(out.len()));
            copy(s_v, vinegar);
            let o_columns = columns
                .get(..p.v_bytes().wrapping_mul(o))
                .unwrap_or_default();
            combine(tier, field, s_v, o_columns, x);
            let (s_o, salt_out) = rest.split_at_mut(field.bytes(o).min(rest.len()));
            for (k, &x_k) in (0..o).zip(&*x) {
                set(field, s_o, k, x_k);
            }
            copy(salt_out, salt);
        }
        columns.zeroize();
        rows.zeroize();
        vinegar.zeroize();
        vinegar_elements.zeroize();
        x.zeroize();
        signed
    }

    /// Whether `sig` is a signature of `msg` under `pk`: `P(s) = H(msg ||
    /// salt)` (§3.4). The public map sums each entry of `P1`, `P2` and `P3`
    /// into a bucket by its coefficient `s_i s_j`, then each bucket times
    /// its coefficient: in GF(256), by the coefficient's low nibble and its
    /// high one separately.
    pub(crate) fn verify(self, pk: &[u8], msg: &[u8], sig: &[u8], tier: UovTier) -> bool {
        let params = self.params();
        let (field, v, o, mb) = (params.field, params.v(), params.m, params.m_bytes());
        if pk.len() != self.pk_len() || sig.len() != self.sig_len() {
            return false;
        }
        let (Some((public_seed, p3)), Some((point, salt))) = (
            pk.split_first_chunk::<SEED_PK_LEN>(),
            sig.split_at_checked(params.n_bytes()),
        ) else {
            return false;
        };
        let mut w = [0; MAX_N];
        let w = w.get_mut(..params.n).unwrap_or_default();
        unpack(field, w, point);
        let (w_v, w_o) = w.split_at(v.min(w.len()));

        let mut low = [[0; MAX_M_BYTES]; 16];
        let mut high = [[0; MAX_M_BYTES]; 16];
        let mut add = |coefficient: u8, entry: &[u8]| {
            let xor = |bucket: Option<&mut [u8; MAX_M_BYTES]>| {
                if let Some(bucket) = bucket {
                    bucket.iter_mut().zip(entry).for_each(|(b, &e)| *b ^= e);
                }
            };
            xor(low.get_mut(usize::from(coefficient & 0x0f)));
            if field == Field::Gf256 {
                xor(high.get_mut(usize::from(coefficient >> 4)));
            }
        };
        let Some(mut stream) = Keystream::new(public_seed, 0) else {
            return false;
        };
        let mut row = [0; MAX_ROW];
        // P1, the vinegar-vinegar terms.
        for (i, &w_i) in (0..v).zip(w_v) {
            let row = row.get_mut(..v.wrapping_sub(i).wrapping_mul(mb));
            let row = row.unwrap_or_default();
            stream.read(row);
            let products = products(field, w_i);
            let w_js = w_v.get(i..).unwrap_or_default();
            for (entry, &w_j) in blocks(row, mb).zip(w_js) {
                add(products.get(usize::from(w_j)).copied().unwrap_or(0), entry);
            }
        }
        // P2, the vinegar-oil terms.
        for &w_i in w_v {
            let row = row.get_mut(..o.wrapping_mul(mb)).unwrap_or_default();
            stream.read(row);
            let products = products(field, w_i);
            for (entry, &w_j) in blocks(row, mb).zip(w_o) {
                add(products.get(usize::from(w_j)).copied().unwrap_or(0), entry);
            }
        }
        // P3, the oil-oil terms.
        let mut rest = p3;
        for (i, &w_i) in (0..o).zip(w_o) {
            let len = o.wrapping_sub(i).wrapping_mul(mb);
            let Some((row, tail)) = rest.split_at_checked(len) else {
                return false;
            };
            rest = tail;
            let products = products(field, w_i);
            let w_js = w_o.get(i..).unwrap_or_default();
            for (entry, &w_j) in blocks(row, mb).zip(w_js) {
                add(products.get(usize::from(w_j)).copied().unwrap_or(0), entry);
            }
        }

        let mut evaluated = [0; MAX_M_BYTES];
        let evaluated = evaluated.get_mut(..mb).unwrap_or_default();
        for (c, (low, high)) in (0..16u8).zip(low.iter().zip(&high)) {
            axpy(tier, field, evaluated, low.get(..mb).unwrap_or_default(), c);
            if field == Field::Gf256 {
                axpy(
                    tier,
                    field,
                    evaluated,
                    high.get(..mb).unwrap_or_default(),
                    c << 4,
                );
            }
        }
        let mut digest = [0; MAX_M_BYTES];
        let digest = digest.get_mut(..mb).unwrap_or_default();
        shake256_into(&[msg, salt], digest);
        public_equal(evaluated, digest)
    }
}

/// `w x` for every element `x`: a public multiplication table.
fn products(field: Field, w: u8) -> [u8; 256] {
    let mut table = [0; 256];
    let size = match field {
        Field::Gf16 => 16,
        Field::Gf256 => 256,
    };
    for (x, out) in (0..=u8::MAX).zip(table.iter_mut().take(size)) {
        *out = field.mul(w, x);
    }
    table
}

/// Solves the system `L x = y`, where `L = v^T ((P1 + P1^T) O + P2)` (one
/// column per oil variable) and `y = digest - v^T P1 v`, for `x`, in
/// constant time. `0` if `L` is singular.
///
/// `v^T P1` streams by rows: a row's `sum_j v_j P1_ij` gives both its share
/// of `v^T P1 v` and, with the diagonal removed, of `(P1 + P1^T) v` at `i`;
/// the rest of `(P1 + P1^T) v` comes from `v_i P1_ij` at each `j > i`.
fn solve(
    params: Params,
    public_seed: &[u8; SEED_PK_LEN],
    o_rows: &[u8; MAX_O_LEN],
    vinegar: &[u8],
    digest: &[u8],
    x: &mut [u8],
    tier: UovTier,
) -> Choice {
    let (field, v, o, mb) = (params.field, params.v(), params.m, params.m_bytes());
    let Some(mut stream) = Keystream::new(public_seed, 0) else {
        return Choice::from_bit(0);
    };
    let mut target = [0; MAX_M_BYTES];
    let target = target.get_mut(..mb).unwrap_or_default();
    copy(target, digest);
    // (P1 + P1^T) v: v vectors of m elements.
    let mut sym = [0; MAX_ROW];
    let sym = sym.get_mut(..v.wrapping_mul(mb)).unwrap_or_default();
    let mut row = [0; MAX_ROW];
    for (i, &v_i) in (0..v).zip(vinegar) {
        let row = row.get_mut(..v.wrapping_sub(i).wrapping_mul(mb));
        let row = row.unwrap_or_default();
        stream.read(row);
        let mut acc = [0; MAX_M_BYTES];
        let acc = acc.get_mut(..mb).unwrap_or_default();
        combine(tier, field, acc, row, vinegar.get(i..).unwrap_or_default());
        axpy(tier, field, target, acc, v_i);
        let sym_from_i = sym.get_mut(i.wrapping_mul(mb)..).unwrap_or_default();
        let (Some((diagonal, rest)), Some((sym_i, after_i))) = (
            row.split_at_checked(mb),
            sym_from_i.split_at_mut_checked(mb),
        ) else {
            break;
        };
        axpy(tier, field, acc, diagonal, v_i);
        sym_i.iter_mut().zip(&*acc).for_each(|(s, &a)| *s ^= a);
        axpy(tier, field, after_i, rest, v_i);
    }
    // L's columns: v^T P2, then (P1 + P1^T) v times O's rows.
    let mut columns = [0; MAX_ROW];
    let columns = columns.get_mut(..o.wrapping_mul(mb)).unwrap_or_default();
    for &v_i in vinegar {
        let row = row.get_mut(..o.wrapping_mul(mb)).unwrap_or_default();
        stream.read(row);
        axpy(tier, field, columns, row, v_i);
    }
    let o_rows = o_rows.get(..v.wrapping_mul(o)).unwrap_or_default();
    for (sym_j, o_j) in blocks(sym, mb).zip(blocks(o_rows, o)) {
        outer(tier, field, columns, sym_j, o_j);
    }

    // The augmented system, one element per byte: equation e's row is
    // L's element e of each column, then y_e.
    let width = o.wrapping_add(1);
    let mut system = [0; MAX_M * MAX_SYSTEM_ROW];
    let system = system
        .get_mut(..params.m.wrapping_mul(width))
        .unwrap_or_default();
    for (e, equation) in (0..params.m).zip(blocks_mut(system, width)) {
        let (coefficients, constant) = equation.split_at_mut(o.min(equation.len()));
        for (c, column) in coefficients.iter_mut().zip(blocks(columns, mb)) {
            *c = get(field, column, e);
        }
        if let Some(constant) = constant.first_mut() {
            *constant = get(field, target, e);
        }
    }
    let solved = gauss_jordan(field, system, o, tier);
    for (x_k, equation) in x.iter_mut().zip(blocks(system, width)) {
        *x_k = equation.last().copied().unwrap_or(0);
    }
    row.zeroize();
    sym.zeroize();
    columns.zeroize();
    system.zeroize();
    solved
}

/// Reduces the `n x (n + 1)` system, one element per byte, to `[I | x]`
/// in constant time: each pivot is made nonzero by adding the rows below
/// while it is zero, scaled to one, and cleared from every other row.
/// `0` if the system is singular.
fn gauss_jordan(field: Field, system: &mut [u8], n: usize, tier: UovTier) -> Choice {
    let width = n.wrapping_add(1);
    let mut nonsingular = 1;
    let mut pivot_row = [0; MAX_SYSTEM_ROW];
    let pivot_row = pivot_row.get_mut(..width).unwrap_or_default();
    let mut factors = [0; MAX_M];
    let factors = factors.get_mut(..n).unwrap_or_default();
    for i in 0..n {
        let (above, from_i) = system.split_at_mut(i.wrapping_mul(width).min(system.len()));
        let Some((row_i, below)) = from_i.split_at_mut_checked(width) else {
            break;
        };
        for row_j in blocks(below, width) {
            let zero = Choice::is_zero(u64::from(row_i.get(i).copied().unwrap_or(0)));
            axpy(tier, field, row_i, row_j, zero.bit());
        }
        let pivot = row_i.get(i).copied().unwrap_or(0);
        nonsingular &= Choice::is_zero(u64::from(pivot)).bit() ^ 1;
        copy(pivot_row, row_i);
        row_i.fill(0);
        axpy(tier, field, row_i, pivot_row, field.inv(pivot));
        copy(pivot_row, row_i);
        let rows = blocks(above, width);
        let rows = rows.chain([&*row_i]).chain(blocks(below, width));
        for (f, row) in factors.iter_mut().zip(rows) {
            *f = row.get(i).copied().unwrap_or(0);
        }
        if let Some(f) = factors.get_mut(i) {
            *f = 0;
        }
        outer(tier, field, system, pivot_row, factors);
    }
    pivot_row.zeroize();
    factors.zeroize();
    Choice::from_bit(nonsingular)
}
