//! `FrodoKEM`, the plain-LWE KEM of the `FrodoKEM` team's ISO proposal (2023)
//! and its reference implementation: FrodoKEM-640, -976 and -1344, with `A`
//! expanded by AES-128 or SHAKE128, salted (`FrodoKEM`) or not (`eFrodoKEM`,
//! for ephemeral keys).
//!
//! Run on [`Params`] at run time. `A` never exists whole: [`matrix`] makes
//! it four rows at a time and multiplies as it goes, so the largest buffers
//! are the `8 x n` secrets. Arithmetic is mod `2^16`, masked to `q` when
//! packed. Decapsulation re-encrypts into a comparison, not a buffer, and
//! rejects implicitly.

mod matrix;
#[cfg(test)]
mod tests;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::keccak::sponge::{
    RATE_128, RATE_256, SHAKE_SUFFIX, Sponge, Squeeze, shake128, shake256,
};
use crate::platform::array::copy;
use crate::platform::cpu::FrodoTier;
use crate::platform::ct::Choice;
use crate::platform::zeroize::{Zeroize, overwrite};

const NBAR: usize = 8;
const SEED_A_LEN: usize = 16;
const MAX_N: usize = 1344;
/// The longest `len_sec / 8`: also the longest `mu`, `s` and `pkh`.
const MAX_SEC: usize = 32;

/// A row of `n` coefficients.
type Row = [i16; MAX_N];
/// `8 x n`: a secret, transposed where it multiplies from the right, or `B'`.
type Rows = [Row; NBAR];
/// `8 x 8`, row-major.
type Small = [i16; NBAR * NBAR];

/// How `A` is expanded from `seed_A`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expander {
    Aes,
    Shake,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Params {
    n: usize,
    logq: usize,
    /// Bits of `mu` per coefficient.
    b: usize,
    /// The error distribution's CDF.
    cdf: &'static [u16],
    expander: Expander,
    /// `eFrodoKEM`: no salt, and a `seed_SE` of `len_sec` bits.
    ephemeral: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ParameterSet {
    Frodo640Aes,
    Frodo640Shake,
    Frodo976Aes,
    Frodo976Shake,
    Frodo1344Aes,
    Frodo1344Shake,
    EFrodo640Aes,
    EFrodo640Shake,
    EFrodo976Aes,
    EFrodo976Shake,
    EFrodo1344Aes,
    EFrodo1344Shake,
}

const CDF_640: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
const CDF_976: [u16; 11] = [
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767,
];
const CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

impl ParameterSet {
    pub(crate) const ALL: [Self; 12] = [
        Self::Frodo640Aes,
        Self::Frodo640Shake,
        Self::Frodo976Aes,
        Self::Frodo976Shake,
        Self::Frodo1344Aes,
        Self::Frodo1344Shake,
        Self::EFrodo640Aes,
        Self::EFrodo640Shake,
        Self::EFrodo976Aes,
        Self::EFrodo976Shake,
        Self::EFrodo1344Aes,
        Self::EFrodo1344Shake,
    ];

    pub(crate) const fn params(self) -> Params {
        use Expander::{Aes, Shake};
        let (n, expander, ephemeral) = match self {
            Self::Frodo640Aes => (640, Aes, false),
            Self::Frodo640Shake => (640, Shake, false),
            Self::Frodo976Aes => (976, Aes, false),
            Self::Frodo976Shake => (976, Shake, false),
            Self::Frodo1344Aes => (1344, Aes, false),
            Self::Frodo1344Shake => (1344, Shake, false),
            Self::EFrodo640Aes => (640, Aes, true),
            Self::EFrodo640Shake => (640, Shake, true),
            Self::EFrodo976Aes => (976, Aes, true),
            Self::EFrodo976Shake => (976, Shake, true),
            Self::EFrodo1344Aes => (1344, Aes, true),
            Self::EFrodo1344Shake => (1344, Shake, true),
        };
        let (logq, b, cdf): (usize, usize, &'static [u16]) = match n {
            640 => (15, 2, &CDF_640),
            976 => (16, 3, &CDF_976),
            _ => (16, 4, &CDF_1344),
        };
        Params {
            n,
            logq,
            b,
            cdf,
            expander,
            ephemeral,
        }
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

pub(crate) const MAX_PK_LEN: usize = max_len!(pk_len);
pub(crate) const MAX_KEYGEN_LEN: usize = max_len!(keygen_len);
const MAX_SEED_SE_LEN: usize = max_len!(seed_se_len);

/// Where re-encryption's ciphertext goes: out, or into a comparison.
enum Sink<'a> {
    Write(&'a mut [u8]),
    Compare { expected: &'a [u8], diff: u8 },
}

impl Sink<'_> {
    fn emit(&mut self, at: usize, bytes: &[u8]) {
        match self {
            Self::Write(out) => {
                if let Some(out) = out.get_mut(at..) {
                    copy(out, bytes);
                }
            }
            Self::Compare { expected, diff } => {
                let expected = expected.get(at..).unwrap_or_default();
                *diff |= bytes
                    .iter()
                    .zip(expected)
                    .fold(0, |acc, (x, y)| acc | (x ^ y));
            }
        }
    }
}

/// FrodoKEM-640 hashes with SHAKE128, the others with SHAKE256.
enum Xof {
    Shake128(Squeeze<RATE_128>),
    Shake256(Squeeze<RATE_256>),
}

impl Xof {
    fn squeeze(&mut self, out: &mut [u8]) {
        match self {
            Self::Shake128(xof) => xof.squeeze(out),
            Self::Shake256(xof) => xof.squeeze(out),
        }
    }
}

/// [`Xof`]'s input, absorbed a piece at a time.
enum Absorb {
    Shake128(Sponge<RATE_128>),
    Shake256(Sponge<RATE_256>),
}

impl Absorb {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Shake128(sponge) => sponge.update(data),
            Self::Shake256(sponge) => sponge.update(data),
        }
    }

    fn finish(self) -> Xof {
        match self {
            Self::Shake128(sponge) => Xof::Shake128(sponge.finish(SHAKE_SUFFIX)),
            Self::Shake256(sponge) => Xof::Shake256(sponge.finish(SHAKE_SUFFIX)),
        }
    }
}

impl Params {
    /// `len_sec / 8`: the length of `s`, `mu`, `pkh`, `k` and the secret.
    pub(crate) const fn sec(&self) -> usize {
        self.b.wrapping_mul(NBAR)
    }

    const fn seed_se_len(&self) -> usize {
        if self.ephemeral {
            self.sec()
        } else {
            self.sec().wrapping_mul(2)
        }
    }

    pub(crate) const fn salt_len(&self) -> usize {
        if self.ephemeral {
            0
        } else {
            self.sec().wrapping_mul(2)
        }
    }

    /// Key generation's randomness: `s || seed_SE || z`.
    pub(crate) const fn keygen_len(&self) -> usize {
        self.sec()
            .wrapping_add(self.seed_se_len())
            .wrapping_add(SEED_A_LEN)
    }

    /// `B` or `B'` packed: `8 n` coefficients of `logq` bits.
    const fn c1_len(&self) -> usize {
        self.logq.wrapping_mul(self.n)
    }

    /// `C` packed.
    const fn c2_len(&self) -> usize {
        self.logq.wrapping_mul(NBAR)
    }

    /// `seed_A || b`.
    pub(crate) const fn pk_len(&self) -> usize {
        SEED_A_LEN.wrapping_add(self.c1_len())
    }

    /// `c1 || c2 || salt`.
    pub(crate) const fn ct_len(&self) -> usize {
        self.c1_len()
            .wrapping_add(self.c2_len())
            .wrapping_add(self.salt_len())
    }

    fn xof(&self, parts: &[&[u8]]) -> Xof {
        if self.n == 640 {
            Xof::Shake128(shake128(parts))
        } else {
            Xof::Shake256(shake256(parts))
        }
    }

    const fn absorb(&self) -> Absorb {
        if self.n == 640 {
            Absorb::Shake128(Sponge::new())
        } else {
            Absorb::Shake256(Sponge::new())
        }
    }

    /// `pkh`, `len_sec` bits of the hash of `pk`, zero-padded.
    pub(crate) fn hash_pk(&self, pk: &[u8]) -> [u8; MAX_SEC] {
        let mut pkh = [0; MAX_SEC];
        self.xof(&[pk])
            .squeeze(pkh.get_mut(..self.sec()).unwrap_or_default());
        pkh
    }

    /// `S^T`, sampled from `seed_SE` as `KeyGen` does; the XOF goes on to
    /// `E`.
    fn secret_matrix(&self, seed_se: &[u8], st: &mut Rows) -> Xof {
        let mut xof = self.xof(&[&[0x5f], seed_se]);
        for row in st {
            self.sample(&mut xof, row.get_mut(..self.n).unwrap_or_default());
        }
        xof
    }

    /// `KeyGen` from `s || seed_SE || z`: `pk`, of [`Self::pk_len`] bytes,
    /// goes to `pk` in order, a piece at a time, and is hashed on the way;
    /// returns `pkh`. The secret key is `randomness` itself: `s` and `S^T`,
    /// sampled again from `seed_SE`.
    #[expect(
        clippy::large_stack_arrays,
        reason = "FrodoKEM-1344's matrices; SECURITY.md budgets the stack"
    )]
    pub(crate) fn keygen(&self, randomness: &[u8], mut pk: impl FnMut(&[u8])) -> [u8; MAX_SEC] {
        let tier = FrodoTier::get();
        let n = self.n;
        let Some((_, seed_se, z)) = self.split_randomness(randomness) else {
            return [0; MAX_SEC];
        };
        let mut seed_a = [0; SEED_A_LEN];
        self.xof(&[z]).squeeze(&mut seed_a);
        let mut hash = self.absorb();
        let mut emit = |bytes: &[u8]| {
            hash.update(bytes);
            pk(bytes);
        };
        emit(&seed_a);
        let mut st: Rows = [[0; MAX_N]; NBAR];
        let mut xof = self.secret_matrix(seed_se, &mut st);
        // B = A S + E, the rows of E sampled as each block of B is packed.
        matrix::for_each_block(self, &seed_a, |block| {
            let products = matrix::mul_as(tier, block, &st, n);
            let mut e = [[0; NBAR]; matrix::BLOCK_ROWS];
            self.sample(&mut xof, e.as_flattened_mut());
            for (product, row) in products.iter().zip(&mut e) {
                for (x, p) in row.iter_mut().zip(product) {
                    *x = x.wrapping_add(*p);
                }
                emit(
                    self.pack(row)
                        .get(16_usize.wrapping_sub(self.logq)..)
                        .unwrap_or_default(),
                );
            }
            overwrite(&mut e, [[0; NBAR]; matrix::BLOCK_ROWS]);
        });
        wipe(&mut st);
        let mut pkh = [0; MAX_SEC];
        hash.finish()
            .squeeze(pkh.get_mut(..self.sec()).unwrap_or_default());
        pkh
    }

    /// [`Self::keygen`] into `pk`, of [`Self::pk_len`] bytes.
    pub(crate) fn keygen_into(&self, randomness: &[u8], pk: &mut [u8]) -> [u8; MAX_SEC] {
        let mut rest = pk;
        self.keygen(randomness, |bytes| {
            let taken = core::mem::take(&mut rest);
            let (out, more) = taken.split_at_mut(bytes.len().min(taken.len()));
            copy(out, bytes);
            rest = more;
        })
    }

    /// `s`, `seed_SE` and `z` of `KeyGen`'s randomness.
    fn split_randomness<'a>(&self, randomness: &'a [u8]) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
        let (s, rest) = randomness.split_at_checked(self.sec())?;
        let (seed_se, z) = rest.split_at_checked(self.seed_se_len())?;
        Some((s, seed_se, z))
    }

    /// `Encaps` with `mu || salt`, into `ct` of [`Self::ct_len`] bytes. The
    /// secret is the first [`Self::sec`] bytes of the result.
    pub(crate) fn encaps(
        &self,
        pk: &[u8],
        pkh: &[u8],
        randomness: &[u8],
        ct: &mut [u8],
    ) -> [u8; 32] {
        let Some((mu, salt)) = randomness.split_at_checked(self.sec()) else {
            return [0; 32];
        };
        let mut seeds = [0; MAX_SEED_SE_LEN + MAX_SEC];
        let seeds = seeds
            .get_mut(..self.seed_se_len().wrapping_add(self.sec()))
            .unwrap_or_default();
        self.xof(&[pkh.get(..self.sec()).unwrap_or_default(), mu, salt])
            .squeeze(seeds);
        let (seed_se, k) = seeds.split_at(self.seed_se_len().min(seeds.len()));
        let ciphertext = self.c1_len().wrapping_add(self.c2_len());
        if let Some((c, ct_salt)) = ct.split_at_mut_checked(ciphertext) {
            let (seed_a, b) = pk.split_at(SEED_A_LEN.min(pk.len()));
            self.encrypt(
                seed_a,
                PublicMatrix::Packed(b),
                seed_se,
                mu,
                &mut Sink::Write(c),
            );
            copy(ct_salt, salt);
        }
        let secret = self.shared_secret(ct, k);
        seeds.zeroize();
        secret
    }

    /// `Decaps` of `ct`, of [`Self::ct_len`] bytes, with the key from
    /// [`Self::keygen`]'s `randomness` and `pkh`: a ciphertext that does not
    /// re-encrypt to itself gets the secret of `s` instead. `B` is not
    /// needed: re-encryption takes `S' B` as `(S' A) S + S' E`.
    #[expect(
        clippy::large_stack_arrays,
        reason = "FrodoKEM-1344's matrices; SECURITY.md budgets the stack"
    )]
    pub(crate) fn decaps(&self, randomness: &[u8], pkh: &[u8], ct: &[u8]) -> [u8; 32] {
        let ciphertext = self.c1_len().wrapping_add(self.c2_len());
        let (Some((s, seed_se, z)), Some((c, salt))) = (
            self.split_randomness(randomness),
            ct.split_at_checked(ciphertext),
        ) else {
            return [0; 32];
        };
        let mut seed_a = [0; SEED_A_LEN];
        self.xof(&[z]).squeeze(&mut seed_a);
        let mut st: Rows = [[0; MAX_N]; NBAR];
        let mut e_rows = self.secret_matrix(seed_se, &mut st);
        let mut mu = [0; MAX_SEC];
        let mu = mu.get_mut(..self.sec()).unwrap_or_default();
        self.decrypt(&st, c, mu);
        let mut seeds = [0; MAX_SEED_SE_LEN + MAX_SEC];
        let seeds = seeds
            .get_mut(..self.seed_se_len().wrapping_add(self.sec()))
            .unwrap_or_default();
        self.xof(&[pkh.get(..self.sec()).unwrap_or_default(), mu, salt])
            .squeeze(seeds);
        let (seed_se, k) = seeds.split_at_mut(self.seed_se_len().min(seeds.len()));
        let mut sink = Sink::Compare {
            expected: c,
            diff: 0,
        };
        let public = PublicMatrix::Derived {
            st: &st,
            e: &mut e_rows,
        };
        self.encrypt(&seed_a, public, seed_se, mu, &mut sink);
        let Sink::Compare { diff, .. } = sink else {
            return [0; 32];
        };
        let differ = !Choice::is_zero(u64::from(diff)).mask();
        for (k, s) in k.iter_mut().zip(s) {
            *k ^= differ & (*k ^ s);
        }
        let secret = self.shared_secret(ct, k);
        wipe(&mut st);
        mu.zeroize();
        seeds.zeroize();
        secret
    }

    fn shared_secret(&self, ct: &[u8], k: &[u8]) -> [u8; 32] {
        let mut secret = [0; 32];
        self.xof(&[ct, k])
            .squeeze(secret.get_mut(..self.sec()).unwrap_or_default());
        secret
    }

    /// `mu' = Frodo.Decode(C - B' S)`.
    // Never inlined, so that `decaps` reuses one frame for both halves.
    #[inline(never)]
    fn decrypt(&self, st: &Rows, c: &[u8], mu: &mut [u8]) {
        let tier = FrodoTier::get();
        let n = self.n;
        let (c1, c2) = c.split_at(self.c1_len().min(c.len()));
        let mut w: Small = [0; NBAR * NBAR];
        for (row, bytes) in w
            .as_chunks_mut::<NBAR>()
            .0
            .iter_mut()
            .zip(pieces(c2, self.logq))
        {
            *row = self.unpack(bytes);
        }
        // B' S, its rows unpacked four at a time into a block as A's.
        let mut block = matrix::empty_block();
        let row_len = self.c1_len() >> 3;
        let mut w_rows = w.as_chunks_mut::<NBAR>().0.iter_mut();
        let blocks = (0..n).step_by(matrix::BLOCK_ROWS);
        for (_, packed) in blocks.zip(pieces(c1, row_len.wrapping_mul(matrix::BLOCK_ROWS))) {
            for (row, packed) in block.iter_mut().zip(pieces(packed, row_len)) {
                let bytes = row.as_chunks_mut::<16>().0.iter_mut();
                for (out, eight) in bytes.zip(pieces(packed, self.logq)) {
                    let values = self.unpack(eight);
                    for (pair, x) in out.as_chunks_mut::<2>().0.iter_mut().zip(values) {
                        *pair = x.to_le_bytes();
                    }
                }
            }
            for (product, w) in matrix::mul_as(tier, &block, st, n)
                .iter()
                .zip(w_rows.by_ref())
            {
                for (w, p) in w.iter_mut().zip(product) {
                    *w = w.wrapping_sub(*p);
                }
            }
        }
        self.decode(&w, mu);
        overwrite(&mut w, [0; NBAR * NBAR]);
    }

    /// `c1 || c2` of `Enc`: `B' = S' A + E'` and `C = S' B + E'' +
    /// Frodo.Encode(mu)`, with `S' || E' || E''` from `seed_SE`.
    // Never inlined, so that `decaps` reuses one frame for both halves.
    #[inline(never)]
    #[expect(
        clippy::large_stack_arrays,
        reason = "FrodoKEM-1344's matrices; SECURITY.md budgets the stack"
    )]
    fn encrypt(
        &self,
        seed_a: &[u8],
        b: PublicMatrix<'_>,
        seed_se: &[u8],
        mu: &[u8],
        sink: &mut Sink<'_>,
    ) {
        let tier = FrodoTier::get();
        let n = self.n;
        let mut xof = self.xof(&[&[0x96], seed_se]);
        let (mut sp, mut bp): (Rows, Rows) = ([[0; MAX_N]; NBAR], [[0; MAX_N]; NBAR]);
        for row in sp.iter_mut().chain(&mut bp) {
            self.sample(&mut xof, row.get_mut(..n).unwrap_or_default());
        }
        // `S' B = (B' - E') S + S' E` where only `B = A S + E`'s secrets are
        // at hand: `-E' S` now, while `bp` holds `E'`.
        let mut v: Small = [0; NBAR * NBAR];
        if let PublicMatrix::Derived { st, .. } = &b {
            for (v, x) in v.iter_mut().zip(products(&bp, st, n)) {
                *v = v.wrapping_sub(x);
            }
        }
        let mut first = 0;
        matrix::for_each_block(self, seed_a, |block| {
            let column: [[i16; matrix::BLOCK_ROWS]; NBAR] = core::array::from_fn(|k| {
                let row = sp.get(k).and_then(|row| row.get(first..));
                core::array::from_fn(|r| row.and_then(|row| row.get(r)).copied().unwrap_or(0))
            });
            matrix::mul_sa(tier, block, &column, &mut bp, n);
            first = first.wrapping_add(matrix::BLOCK_ROWS);
        });
        let mut at = 0;
        for row in &bp {
            for eight in row.get(..n).unwrap_or_default().as_chunks::<NBAR>().0 {
                self.emit(sink, &mut at, eight);
            }
        }
        let mut e2: Small = [0; NBAR * NBAR];
        self.sample(&mut xof, &mut e2);
        for (v, e) in v.iter_mut().zip(e2) {
            *v = v.wrapping_add(e);
        }
        match b {
            PublicMatrix::Packed(b) => {
                for (j, bytes) in (0..n).zip(pieces(b, self.logq)) {
                    add_column_products(&mut v, &sp, j, &self.unpack(bytes));
                }
            }
            PublicMatrix::Derived { st, e } => {
                for (v, x) in v.iter_mut().zip(products(&bp, st, n)) {
                    *v = v.wrapping_add(x);
                }
                let mut rows: Small = [0; NBAR * NBAR];
                for first in (0..n).step_by(NBAR) {
                    self.sample(e, &mut rows);
                    for (j, e_row) in
                        (first..first.wrapping_add(NBAR)).zip(rows.as_chunks::<NBAR>().0)
                    {
                        add_column_products(&mut v, &sp, j, e_row);
                    }
                }
                overwrite(&mut rows, [0; NBAR * NBAR]);
            }
        }
        for (v, m) in v.iter_mut().zip(self.encode(mu)) {
            *v = v.wrapping_add(m);
        }
        for eight in v.as_chunks::<NBAR>().0 {
            self.emit(sink, &mut at, eight);
        }
        wipe(&mut sp);
        wipe(&mut bp);
        overwrite(&mut v, [0; NBAR * NBAR]);
        overwrite(&mut e2, [0; NBAR * NBAR]);
    }

    fn emit(&self, sink: &mut Sink<'_>, at: &mut usize, eight: &[i16; NBAR]) {
        let packed = self.pack(eight);
        sink.emit(
            *at,
            packed
                .get(16_usize.wrapping_sub(self.logq)..)
                .unwrap_or_default(),
        );
        *at = at.wrapping_add(self.logq);
    }

    /// `Frodo.SampleMatrix` into `out`, from the next `2 len(out)` bytes of
    /// `xof`. `Frodo.Sample` inverts the CDF by comparing against every
    /// entry but the last, a whole chunk per entry, which vectorizes.
    fn sample(&self, xof: &mut Xof, out: &mut [i16]) {
        const CHUNK: usize = 64;
        let table = self.cdf.split_last().map_or(&[][..], |(_, rest)| rest);
        let mut r = [0u16; CHUNK];
        let mut sample = [0u16; CHUNK];
        for chunk in out.chunks_mut(CHUNK) {
            let mut bytes = [0; 2 * CHUNK];
            xof.squeeze(
                bytes
                    .get_mut(..chunk.len().wrapping_mul(2))
                    .unwrap_or_default(),
            );
            for (r, b) in r.iter_mut().zip(bytes.as_chunks::<2>().0) {
                *r = u16::from_le_bytes(*b);
            }
            bytes.zeroize();
            sample = [0; CHUNK];
            for c in table {
                for (s, r) in sample.iter_mut().zip(&r) {
                    *s = s.wrapping_add(c.wrapping_sub(r >> 1) >> 15);
                }
            }
            for ((x, s), r) in chunk.iter_mut().zip(&sample).zip(&r) {
                let sign = r & 1;
                *x = (sign.wrapping_neg() ^ s).wrapping_add(sign).cast_signed();
            }
        }
        overwrite(&mut r, [0; CHUNK]);
        overwrite(&mut sample, [0; CHUNK]);
    }

    /// Eight coefficients' low `logq` bits, most significant first, in the
    /// last `logq` bytes.
    // Shifts by a constant: a variable `u128` shift becomes blends.
    fn pack(&self, values: &[i16; NBAR]) -> [u8; 16] {
        if self.logq == 15 {
            pack::<15>(values)
        } else {
            pack::<16>(values)
        }
    }

    /// [`Self::pack`]'s inverse, from `logq` bytes.
    fn unpack(&self, bytes: &[u8]) -> [i16; NBAR] {
        if self.logq == 15 {
            unpack::<15>(bytes)
        } else {
            unpack::<16>(bytes)
        }
    }

    /// `Frodo.Encode`: `B` bits of `mu` into the top of each coefficient.
    fn encode(&self, mu: &[u8]) -> Small {
        let (b, shift) = (amount(self.b), amount(self.logq.wrapping_sub(self.b)));
        let mask = 1u64.wrapping_shl(b).wrapping_sub(1);
        let mut out: Small = [0; NBAR * NBAR];
        for (row, bytes) in out
            .as_chunks_mut::<NBAR>()
            .0
            .iter_mut()
            .zip(pieces(mu, self.b))
        {
            let mut word = [0; 8];
            copy(&mut word, bytes);
            let word = u64::from_le_bytes(word);
            for (j, x) in (0..8u32).zip(row.iter_mut()) {
                let bits = word.wrapping_shr(b.wrapping_mul(j)) & mask;
                // `bits` fits 16 bits; `try_from` would branch on it unoptimised.
                let [low, high, ..] = bits.to_le_bytes();
                let value = u16::from_le_bytes([low, high]).wrapping_shl(shift);
                *x = value.cast_signed();
            }
        }
        out
    }

    /// `Frodo.Decode`: each coefficient rounded to its top `B` bits mod `q`.
    fn decode(&self, w: &Small, mu: &mut [u8]) {
        let (b, shift) = (amount(self.b), amount(self.logq.wrapping_sub(self.b)));
        let mask_q = 1u64.wrapping_shl(amount(self.logq)).wrapping_sub(1);
        let mask_b = 1u64.wrapping_shl(b).wrapping_sub(1);
        for (row, out) in w.as_chunks::<NBAR>().0.iter().zip(pieces_mut(mu, self.b)) {
            let mut word = 0u64;
            for (j, x) in (0..8u32).zip(row) {
                let x = u64::from(x.cast_unsigned()) & mask_q;
                let rounded = x
                    .wrapping_add(1u64.wrapping_shl(shift.wrapping_sub(1)))
                    .wrapping_shr(shift)
                    & mask_b;
                word |= rounded.wrapping_shl(b.wrapping_mul(j));
            }
            copy(out, &word.to_le_bytes());
        }
    }
}

/// `B` for re-encryption: packed in `pk`, or as `A S + E` from the secret
/// key, `E` still to be sampled from `e`.
enum PublicMatrix<'a> {
    Packed(&'a [u8]),
    Derived { st: &'a Rows, e: &'a mut Xof },
}

/// `x[i][k] = sum_j a[i][j] st[k][j]` over the first `n` columns.
fn products(a: &Rows, st: &Rows, n: usize) -> Small {
    let mut out: Small = [0; NBAR * NBAR];
    for (out, a) in out.as_chunks_mut::<NBAR>().0.iter_mut().zip(a) {
        let a = a.get(..n).unwrap_or_default();
        for (o, s) in out.iter_mut().zip(st) {
            *o = a
                .iter()
                .zip(s)
                .fold(0i16, |acc, (x, y)| acc.wrapping_add(x.wrapping_mul(*y)));
        }
    }
    out
}

/// `v[i][k] += sp[i][j] row[k]`: row `j` of an `n x 8` matrix's share of
/// `S'` times it.
fn add_column_products(v: &mut Small, sp: &Rows, j: usize, row: &[i16; NBAR]) {
    for (v_row, sp_row) in v.as_chunks_mut::<NBAR>().0.iter_mut().zip(sp) {
        let s = sp_row.get(j).copied().unwrap_or(0);
        for (v, b) in v_row.iter_mut().zip(row) {
            *v = v.wrapping_add(s.wrapping_mul(*b));
        }
    }
}

fn pack<const LOGQ: u32>(values: &[i16; NBAR]) -> [u8; 16] {
    let mask = 1u128.wrapping_shl(LOGQ).wrapping_sub(1);
    let packed = values.iter().fold(0u128, |acc, x| {
        acc.wrapping_shl(LOGQ) | (u128::from(x.cast_unsigned()) & mask)
    });
    packed.to_be_bytes()
}

fn unpack<const LOGQ: u32>(bytes: &[u8]) -> [i16; NBAR] {
    let mut wide = [0; 16];
    if let Some(tail) = wide.get_mut(16_usize.wrapping_sub(bytes.len())..) {
        copy(tail, bytes);
    }
    let packed = u128::from_be_bytes(wide);
    let mask = 1u128.wrapping_shl(LOGQ).wrapping_sub(1);
    let mut values = [0; NBAR];
    for (i, x) in (0..8u32).zip(values.iter_mut().rev()) {
        let bits = packed.wrapping_shr(LOGQ.wrapping_mul(i)) & mask;
        *x = u16::try_from(bits).unwrap_or(0).cast_signed();
    }
    values
}

/// `bytes` in consecutive pieces of `len`: `chunks_exact` with a length
/// known only at run time divides.
fn pieces(bytes: &[u8], len: usize) -> impl Iterator<Item = &[u8]> {
    let mut rest = bytes;
    core::iter::from_fn(move || {
        let (piece, more) = rest.split_at_checked(len)?;
        rest = more;
        Some(piece)
    })
}

/// [`pieces`], mutably.
fn pieces_mut(bytes: &mut [u8], len: usize) -> impl Iterator<Item = &mut [u8]> {
    let mut rest = bytes;
    core::iter::from_fn(move || {
        let (piece, more) = core::mem::take(&mut rest).split_at_mut_checked(len)?;
        rest = more;
        Some(piece)
    })
}

/// A shift amount: every one here is below 128.
fn amount(bits: usize) -> u32 {
    u32::try_from(bits).unwrap_or(0)
}

/// Wipes `rows` a row at a time: a whole zero `Rows` would be a second
/// one on the stack.
fn wipe(rows: &mut Rows) {
    for row in rows {
        overwrite(row, [0; MAX_N]);
    }
}
