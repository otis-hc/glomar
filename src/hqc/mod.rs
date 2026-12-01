//! HQC (Hamming Quasi-Cyclic), the code-based KEM NIST selected for
//! standardisation: HQC-1, HQC-3 and HQC-5 of the specification v5.1
//! (2026-11-09), ahead of FIPS 207.
//!
//! A port of the reference implementation (v5.1.0), run on [`Params`] at
//! run time. Vectors of `GF(2)[X]/(X^n - 1)` are little-endian `u64` words,
//! [`MAX_WORDS`] of them; multiplication is dense, as the specification
//! requires. Unlike the reference, key generation's rejection sampling runs
//! in constant time ([`sample`]). Decapsulation rejects implicitly.

mod gf2x;
mod rm;
mod rs;
mod sample;
#[cfg(test)]
mod tests;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::keccak::sponge::{sha3_256, sha3_512, shake256};
use crate::platform::array::copy;
use crate::platform::cpu::HqcTier;
use crate::platform::ct::bytes_equal;
use crate::platform::zeroize::{Zeroize, overwrite};

pub(crate) const SEED_LEN: usize = 32;
pub(crate) const SALT_LEN: usize = 16;
/// Bytes of one Reed-Muller codeword, `RM(1, 7)`.
const RM_LEN: usize = 16;

type Poly = [u64; MAX_WORDS];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Params {
    n: usize,
    /// The Reed-Solomon length.
    n1: usize,
    /// Reed-Muller copies of each Reed-Solomon symbol.
    multiplicity: usize,
    /// Message bytes: the Reed-Solomon dimension.
    k: usize,
    omega: usize,
    /// `omega_r`, which is also `omega_e`.
    omega_r: usize,
    /// `floor(2^32 / n)`, for Barrett reduction.
    mu: u32,
    /// The largest multiple of `n` up to `2^24`: key generation rejects
    /// candidates from it on.
    threshold: u32,
    /// The Reed-Solomon generator polynomial, lowest degree first.
    generator: &'static [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ParameterSet {
    Hqc1,
    Hqc3,
    Hqc5,
}

const GENERATOR_1: [u8; 31] = [
    74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113,
    104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
];
const GENERATOR_3: [u8; 33] = [
    56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231, 1,
    144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
];
const GENERATOR_5: [u8; 59] = [
    35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164,
    117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213,
    238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1,
];

impl ParameterSet {
    pub(crate) const ALL: [Self; 3] = [Self::Hqc1, Self::Hqc3, Self::Hqc5];

    /// The specification's Table 5 and the reference's `parameters.h`.
    pub(crate) const fn params(self) -> Params {
        match self {
            Self::Hqc1 => Params {
                n: 17669,
                n1: 46,
                multiplicity: 3,
                k: 16,
                omega: 67,
                omega_r: 76,
                mu: 243_079,
                threshold: 16_767_881,
                generator: &GENERATOR_1,
            },
            Self::Hqc3 => Params {
                n: 35851,
                n1: 56,
                multiplicity: 5,
                k: 24,
                omega: 101,
                omega_r: 114,
                mu: 119_800,
                threshold: 16_742_417,
                generator: &GENERATOR_3,
            },
            Self::Hqc5 => Params {
                n: 57637,
                n1: 90,
                multiplicity: 5,
                k: 32,
                omega: 132,
                omega_r: 150,
                mu: 74_517,
                threshold: 16_772_367,
                generator: &GENERATOR_5,
            },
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

const MAX_WORDS: usize = max_len!(words);
pub(crate) const MAX_K: usize = max_len!(k);
const MAX_N1: usize = max_len!(n1);
const MAX_T: usize = max_len!(t);
const MAX_OMEGA: usize = max_len!(omega);
const MAX_OMEGA_R: usize = max_len!(omega_r);
pub(crate) const MAX_EK_LEN: usize = max_len!(ek_len);
pub(crate) const MAX_CT_LEN: usize = max_len!(ct_len);

/// A decapsulation key's secrets, besides its seed.
#[derive(Clone, Copy)]
pub(crate) struct Secret {
    sigma: [u8; MAX_K],
    /// The positions of `y`'s `omega` ones.
    y: [u32; MAX_OMEGA],
}

impl Secret {
    pub(crate) const EMPTY: Self = Self {
        sigma: [0; MAX_K],
        y: [0; MAX_OMEGA],
    };
}

impl Zeroize for Secret {
    fn zeroize(&mut self) {
        overwrite(self, Self::EMPTY);
    }
}

impl Params {
    pub(crate) const fn k(&self) -> usize {
        self.k
    }

    const fn n1(&self) -> usize {
        self.n1
    }

    const fn words(&self) -> usize {
        self.n.wrapping_add(63) >> 6
    }

    const fn n_bytes(&self) -> usize {
        self.n.wrapping_add(7) >> 3
    }

    /// The Reed-Solomon code's error capacity: `n1 - k = 2t`.
    const fn t(&self) -> usize {
        self.n1.wrapping_sub(self.k) >> 1
    }

    const fn omega(&self) -> usize {
        self.omega
    }

    const fn omega_r(&self) -> usize {
        self.omega_r
    }

    /// `v`'s bytes, `n1 n2 / 8`.
    const fn v_len(&self) -> usize {
        self.n1.wrapping_mul(self.multiplicity).wrapping_mul(RM_LEN)
    }

    /// `seed_ek || s`.
    pub(crate) const fn ek_len(&self) -> usize {
        SEED_LEN.wrapping_add(self.n_bytes())
    }

    /// `u || v || salt`.
    pub(crate) const fn ct_len(&self) -> usize {
        self.n_bytes()
            .wrapping_add(self.v_len())
            .wrapping_add(SALT_LEN)
    }

    /// Whether `s`'s bits past `n` are clear: the reference never sets
    /// them, and they would change every product.
    pub(crate) fn check_ek(&self, ek: &[u8]) -> bool {
        let padding = u8::MAX.wrapping_shl(low_bits(self.n, 7));
        ek.len() == self.ek_len() && ek.last().is_some_and(|last| last & padding == 0)
    }

    /// `HQC-KEM.Keygen` from `seed_kem`: `ek` of [`Self::ek_len`] bytes,
    /// and the secrets decapsulation needs.
    pub(crate) fn keygen(&self, seed: &[u8; SEED_LEN], ek: &mut [u8], secret: &mut Secret) {
        let Some((ek_seed, s_bytes)) = ek.split_first_chunk_mut::<SEED_LEN>() else {
            return;
        };
        let k_byte = u8::try_from(self.k).unwrap_or_default();
        let mut xof = shake256(&[seed, &[k_byte]]);
        let mut seed_pke = [0; SEED_LEN];
        xof.squeeze(&mut seed_pke);
        xof.squeeze(secret.sigma.get_mut(..self.k).unwrap_or_default());

        // HQC-PKE.Keygen.
        let seeds = sha3_512(&[&seed_pke, &[2]]);
        let (seed_dk, public_seed) = seeds.split_at(SEED_LEN);
        let mut x = [0; MAX_OMEGA];
        sample::fixed_weight_rejection(self, &mut shake256(&[seed_dk]), &mut secret.y, &mut x);
        let tier = HqcTier::get();
        let mut h = [0; MAX_WORDS];
        self.sample_h(public_seed, &mut h);
        let mut product = [0; MAX_WORDS];
        let y = secret.y.get(..self.omega).unwrap_or_default();
        self.mul(tier, &mut product, &h, &self.dense(tier, y));
        sample::add_support(tier, &mut product, x.get(..self.omega).unwrap_or_default());
        copy(ek_seed, public_seed);
        to_bytes(&product, s_bytes);
    }

    /// `HQC-KEM.Encaps` with message `m` and `salt`, into `ct` of
    /// [`Self::ct_len`] bytes. `ek_hash` is [`hash_ek`] of `ek`.
    pub(crate) fn encaps(
        &self,
        ek: &[u8],
        ek_hash: &[u8; 32],
        m: &[u8],
        salt: &[u8],
        ct: &mut [u8],
    ) -> [u8; 32] {
        let (key, theta) = g(ek_hash, m, salt);
        self.encrypt(ek, m, &theta, salt, ct);
        key
    }

    /// `HQC-KEM.Decaps`, for `ct` of [`Self::ct_len`] bytes: a ciphertext
    /// that does not re-encrypt to itself gets `J(H(ek), sigma, ct)`.
    pub(crate) fn decaps(
        &self,
        ek: &[u8],
        ek_hash: &[u8; 32],
        secret: &Secret,
        ct: &[u8],
    ) -> [u8; 32] {
        let (u, rest) = ct.split_at_checked(self.n_bytes()).unwrap_or_default();
        let (v, salt) = rest.split_at_checked(self.v_len()).unwrap_or_default();
        let y = secret.y.get(..self.omega).unwrap_or_default();
        let m = self.decrypt(y, u, v);
        let m = m.get(..self.k).unwrap_or_default();
        let (key, theta) = g(ek_hash, m, salt);
        let mut again = [0; MAX_CT_LEN];
        let again = again.get_mut(..self.ct_len()).unwrap_or_default();
        self.encrypt(ek, m, &theta, salt, again);
        let same = bytes_equal(ct, again);

        let sigma = secret.sigma.get(..self.k).unwrap_or_default();
        let mut shared = sha3_256(&[ek_hash, sigma, ct, &[3]]);
        let keep = same.mask();
        for (out, k) in shared.iter_mut().zip(key) {
            *out ^= (*out ^ k) & keep;
        }
        shared
    }

    /// `HQC-PKE.Encrypt`, then `salt`, into `ct`.
    #[inline(never)]
    fn encrypt(&self, ek: &[u8], m: &[u8], theta: &[u8], salt: &[u8], ct: &mut [u8]) {
        let Some((public_seed, s_bytes)) = ek.split_first_chunk::<SEED_LEN>() else {
            return;
        };
        let Some((u_bytes, rest)) = ct.split_at_mut_checked(self.n_bytes()) else {
            return;
        };
        let Some((v_bytes, salt_out)) = rest.split_at_mut_checked(self.v_len()) else {
            return;
        };
        let mut xof = shake256(&[theta]);
        let (mut r1, mut r2, mut e) = ([0; MAX_OMEGA_R], [0; MAX_OMEGA_R], [0; MAX_OMEGA_R]);
        let weight = self.omega_r;
        for support in [&mut r2, &mut e, &mut r1] {
            sample::fixed_weight(
                self,
                &mut xof,
                support.get_mut(..weight).unwrap_or_default(),
            );
        }
        let tier = HqcTier::get();
        let r2 = self.dense(tier, r2.get(..weight).unwrap_or_default());
        let mut factor = [0; MAX_WORDS];
        self.sample_h(public_seed, &mut factor);

        // u = r1 + h r2.
        let mut product = [0; MAX_WORDS];
        self.mul(tier, &mut product, &factor, &r2);
        sample::add_support(tier, &mut product, r1.get(..weight).unwrap_or_default());
        to_bytes(&product, u_bytes);

        // v = C.Encode(m) + Truncate(s r2 + e).
        from_bytes(s_bytes, &mut factor);
        self.mul(tier, &mut product, &factor, &r2);
        sample::add_support(tier, &mut product, e.get(..weight).unwrap_or_default());
        let v = product.get_mut(..self.v_len() >> 3).unwrap_or_default();
        let cdw = rs::encode(self, m);
        rm::add_encoding(cdw.get(..self.n1).unwrap_or_default(), self.multiplicity, v);
        to_bytes(v, v_bytes);
        copy(salt_out, salt);
    }

    /// `HQC-PKE.Decrypt`: `C.Decode(v - Truncate(u y))`.
    #[inline(never)]
    fn decrypt(&self, y: &[u32], u: &[u8], v: &[u8]) -> [u8; MAX_K] {
        let mut u_words = [0; MAX_WORDS];
        // Bits past `n` would make a forged `u` non-canonical; it is
        // rejected anyway, as no re-encryption sets them.
        from_bytes(u, &mut u_words);
        self.mask_top(&mut u_words);
        let tier = HqcTier::get();
        let mut product = [0; MAX_WORDS];
        self.mul(tier, &mut product, &u_words, &self.dense(tier, y));
        let mut v_words = [0; MAX_WORDS];
        from_bytes(v, &mut v_words);
        for (p, v) in product.iter_mut().zip(&v_words) {
            *p ^= v;
        }
        let cdw = rm::decode(
            tier,
            product.get(..self.v_len() >> 3).unwrap_or_default(),
            self,
        );
        rs::decode(self, &cdw)
    }

    /// `h`: `SampleVect` of SHAKE256(`seed_ek`).
    fn sample_h(&self, seed: &[u8], h: &mut Poly) {
        let mut bytes = [0; MAX_WORDS * 8];
        let bytes = bytes.get_mut(..self.n_bytes()).unwrap_or_default();
        shake256(&[seed]).squeeze(bytes);
        from_bytes(bytes, h);
        self.mask_top(h);
    }

    /// The vector whose ones are at `support`.
    fn dense(&self, tier: HqcTier, support: &[u32]) -> Poly {
        let mut v = [0; MAX_WORDS];
        sample::add_support(tier, v.get_mut(..self.words()).unwrap_or_default(), support);
        v
    }

    /// `out = a b mod X^n - 1`.
    fn mul(&self, tier: HqcTier, out: &mut Poly, a: &Poly, b: &Poly) {
        gf2x::mul(self, tier, out, a, b);
    }

    /// Clears the bits past `n`.
    fn mask_top(&self, v: &mut Poly) {
        if let Some(last) = v.get_mut(self.words().wrapping_sub(1)) {
            *last &= u64::MAX.wrapping_shr(64u32.wrapping_sub(low_bits(self.n, 63)));
        }
    }
}

/// `n & mask`, a shift.
fn low_bits(n: usize, mask: usize) -> u32 {
    u32::try_from(n & mask).unwrap_or_default()
}

/// `H(ek)`.
pub(crate) fn hash_ek(ek: &[u8]) -> [u8; 32] {
    sha3_256(&[ek, &[1]])
}

/// `G(H(ek) || m || salt)`, split into the key and `theta`.
fn g(ek_hash: &[u8; 32], m: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let out = sha3_512(&[ek_hash, m, salt, &[0]]);
    let (key, theta) = out.split_at(32);
    let (mut a, mut b) = ([0; 32], [0; 32]);
    copy(&mut a, key);
    copy(&mut b, theta);
    (a, b)
}

/// Little-endian words from `bytes`; the rest of `words` is left as is.
fn from_bytes(bytes: &[u8], words: &mut [u64]) {
    let (chunks, rest) = bytes.as_chunks::<8>();
    for (word, chunk) in words.iter_mut().zip(chunks) {
        *word = u64::from_le_bytes(*chunk);
    }
    if let Some(word) = words.get_mut(chunks.len())
        && !rest.is_empty()
    {
        let mut buffer = [0; 8];
        copy(&mut buffer, rest);
        *word = u64::from_le_bytes(buffer);
    }
}

/// The first `bytes.len()` bytes of little-endian `words`.
fn to_bytes(words: &[u64], bytes: &mut [u8]) {
    let (chunks, rest) = bytes.as_chunks_mut::<8>();
    let full = chunks.len();
    for (chunk, word) in chunks.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    if let Some(word) = words.get(full) {
        copy(rest, &word.to_le_bytes());
    }
}
