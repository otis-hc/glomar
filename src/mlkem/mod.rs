//! ML-KEM (FIPS 203), behind [`crate::kem`]: K-PKE (§5) and the internal
//! algorithms (§6), generic over the module rank `K`. Input checks (§7) are
//! [`ParameterSet::check_ek`] and [`ParameterSet::check_dk`].

mod poly;
#[cfg(test)]
mod tests;

use crate::keccak::sponge::{sha3_256, sha3_512, shake128, shake256_into};
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::ct::{bytes_equal, declassify};
use crate::platform::zeroize::{Zeroize, overwrite};
use poly::{N, Poly};

/// A FIPS 203 §8 parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

/// `η1`, `η2`, `du` and `dv`; the rank `K` is a const generic.
struct Params {
    eta1: usize,
    eta2: usize,
    du: u32,
    dv: u32,
}

const P512: Params = Params {
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
};
const P768: Params = Params {
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
};
const P1024: Params = Params {
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
};

pub(crate) const MAX_EK_LEN: usize = 1568;
pub(crate) const MAX_DK_LEN: usize = 3168;
pub(crate) const MAX_CT_LEN: usize = 1568;
pub(crate) const SHARED_SECRET_LEN: usize = 32;

/// One encoded polynomial: `ByteEncode_12`.
const POLY_BYTES: usize = 384;

macro_rules! dispatch {
    ($set:expr, $f:ident($($arg:expr),*)) => {
        match $set {
            ParameterSet::MlKem512 => $f::<2>(&P512, $($arg),*),
            ParameterSet::MlKem768 => $f::<3>(&P768, $($arg),*),
            ParameterSet::MlKem1024 => $f::<4>(&P1024, $($arg),*),
        }
    };
}

impl ParameterSet {
    pub(crate) const fn ek_len(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    pub(crate) const fn dk_len(self) -> usize {
        match self {
            Self::MlKem512 => 1632,
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
        }
    }

    pub(crate) const fn ct_len(self) -> usize {
        match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16), writing `dk`, which
    /// is `dk_len` bytes and contains `ek`.
    pub(crate) fn keygen(self, d: &[u8; 32], z: &[u8; 32], dk: &mut [u8]) {
        dispatch!(self, keygen(d, z, dk));
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17), writing `c`, which is
    /// `ct_len` bytes. `ek` must have passed [`Self::check_ek`].
    pub(crate) fn encaps(self, ek: &[u8], m: &[u8; 32], c: &mut [u8]) -> [u8; 32] {
        dispatch!(self, encaps(ek, m, c))
    }

    /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18). `dk` must have passed
    /// [`Self::check_dk`], and `c` be `ct_len` bytes.
    pub(crate) fn decaps(self, dk: &[u8], c: &[u8]) -> [u8; 32] {
        dispatch!(self, decaps(dk, c))
    }

    /// §7.2's encapsulation key checks: the length, and the modulus check.
    pub(crate) fn check_ek(self, ek: &[u8]) -> bool {
        ek.len() == self.ek_len()
            && poly::is_reduced12(ek.get(..ek.len().saturating_sub(32)).unwrap_or_default())
    }

    /// §7.3's decapsulation key checks: the length, and the hash check
    /// `H(ek) = h`.
    pub(crate) fn check_dk(self, dk: &[u8]) -> bool {
        let Some((ek, h)) = self.ek_and_hash(dk) else {
            return false;
        };
        dk.len() == self.dk_len() && sha3_256(&[ek]) == *h
    }

    /// The `ek` and `H(ek)` inside `dk`.
    pub(crate) fn ek_and_hash(self, dk: &[u8]) -> Option<(&[u8], &[u8; 32])> {
        let pke_len = self.dk_len().checked_sub(self.ek_len())?.checked_sub(64)?;
        let (ek, rest) = dk.get(pke_len..)?.split_at_checked(self.ek_len())?;
        Some((ek, rest.first_chunk()?))
    }
}

/// `Â[i][j] = SampleNTT(ρ || j || i)`, or its transpose.
fn matrix<const K: usize>(rho: &[u8], transpose: bool) -> [[Poly; K]; K] {
    core::array::from_fn(|i| {
        core::array::from_fn(|j| {
            let (i, j) = (byte(i), byte(j));
            let index = if transpose { [i, j] } else { [j, i] };
            poly::sample_ntt(&mut shake128(&[rho, &index]))
        })
    })
}

/// `SamplePolyCBD_η(PRF_η(seed, nonce))`.
fn sample_noise(seed: &[u8], nonce: u8, eta: usize) -> Poly {
    let mut bytes = [0; 64 * 3];
    let bytes = bytes.get_mut(..eta.wrapping_mul(64)).unwrap_or_default();
    shake256_into(&[seed, &[nonce]], bytes);
    let f = poly::sample_cbd(bytes, eta);
    bytes.zeroize();
    f
}

/// `K` noise polynomials, from consecutive nonces starting at `*nonce`.
fn sample_noise_vector<const K: usize>(seed: &[u8], nonce: &mut u8, eta: usize) -> [Poly; K] {
    core::array::from_fn(|_| {
        let f = sample_noise(seed, *nonce, eta);
        *nonce = nonce.wrapping_add(1);
        f
    })
}

/// `Σ_j a[j] ∘ b[j]`, in the NTT domain.
fn inner_product<const K: usize>(a: &[Poly; K], b: &[Poly; K]) -> Poly {
    let mut acc = [0; N];
    a.iter()
        .zip(b)
        .for_each(|(a, b)| poly::multiply_add(&mut acc, a, b));
    acc
}

/// `K-PKE.KeyGen(d)` (Algorithm 13), writing `ek` and `dk_PKE`.
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn pke_keygen<const K: usize>(p: &Params, d: &[u8; 32], ek: &mut [u8], dk_pke: &mut [u8]) {
    let mut g = sha3_512(&[d, &[byte(K)]]);
    let (rho, sigma) = g.split_at_mut(32);
    // Public: `ek` carries it.
    declassify(rho);
    let rho = &*rho;
    let a = matrix::<K>(rho, false);
    let mut nonce = 0;
    let mut s = sample_noise_vector::<K>(sigma, &mut nonce, p.eta1);
    let mut e = sample_noise_vector::<K>(sigma, &mut nonce, p.eta1);
    s.iter_mut().chain(&mut e).for_each(poly::ntt);
    // `blocks`, not `as_chunks`: dividing by 384 stays a `div` at opt-level z.
    for ((row, e), out) in a.iter().zip(&e).zip(blocks_mut(ek, POLY_BYTES)) {
        let mut t = inner_product(row, &s);
        poly::add_assign(&mut t, e);
        poly::encode12(&t, out);
    }
    for (s, out) in s.iter().zip(blocks_mut(dk_pke, POLY_BYTES)) {
        poly::encode12(s, out);
    }
    if let Some(out) = ek.get_mut(K.wrapping_mul(POLY_BYTES)..) {
        out.iter_mut().zip(rho).for_each(|(o, &r)| *o = r);
    }
    overwrite(&mut s, [[0; N]; K]);
    overwrite(&mut e, [[0; N]; K]);
    g.zeroize();
}

/// `K-PKE.Encrypt(ek, m, r)` (Algorithm 14), writing `c`.
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn pke_encrypt<const K: usize>(p: &Params, ek: &[u8], m: &[u8; 32], r: &[u8], c: &mut [u8]) {
    let (t_bytes, rho) = ek.split_at(K.wrapping_mul(POLY_BYTES).min(ek.len()));
    let mut t_bytes = blocks(t_bytes, POLY_BYTES);
    let t: [Poly; K] = core::array::from_fn(|_| poly::decode12(t_bytes.next().unwrap_or_default()));
    let a_t = matrix::<K>(rho, true);
    let mut nonce = 0;
    let mut y = sample_noise_vector::<K>(r, &mut nonce, p.eta1);
    let mut e1 = sample_noise_vector::<K>(r, &mut nonce, p.eta2);
    let mut e2 = sample_noise(r, nonce, p.eta2);
    y.iter_mut().for_each(poly::ntt);

    let (c1, c2) = c.split_at_mut(K.wrapping_mul(poly_len(p.du)).min(c.len()));
    let u_len = poly_len(p.du);
    for ((row, e1), out) in a_t.iter().zip(&e1).zip(blocks_mut(c1, u_len)) {
        let mut u = inner_product(row, &y);
        poly::inverse_ntt(&mut u);
        poly::add_assign(&mut u, e1);
        poly::compress_encode(&u, p.du, out);
    }
    let mut v = inner_product(&t, &y);
    poly::inverse_ntt(&mut v);
    poly::add_assign(&mut v, &e2);
    let mut mu = poly::from_message(m);
    poly::add_assign(&mut v, &mu);
    poly::compress_encode(&v, p.dv, c2);

    overwrite(&mut y, [[0; N]; K]);
    overwrite(&mut e1, [[0; N]; K]);
    overwrite(&mut e2, [0; N]);
    overwrite(&mut mu, [0; N]);
    overwrite(&mut v, [0; N]);
}

/// `K-PKE.Decrypt(dk_PKE, c)` (Algorithm 15).
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn pke_decrypt<const K: usize>(p: &Params, dk_pke: &[u8], c: &[u8]) -> [u8; 32] {
    let u_len = poly_len(p.du);
    let (c1, c2) = c.split_at(K.wrapping_mul(u_len).min(c.len()));
    let mut u: [Poly; K] = core::array::from_fn(|i| {
        let bytes = blocks(c1, u_len).nth(i).unwrap_or_default();
        poly::decode_decompress(bytes, p.du)
    });
    u.iter_mut().for_each(poly::ntt);
    let mut s_bytes = blocks(dk_pke, POLY_BYTES);
    let mut s: [Poly; K] =
        core::array::from_fn(|_| poly::decode12(s_bytes.next().unwrap_or_default()));
    let mut w = poly::decode_decompress(c2, p.dv);
    let mut su = inner_product(&s, &u);
    poly::inverse_ntt(&mut su);
    poly::sub_assign(&mut w, &su);
    let mut m = [0; 32];
    poly::compress_encode(&w, 1, &mut m);
    overwrite(&mut s, [[0; N]; K]);
    overwrite(&mut su, [0; N]);
    overwrite(&mut w, [0; N]);
    m
}

fn keygen<const K: usize>(p: &Params, d: &[u8; 32], z: &[u8; 32], dk: &mut [u8]) {
    let pke_len = K.wrapping_mul(POLY_BYTES);
    let (dk_pke, rest) = dk.split_at_mut(pke_len.min(dk.len()));
    let (ek, rest) = rest.split_at_mut(pke_len.wrapping_add(32).min(rest.len()));
    pke_keygen::<K>(p, d, ek, dk_pke);
    let h = sha3_256(&[ek]);
    rest.iter_mut()
        .zip(h.iter().chain(z))
        .for_each(|(o, &b)| *o = b);
}

#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn encaps<const K: usize>(p: &Params, ek: &[u8], m: &[u8; 32], c: &mut [u8]) -> [u8; 32] {
    let mut g = sha3_512(&[m, &sha3_256(&[ek])]);
    let (shared, r) = g.split_at(32);
    pke_encrypt::<K>(p, ek, m, r, c);
    let shared = shared.first_chunk().copied().unwrap_or_default();
    g.zeroize();
    shared
}

#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn decaps<const K: usize>(p: &Params, dk: &[u8], c: &[u8]) -> [u8; 32] {
    let pke_len = K.wrapping_mul(POLY_BYTES);
    let (dk_pke, rest) = dk.split_at(pke_len.min(dk.len()));
    let (ek, rest) = rest.split_at(pke_len.wrapping_add(32).min(rest.len()));
    let (h, z) = rest.split_at(32.min(rest.len()));

    let mut m = pke_decrypt::<K>(p, dk_pke, c);
    let mut g = sha3_512(&[&m, h]);
    let (shared, r) = g.split_at(32);
    let mut rejected = [0; 32];
    shake256_into(&[z, c], &mut rejected);
    let mut c_prime = [0; MAX_CT_LEN];
    let c_prime = c_prime.get_mut(..c.len()).unwrap_or_default();
    pke_encrypt::<K>(p, ek, &m, r, c_prime);

    // `K'` if the ciphertexts match, else `K̄`, without branching.
    let mask = bytes_equal(c, c_prime).mask();
    let mut out = rejected;
    out.iter_mut()
        .zip(shared)
        .for_each(|(o, &k)| *o ^= mask & (*o ^ k));
    m.zeroize();
    g.zeroize();
    rejected.zeroize();
    c_prime.zeroize();
    out
}

/// The bytes of one polynomial compressed to `d` bits a coefficient.
fn poly_len(d: u32) -> usize {
    usize::try_from(d).unwrap_or(0).wrapping_mul(32)
}

/// `i`, which is below 256, as a byte.
fn byte(i: usize) -> u8 {
    u8::try_from(i).unwrap_or(0)
}
