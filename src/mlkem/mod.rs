//! ML-KEM (FIPS 203), behind [`crate::kem`]: K-PKE (§5) and the internal
//! algorithms (§6), generic over the module rank `K`. Input checks (§7) are
//! [`ParameterSet::check_ek`] and [`ParameterSet::check_dk`].

mod poly;
mod soft;
#[cfg(test)]
mod tests;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::bits::poly_len;
use crate::error::Unspecified;
use crate::keccak::parallel::Sponge;
use crate::keccak::sponge::{RATE_128, RATE_256, SHAKE_SUFFIX, sha3_256, sha3_512, shake256_into};
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::ct::{bytes_equal, declassify, opaque};
use crate::platform::dit::Guard;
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

pub(crate) const MAX_EK_LEN: usize = ParameterSet::MlKem1024.ek_len();
pub(crate) const MAX_DK_LEN: usize = ParameterSet::MlKem1024.dk_len();
pub(crate) const MAX_CT_LEN: usize = ParameterSet::MlKem1024.ct_len();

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
        dispatch!(self, ek_len())
    }

    pub(crate) const fn dk_len(self) -> usize {
        dispatch!(self, dk_len())
    }

    pub(crate) const fn ct_len(self) -> usize {
        dispatch!(self, ct_len())
    }

    /// `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16), writing `dk`, which
    /// is `dk_len` bytes and contains `ek`; and `ek` expanded into `pk`,
    /// which is [`PublicKey::new`].
    pub(crate) fn keygen(
        self,
        d: &[u8; 32],
        z: &[u8; 32],
        dk: &mut [u8],
        pk: &mut PublicKey,
        _: &Guard,
    ) {
        dispatch!(self, keygen(d, z, dk, pk));
    }

    /// `ek`, which must have passed [`Self::check_ek`], expanded into `pk`,
    /// which is [`PublicKey::new`].
    pub(crate) fn public_key(self, ek: &[u8], pk: &mut PublicKey) {
        dispatch!(self, public_key(ek, pk));
    }

    /// `ML-KEM.Encaps_internal(ek, m)` (Algorithm 17), writing `c`, which is
    /// `ct_len` bytes.
    pub(crate) fn encaps(self, ek: &PublicKey, m: &[u8; 32], c: &mut [u8], _: &Guard) -> [u8; 32] {
        dispatch!(self, encaps(ek, m, c))
    }

    /// `ML-KEM.Decaps_internal(dk, c)` (Algorithm 18). `dk` must have passed
    /// [`Self::check_dk`], and `ek` be its own.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] unless `dk` and `c` have their lengths: an empty `c`
    /// would pass the re-encryption check and give `G(0^32 || h)`, public.
    pub(crate) fn decaps(
        self,
        dk: &[u8],
        ek: &PublicKey,
        c: &[u8],
        _: &Guard,
    ) -> Result<[u8; 32], Unspecified> {
        if dk.len() != self.dk_len() || c.len() != self.ct_len() {
            return Err(Unspecified);
        }
        Ok(dispatch!(self, decaps(dk, ek, c)))
    }

    /// §7.2's encapsulation key checks: the length, and the modulus check.
    pub(crate) fn check_ek(self, ek: &[u8]) -> bool {
        ek.len() == self.ek_len()
            && poly::is_reduced12(ek.get(..ek.len().saturating_sub(32)).unwrap_or_default())
    }

    /// §7.3's decapsulation key checks: the length, and the hash check
    /// `H(ek) = h`. Also §7.2's modulus check on that `ek`, which §7.3 does
    /// not ask for, but `dk.encapsulation_key()` hands it out.
    pub(crate) fn check_dk(self, dk: &[u8], _: &Guard) -> bool {
        let Some((ek, h)) = self.ek_and_hash(dk) else {
            return false;
        };
        dk.len() == self.dk_len() && self.check_ek(ek) && sha3_256(&[ek]) == *h
    }

    /// The `ek` and `H(ek)` inside `dk`.
    pub(crate) fn ek_and_hash(self, dk: &[u8]) -> Option<(&[u8], &[u8; 32])> {
        let pke_len = self.dk_len().checked_sub(self.ek_len())?.checked_sub(64)?;
        let (ek, rest) = dk.get(pke_len..)?.split_at_checked(self.ek_len())?;
        Some((ek, rest.first_chunk()?))
    }
}

/// What encryption needs from `ek`, decoded once, as `BoringSSL` keeps it:
/// `Â^T` (row-major), `t̂` and `H(ek)`, sized for the largest rank `K`.
/// All public. About 10 KiB: built in place, as each move is a copy.
#[derive(Clone)]
pub(crate) struct PublicKey {
    a_t: [Poly; 16],
    t: [Poly; 4],
    h: [u8; 32],
}

impl PublicKey {
    pub(crate) const fn new() -> Self {
        Self {
            a_t: [[0; N]; 16],
            t: [[0; N]; 4],
            h: [0; 32],
        }
    }

    /// `Â^T`'s first `K x K` entries and `t̂`'s first `K`.
    fn parts<const K: usize>(&mut self) -> (&mut [Poly], &mut [Poly]) {
        let a_t = self.a_t.get_mut(..K.wrapping_mul(K)).unwrap_or_default();
        (a_t, self.t.get_mut(..K).unwrap_or_default())
    }
}

/// `Â[i][j] = SampleNTT(ρ || j || i)`, or its transpose, into `a`
/// row-major, four entries at a time.
fn matrix<const K: usize>(rho: &[u8], transpose: bool, a: &mut [Poly]) {
    let seeds: [[[u8; 34]; K]; K] = core::array::from_fn(|i| {
        core::array::from_fn(|j| {
            let (i, j) = (byte(i), byte(j));
            let index = if transpose { [i, j] } else { [j, i] };
            let mut seed = [0; 34];
            seed.iter_mut()
                .zip(rho.iter().chain(&index))
                .for_each(|(s, &b)| *s = b);
            seed
        })
    });
    // Groups of four, by splitting: `chunks` divides at opt-level z.
    let (mut seeds, mut rest) = (seeds.as_flattened(), a);
    while let (Some((group, more_seeds)), Some((f, more))) = (
        seeds.split_at_checked(seeds.len().min(4)),
        core::mem::take(&mut rest).split_at_mut_checked(seeds.len().min(4)),
    ) {
        if group.is_empty() {
            break;
        }
        sample_ntt_x4(group, f);
        (seeds, rest) = (more_seeds, more);
    }
}

/// `SampleNTT` (Algorithm 7) of up to four seeds into `f`, one SHAKE128
/// lane each, a block at a time. Spare lanes repeat the first seed and are
/// not sampled.
fn sample_ntt_x4(seeds: &[[u8; 34]], f: &mut [Poly]) {
    let first = seeds.first().map_or(&[][..], <[u8; 34]>::as_slice);
    let mut xof = Sponge::<4, RATE_128>::new();
    xof.update(core::array::from_fn(|lane| {
        seeds.get(lane).map_or(first, <[u8; 34]>::as_slice)
    }));
    let mut xof = xof.finish(SHAKE_SUFFIX);
    let mut blocks = [[0; RATE_128]; 4];
    let mut filled = [0; 4];
    while filled.iter().zip(&*f).any(|(&n, _)| n < N) {
        xof.squeeze(blocks.each_mut().map(<[u8; RATE_128]>::as_mut_slice));
        for ((f, filled), bytes) in f.iter_mut().zip(&mut filled).zip(&blocks) {
            *filled = poly::sample_ntt(f, *filled, bytes);
        }
    }
    f.iter_mut().for_each(poly::transpose);
}

/// `f[i] = SamplePolyCBD_η(PRF_η(seed, i))`, `η = eta(i)`, four PRF calls at
/// a time.
fn sample_noise(seed: &[u8], f: &mut [Poly], eta: impl Fn(usize) -> usize) {
    for (first, f) in (0..f.len()).step_by(4).zip(f.chunks_mut(4)) {
        let nonce = |lane: usize| first.wrapping_add(lane);
        let mut inputs = [[0; 33]; 4];
        for (lane, input) in inputs.iter_mut().enumerate() {
            input
                .iter_mut()
                .zip(seed.iter().chain(&[byte(nonce(lane))]))
                .for_each(|(i, &b)| *i = b);
        }
        // Each `η` passes a barrier: vectorised, LLVM picks them with a
        // gather (AVX-512) or VBLENDVPD (AVX2), neither in Intel's DOIT list.
        let eta_max = (0..f.len())
            .map(|lane| opaque(u64::from(byte(eta(nonce(lane))))))
            .max();
        let len = usize::try_from(eta_max.unwrap_or(0))
            .unwrap_or(0)
            .wrapping_mul(64);
        let mut prf = Sponge::<4, RATE_256>::new();
        prf.update(inputs.each_ref().map(<[u8; 33]>::as_slice));
        let mut bytes = [[0; 64 * 3]; 4];
        prf.finish(SHAKE_SUFFIX).squeeze(
            bytes
                .each_mut()
                .map(|b| b.get_mut(..len).unwrap_or_default()),
        );
        for ((lane, f), bytes) in (0..f.len()).zip(f.iter_mut()).zip(&bytes) {
            *f = poly::sample_cbd(bytes, eta(nonce(lane)));
        }
        inputs.as_flattened_mut().zeroize();
        bytes.as_flattened_mut().zeroize();
    }
}

/// `K-PKE.KeyGen(d)` (Algorithm 13), writing `ek` and `dk_PKE`, and `Â^T`
/// and `t̂` into `pk`.
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn pke_keygen<const K: usize>(
    p: &Params,
    d: &[u8; 32],
    ek: &mut [u8],
    dk_pke: &mut [u8],
    pk: &mut PublicKey,
) {
    let mut g = sha3_512(&[d, &[byte(K)]]);
    let (rho, sigma) = g.split_at_mut(32);
    // Public: `ek` carries it.
    declassify(rho);
    let rho = &*rho;
    let (a_t, t) = pk.parts::<K>();
    matrix::<K>(rho, true, a_t);
    let mut noise = [[[0; N]; K]; 2];
    sample_noise(sigma, noise.as_flattened_mut(), |_| p.eta1);
    noise.as_flattened_mut().iter_mut().for_each(poly::ntt);
    let [s, e] = &noise;
    // `blocks`, not `as_chunks`: dividing by 384 stays a `div` at opt-level z.
    for (i, ((e, out), t)) in (0..K).zip(e.iter().zip(blocks_mut(ek, POLY_BYTES)).zip(t)) {
        // Row `i` of `Â` is column `i` of `Â^T`.
        let row: [Poly; K] = core::array::from_fn(|j| {
            let k = j.wrapping_mul(K).wrapping_add(i);
            a_t.get(k).copied().unwrap_or([0; N])
        });
        let mut t_hat = poly::inner_product(&row, s);
        poly::to_montgomery(&mut t_hat);
        poly::add_assign(&mut t_hat, e);
        poly::encode12(&t_hat, out);
        *t = poly::decode12(out);
    }
    for (s, out) in s.iter().zip(blocks_mut(dk_pke, POLY_BYTES)) {
        poly::encode12(s, out);
    }
    if let Some(out) = ek.get_mut(K.wrapping_mul(POLY_BYTES)..) {
        out.iter_mut().zip(rho).for_each(|(o, &r)| *o = r);
    }
    overwrite(&mut noise, [[[0; N]; K]; 2]);
    g.zeroize();
}

/// `K-PKE.Encrypt(ek, m, r)` (Algorithm 14), writing `c`.
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn pke_encrypt<const K: usize>(p: &Params, ek: &PublicKey, m: &[u8; 32], r: &[u8], c: &mut [u8]) {
    let a_t = ek.a_t.get(..K.wrapping_mul(K)).unwrap_or_default();
    let t = ek.t.get(..K).unwrap_or_default();
    // `y`, `e1`, and `e2` first in the last row.
    let mut noise = [[[0; N]; K]; 3];
    let used = noise
        .as_flattened_mut()
        .get_mut(..K.wrapping_mul(2).wrapping_add(1));
    sample_noise(r, used.unwrap_or_default(), |i| {
        if i < K { p.eta1 } else { p.eta2 }
    });
    let [y, e1, e2] = &mut noise;
    y.iter_mut().for_each(poly::ntt);
    let e2 = e2.first().unwrap_or(&[0; N]);

    let (c1, c2) = c.split_at_mut(K.wrapping_mul(poly_len(p.du)).min(c.len()));
    let u_len = poly_len(p.du);
    let rows = blocks(a_t, K).zip(e1.iter()).zip(blocks_mut(c1, u_len));
    for ((row, e1), out) in rows {
        let mut u = poly::inner_product(row, y);
        poly::inverse_ntt(&mut u);
        poly::add_assign(&mut u, e1);
        poly::compress_encode(&u, p.du, out);
    }
    let mut v = poly::inner_product(t, y);
    poly::inverse_ntt(&mut v);
    poly::add_assign(&mut v, e2);
    let mut mu = poly::from_message(m);
    poly::add_assign(&mut v, &mu);
    poly::compress_encode(&v, p.dv, c2);

    overwrite(&mut noise, [[[0; N]; K]; 3]);
    overwrite(&mut mu, [0; N]);
    overwrite(&mut v, [0; N]);
}

/// `K-PKE.Decrypt(dk_PKE, c)` (Algorithm 15), writing `m`: the caller wipes
/// its only copy, which on a forged `c` is what implicit rejection hides.
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn pke_decrypt<const K: usize>(p: &Params, dk_pke: &[u8], c: &[u8], m: &mut [u8; 32]) {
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
    let mut su = poly::inner_product(&s, &u);
    poly::inverse_ntt(&mut su);
    poly::sub_assign(&mut w, &su);
    poly::compress_encode(&w, 1, m);
    overwrite(&mut s, [[0; N]; K]);
    overwrite(&mut su, [0; N]);
    overwrite(&mut w, [0; N]);
}

// Not inlined, here and below: one function per rank keeps each rank's
// frame apart, rather than all three side by side under `dispatch!`.
#[inline(never)]
fn keygen<const K: usize>(
    p: &Params,
    d: &[u8; 32],
    z: &[u8; 32],
    dk: &mut [u8],
    pk: &mut PublicKey,
) {
    let pke_len = K.wrapping_mul(POLY_BYTES);
    let (dk_pke, rest) = dk.split_at_mut(pke_len.min(dk.len()));
    let (ek, rest) = rest.split_at_mut(pke_len.wrapping_add(32).min(rest.len()));
    pke_keygen::<K>(p, d, ek, dk_pke, pk);
    pk.h = sha3_256(&[ek]);
    rest.iter_mut()
        .zip(pk.h.iter().chain(z))
        .for_each(|(o, &b)| *o = b);
}

#[inline(never)]
fn public_key<const K: usize>(_: &Params, ek: &[u8], pk: &mut PublicKey) {
    let (t_bytes, rho) = ek.split_at(K.wrapping_mul(POLY_BYTES).min(ek.len()));
    let (a_t, t) = pk.parts::<K>();
    matrix::<K>(rho, true, a_t);
    for (t, bytes) in t.iter_mut().zip(blocks(t_bytes, POLY_BYTES)) {
        *t = poly::decode12(bytes);
    }
    pk.h = sha3_256(&[ek]);
}

#[inline(never)]
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn encaps<const K: usize>(p: &Params, ek: &PublicKey, m: &[u8; 32], c: &mut [u8]) -> [u8; 32] {
    let mut g = sha3_512(&[m, &ek.h]);
    let (shared, r) = g.split_at(32);
    pke_encrypt::<K>(p, ek, m, r, c);
    let shared = shared.first_chunk().copied().unwrap_or_default();
    g.zeroize();
    shared
}

#[inline(never)]
#[allow(clippy::many_single_char_names, reason = "FIPS 203's names")]
fn decaps<const K: usize>(p: &Params, dk: &[u8], ek: &PublicKey, c: &[u8]) -> [u8; 32] {
    let pke_len = K.wrapping_mul(POLY_BYTES);
    let (dk_pke, rest) = dk.split_at(pke_len.min(dk.len()));
    let rest = rest.get(pke_len.wrapping_add(32)..).unwrap_or_default();
    let (h, z) = rest.split_at(32.min(rest.len()));

    let mut m = [0; 32];
    pke_decrypt::<K>(p, dk_pke, c, &mut m);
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

/// `ek`: `K` encoded polynomials, then `ρ` (Algorithm 13).
const fn ek_len<const K: usize>(_: &Params) -> usize {
    K.wrapping_mul(POLY_BYTES).wrapping_add(32)
}

/// `dk`: the K-PKE key, `ek`, `H(ek)` and `z` (Algorithm 16).
const fn dk_len<const K: usize>(p: &Params) -> usize {
    K.wrapping_mul(POLY_BYTES)
        .wrapping_add(ek_len::<K>(p))
        .wrapping_add(64)
}

/// `c`: `u` at `du` bits, then `v` at `dv` bits (Algorithm 14).
const fn ct_len<const K: usize>(p: &Params) -> usize {
    K.wrapping_mul(poly_len(p.du)).wrapping_add(poly_len(p.dv))
}

/// `i`, which is below 256, as a byte.
fn byte(i: usize) -> u8 {
    u8::try_from(i).unwrap_or(0)
}
