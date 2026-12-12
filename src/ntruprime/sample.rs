//! Sampling: the reference's `Short_random`, `Small_random`, `Generator`
//! and `HashShort`, and the constant-time sort behind short polynomials.

use super::arith::low_i16;
#[cfg(target_feature = "sse2")]
use super::x86;
use super::{P_MAX, Params, Poly, SEEDS_LEN, hash};
use crate::aes::EncryptOnly;
use crate::block::Counter;
use crate::platform::cpu::NtruPrimeTier;
use crate::platform::ct;

/// The source of `randombytes`: SHAKE256 of a seed, or the NIST DRBG of
/// the known-answer tests. Called with the reference's lengths, which
/// the DRBG's output depends on.
pub(crate) trait Randomness {
    fn fill(&mut self, out: &mut [u8]);
}

/// `urandom32`.
fn random_u32(rng: &mut impl Randomness) -> u32 {
    let mut bytes = [0; 4];
    rng.fill(&mut bytes);
    u32::from_le_bytes(bytes)
}

/// `crypto_sort_uint32`, ascending.
fn sort(x: &mut [u32]) {
    sort_on(NtruPrimeTier::get(), x);
}

fn sort_on(tier: NtruPrimeTier, x: &mut [u32]) {
    match tier {
        #[cfg(target_feature = "sse2")]
        NtruPrimeTier::NtruPrimeAvx2(t) => x86::sort(t, x),
        NtruPrimeTier::SoftNtruPrime(_) => batcher(x),
    }
}

/// Batcher's merge exchange on public indices: the reference's network.
fn batcher(x: &mut [u32]) {
    let n = x.len();
    if n < 2 {
        return;
    }
    let mut top = 1usize;
    while top < n.wrapping_sub(top) {
        top = top.wrapping_mul(2);
    }
    let mut p = top;
    while p > 0 {
        for i in 0..n.wrapping_sub(p) {
            if i & p == 0 {
                minmax(x, i, i.wrapping_add(p));
            }
        }
        let mut q = top;
        while q > p {
            for i in 0..n.wrapping_sub(q) {
                if i & p == 0 {
                    minmax(x, i.wrapping_add(p), i.wrapping_add(q));
                }
            }
            q >>= 1;
        }
        p >>= 1;
    }
}

/// Orders `list[i] <= list[j]`, by arithmetic.
fn minmax(list: &mut [u32], i: usize, j: usize) {
    let (Some(&low), Some(&high)) = (list.get(i), list.get(j)) else {
        return;
    };
    let both = low ^ high;
    let mut flip = high.wrapping_sub(low);
    flip ^= both & (flip ^ high ^ 0x8000_0000);
    // Through a barrier, which keeps the `i & p` loops scalar: on AVX
    // targets LLVM vectorises them with masked loads and stores
    // (VPMASKMOVD), which are not in Intel's DOIT list.
    let [f0, f1, f2, f3, ..] = ct::opaque(u64::from(flip >> 31)).to_le_bytes();
    let flip = 0u32.wrapping_sub(u32::from_le_bytes([f0, f1, f2, f3])) & both;
    if let Some(slot) = list.get_mut(i) {
        *slot = low ^ flip;
    }
    if let Some(slot) = list.get_mut(j) {
        *slot = high ^ flip;
    }
}

impl Params {
    /// `Short_fromlist`: `w` coefficients of `+-1`, the rest `0`, shuffled
    /// by sorting on the random high bits.
    fn short_from_list(&self, list: &mut [u32; P_MAX], out: &mut Poly) {
        let used = list.get_mut(..self.p).unwrap_or_default();
        let (ones, zeros) = used.split_at_mut(self.w.min(used.len()));
        for x in ones {
            *x &= !1;
        }
        for x in zeros {
            *x = (*x & !3) | 1;
        }
        sort(list.get_mut(..self.p).unwrap_or_default());
        for (o, &x) in out.iter_mut().zip(list.iter().take(self.p)) {
            let [low, ..] = (x & 3).to_le_bytes();
            *o = i16::from(low).wrapping_sub(1);
        }
    }

    /// `Short_random`.
    pub(super) fn short_random(&self, rng: &mut impl Randomness, out: &mut Poly) {
        let mut list = [0; P_MAX];
        for x in list.iter_mut().take(self.p) {
            *x = random_u32(rng);
        }
        self.short_from_list(&mut list, out);
    }

    /// `Small_random`: each coefficient `-1`, `0` or `1` from 30 random bits.
    pub(super) fn small_random(&self, rng: &mut impl Randomness, out: &mut Poly) {
        for x in out.iter_mut().take(self.p) {
            let r = ((random_u32(rng) & 0x3fff_ffff).wrapping_mul(3)) >> 30;
            *x = low_i16(r.cast_signed()).wrapping_sub(1);
        }
    }

    /// `Expand`: `4p` bytes of AES-256-CTR under `key`, nonce 0, as `p`
    /// little-endian words.
    // One `ctr` call: in a loop, LLVM hoists the AES tier's jump table and
    // jumps through a spilled target, which tools/gate asm-audit cannot follow.
    fn expand(&self, key: &[u8; 32], list: &mut [u32; P_MAX]) {
        let mut stream = [0; 4 * P_MAX];
        let stream = stream.get_mut(..self.p.wrapping_mul(4)).unwrap_or_default();
        EncryptOnly::with(key, |aes| aes.ctr(&mut [0; 16], Counter::Be128, stream));
        for (w, bytes) in list.iter_mut().zip(stream.as_chunks().0) {
            *w = u32::from_le_bytes(*bytes);
        }
    }

    /// `Generator`: `G` mod `q` from the public key's seed.
    pub(super) fn generator(&self, seed: &[u8; SEEDS_LEN], g: &mut Poly) {
        let mut list = [0; P_MAX];
        self.expand(seed, &mut list);
        for (g, &x) in g.iter_mut().zip(list.iter().take(self.p)) {
            let (_, r) = self.q.divmod(x);
            *g = low_i16(r.cast_signed()).wrapping_sub(self.q12);
        }
    }

    /// `HashShort`: the short polynomial `Expand(Hash5(r))` sorts to.
    pub(super) fn hash_short(&self, r_enc: &[u8], out: &mut Poly) {
        let mut list = [0; P_MAX];
        self.expand(&hash(5, &[r_enc]), &mut list);
        self.short_from_list(&mut list, out);
    }
}

#[cfg(test)]
pub(super) fn sort_for_test(tier: NtruPrimeTier, x: &mut [u32]) {
    sort_on(tier, x);
}
