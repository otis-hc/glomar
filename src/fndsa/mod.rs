//! FN-DSA (Falcon) with `n = 512` and `n = 1024`, as Thomas Pornin's
//! `fn-dsa` 0.4 implements it (2026-07-22: a "best guess" at the draft,
//! ahead of FIPS 206): pure signing with a context string, and its key and
//! signature encodings. Its KATs pin key generation and signing.
//!
//! All arithmetic is on integers: key generation's in fixed point, as in
//! the reference, and signing's binary64 floating point emulated with
//! integers, as the reference does where the target lacks strict IEEE-754
//! hardware. FIPS 206 is unpublished and NIST plans fixed-point signing;
//! the draft also encodes the public key in NTT form. Keys, signatures and
//! verification may all change with the final standard.

mod codec;
mod keygen;
mod mq;
mod sign;
#[cfg(test)]
mod tests;

use crate::keccak::sponge::{RATE_256, SHAKE_SUFFIX, Sponge, Squeeze, shake256, shake256_into};
use crate::platform::ct::{Choice, declassify};
use core::cell::Cell;

/// The nonce's length in a signature.
const NONCE_LEN: usize = 40;
/// The seed key generation takes.
pub(crate) const SEED_LEN: usize = 32;
/// The signing randomness, hedged with the key and message.
pub(crate) const RND_LEN: usize = 40;
pub(crate) const MAX_SK_LEN: usize = ParameterSet::FnDsa1024.sk_len();
pub(crate) const MAX_PK_LEN: usize = ParameterSet::FnDsa1024.pk_len();
/// `SHAKE256` of the public key, in a private key and in `mu`.
const HASHED_KEY_LEN: usize = 64;

/// An FN-DSA parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParameterSet {
    FnDsa512,
    FnDsa1024,
}

impl ParameterSet {
    const fn logn(self) -> u32 {
        match self {
            Self::FnDsa512 => 9,
            Self::FnDsa1024 => 10,
        }
    }

    const fn n(self) -> usize {
        1 << self.logn()
    }

    /// Bits per coefficient of `f` and `g` in a private key.
    const fn fg_bits(self) -> u32 {
        match self {
            Self::FnDsa512 => 6,
            Self::FnDsa1024 => 5,
        }
    }

    /// The bound on `||(s1, s2)||^2`: `floor(beta^2)`.
    const fn sq_beta(self) -> u32 {
        match self {
            Self::FnDsa512 => 34_034_726,
            Self::FnDsa1024 => 70_265_242,
        }
    }

    /// Header, f and g at `fg_bits` each, F at 8 bits, and the hashed key.
    pub(crate) const fn sk_len(self) -> usize {
        match self {
            Self::FnDsa512 => 1345,
            Self::FnDsa1024 => 2369,
        }
    }

    /// Header and h at 14 bits per coefficient.
    pub(crate) const fn pk_len(self) -> usize {
        match self {
            Self::FnDsa512 => 897,
            Self::FnDsa1024 => 1793,
        }
    }

    pub(crate) const fn sig_len(self) -> usize {
        match self {
            Self::FnDsa512 => 666,
            Self::FnDsa1024 => 1280,
        }
    }

    /// Whether `sig` signs `msg` under the context `ctx` and the public key
    /// `pk`.
    pub(crate) fn verify(self, pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let n = self.n();
        let logn = self.logn();
        let (Some((&key_head, h_bytes)), Some((&sig_head, rest))) =
            (pk.split_first(), sig.split_first())
        else {
            return false;
        };
        let Some((nonce, s2_bytes)) = rest.split_first_chunk::<NONCE_LEN>() else {
            return false;
        };
        if pk.len() != self.pk_len()
            || sig.len() != self.sig_len()
            || u32::from(key_head) != logn
            || u32::from(sig_head) != logn.wrapping_add(0x30)
        {
            return false;
        }
        let mut h = [0; MAX_N];
        let h = h.get_mut(..n).unwrap_or_default();
        if codec::modq_decode(h_bytes, h).is_none() {
            return false;
        }
        mq::ext_to_int(h);
        let mut s2 = [0; MAX_N];
        let s2 = s2.get_mut(..n).unwrap_or_default();
        if !codec::comp_decode(s2_bytes, s2) {
            return false;
        }
        let Some(mu) = message_representative(&hash_public_key(pk), ctx, msg) else {
            return false;
        };
        let norm2 = mq::signed_sqnorm(s2);
        let (mut t1, mut t2) = ([0; MAX_N], [0; MAX_N]);
        let (t1, t2) = (
            t1.get_mut(..n).unwrap_or_default(),
            t2.get_mut(..n).unwrap_or_default(),
        );
        hash_to_point(nonce, &mu, t1);
        mq::ext_to_int(t1);
        mq::signed_to_ext(s2, t2);
        mq::ext_to_int(t2);
        mq::ntt(logn, t2);
        mq::mul_ntt(t2, h);
        mq::intt(logn, t2);
        mq::sub_int(t1, t2);
        mq::int_to_ext(t1);
        let norm1 = mq::sqnorm_binf(t1);
        norm1 < norm2.wrapping_neg() && norm1.wrapping_add(norm2) <= self.sq_beta()
    }

    /// Key generation from `seed`: the private key to `sk` (`sk_len`
    /// bytes, `0x50 + logn || f || g || F || SHAKE256(pk)`) and the public
    /// key to `pk` (`pk_len` bytes, `logn || h`, `h` in NTT form).
    pub(crate) fn keygen(self, seed: &[u8; SEED_LEN], sk: &mut [u8], pk: &mut [u8]) {
        let (n, logn) = (self.n(), self.logn());
        let mut key = Key::new();
        let [f, g, big_f, big_g] = key.polys(n);
        keygen::generate(logn, seed, f, g, big_f, big_g);
        let (mut h, mut tmp) = ([0; MAX_N], [0; MAX_N]);
        let (h, tmp) = (
            h.get_mut(..n).unwrap_or_default(),
            tmp.get_mut(..n).unwrap_or_default(),
        );
        mq::div_small_ntt(logn, f, g, h, tmp);
        self.encode_public_key(h, pk);

        let Some((head, rest)) = sk.split_first_mut() else {
            return;
        };
        *head = self.sk_head();
        let mut rest = rest.iter_mut();
        let mut put = |poly: &[i8], bits: u32| {
            let mut buf = [0; MAX_N];
            let len = codec::trim_i8_encode(poly, bits, &mut buf);
            rest.by_ref()
                .zip(buf.get(..len).unwrap_or_default())
                .for_each(|(o, &b)| *o = b);
        };
        put(f, self.fg_bits());
        put(g, self.fg_bits());
        put(big_f, 8);
        rest.zip(hash_public_key(pk.get(..self.pk_len()).unwrap_or_default()))
            .for_each(|(o, b)| *o = b);
    }

    const fn sk_head(self) -> u8 {
        match self {
            Self::FnDsa512 => 0x59,
            Self::FnDsa1024 => 0x5a,
        }
    }

    fn encode_public_key(self, h: &[u16], pk: &mut [u8]) {
        let Some((head, rest)) = pk.split_first_mut() else {
            return;
        };
        *head = match self {
            Self::FnDsa512 => 9,
            Self::FnDsa1024 => 10,
        };
        codec::modq_encode(h, rest);
    }

    /// Decodes `sk` (of `sk_len` bytes) into `key`, recomputing `G` and the
    /// public key (to `pk`): `None` for the wrong length, else a word that
    /// is nonzero for a malformed key (header, `-2^(bits - 1)` values, `f`
    /// not invertible, `G` out of range, or a stored `SHAKE256(pk)` that
    /// is not the recomputed key's), and `SHAKE256(f || g)` (the encoding).
    fn decode_private_key(
        self,
        sk: &[u8],
        key: &mut Key,
        pk: &mut [u8],
    ) -> Option<(u32, [u8; NONCE_LEN])> {
        let (n, logn) = (self.n(), self.logn());
        if sk.len() != self.sk_len() {
            return None;
        }
        let (&head, rest) = sk.split_first()?;
        let [f, g, big_f, big_g] = key.polys(n);
        let (used, bad_f) = codec::trim_i8_decode(rest, f, self.fg_bits())?;
        let (more, bad_g) = codec::trim_i8_decode(rest.get(used..)?, g, self.fg_bits())?;
        let fg_len = used.checked_add(more)?;
        let (more, bad_big_f) = codec::trim_i8_decode(rest.get(fg_len..)?, big_f, 8)?;
        let stored_hash = rest.get(fg_len.checked_add(more)?..)?;
        let mut hashed_sk = [0; NONCE_LEN];
        shake256_into(&[rest.get(..fg_len)?], &mut hashed_sk);

        // h = g / f, G = h F, all in NTT form.
        let (mut w0, mut w1) = ([0; MAX_N], [0; MAX_N]);
        let (w0, w1) = (
            w0.get_mut(..n).unwrap_or_default(),
            w1.get_mut(..n).unwrap_or_default(),
        );
        mq::small_to_int(g, w0);
        mq::small_to_int(f, w1);
        mq::ntt(logn, w0);
        mq::ntt(logn, w1);
        let not_invertible = mq::div_ntt(w0, w1);
        mq::small_to_int(big_f, w1);
        mq::ntt(logn, w1);
        mq::mul_ntt(w1, w0);
        mq::int_to_ext(w0);
        self.encode_public_key(w0, pk);
        mq::intt(logn, w1);
        let big_g_range = mq::int_to_small(w1, big_g);

        let pk_hash = hash_public_key(pk.get(..self.pk_len())?);
        let hash_diff = stored_hash
            .iter()
            .zip(&pk_hash)
            .fold(0u8, |d, (a, b)| d | (a ^ b));
        let bad = u32::from(head ^ self.sk_head())
            | bad_f
            | bad_g
            | bad_big_f
            | not_invertible
            | big_g_range
            | u32::from(hash_diff);
        Some((bad, hashed_sk))
    }

    /// Recomputes `sk`'s public key into `pk`: `false` for a malformed or
    /// inconsistent key, a verdict the caller gets as an error.
    pub(crate) fn public_key(self, sk: &[u8], pk: &mut [u8]) -> bool {
        let mut key = Key::new();
        self.decode_private_key(sk, &mut key, pk)
            .is_some_and(|(bad, _)| Choice::is_zero(u64::from(bad)).declassify())
    }

    /// Signs `msg` under `ctx` with a valid private key `sk` (see
    /// [`Self::public_key`]) into `sig`, of `sig_len` bytes; `rnd` hedges
    /// the key and `mu` into the signing seed. `false` for a context over
    /// 255 bytes or (with probability below `2^-256`) 27 failed attempts.
    pub(crate) fn sign(
        self,
        sk: &[u8],
        ctx: &[u8],
        msg: &[u8],
        rnd: &[u8; RND_LEN],
        sig: &mut [u8],
    ) -> bool {
        let Some(&(mut hashed_pk)) = sk.last_chunk::<HASHED_KEY_LEN>() else {
            return false;
        };
        // A hash of the public key.
        declassify(&mut hashed_pk);
        message_representative(&hashed_pk, ctx, msg)
            .is_some_and(|mu| self.sign_mu(sk, &mu, rnd, sig))
    }

    /// [`Self::sign`] of a message representative.
    fn sign_mu(self, sk: &[u8], mu: &[u8; 64], rnd: &[u8; RND_LEN], sig: &mut [u8]) -> bool {
        let mut key = Key::new();
        let mut pk = [0; MAX_PK_LEN];
        let Some((_, hashed_sk)) = self.decode_private_key(sk, &mut key, &mut pk) else {
            return false;
        };
        let mut seed = [0; NONCE_LEN];
        shake256_into(&[&hashed_sk, mu, rnd], &mut seed);
        let sig = sig.get_mut(..self.sig_len()).unwrap_or_default();
        let [f, g, big_f, big_g] = key.polys(self.n());
        let signed = sign::sign(self.logn(), &seed, f, g, big_f, big_g, mu, sig);
        seed.fill(0);
        signed
    }
}

/// f, g, F and G, wiped on drop.
struct Key([[i8; MAX_N]; 4]);

impl Key {
    const fn new() -> Self {
        Self([[0; MAX_N]; 4])
    }

    fn polys(&mut self, n: usize) -> [&mut [i8]; 4] {
        self.0
            .each_mut()
            .map(|p| p.get_mut(..n).unwrap_or_default())
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        crate::platform::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// The largest `n`.
const MAX_N: usize = ParameterSet::FnDsa1024.n();

/// `a.copy_within(from..from + len, to)`, or nothing if out of range,
/// which no caller is: without a panic path.
fn move_within<T: Copy>(a: &mut [T], from: usize, len: usize, to: usize) {
    let cells = Cell::from_mut(a).as_slice_of_cells();
    let range = |start: usize| cells.get(start..start.checked_add(len)?);
    let (Some(src), Some(dst)) = (range(from), range(to)) else {
        return;
    };
    let pairs = src.iter().zip(dst);
    // Overlapping ranges: read each value before it is overwritten.
    if to <= from {
        pairs.for_each(|(s, d)| d.set(s.get()));
    } else {
        pairs.rev().for_each(|(s, d)| d.set(s.get()));
    }
}

/// `SHAKE256(pk)`, 64 bytes.
fn hash_public_key(pk: &[u8]) -> [u8; HASHED_KEY_LEN] {
    let mut out = [0; HASHED_KEY_LEN];
    shake256_into(&[pk], &mut out);
    out
}

/// `mu = SHAKE256(SHAKE256(pk) || 0 || len(ctx) || ctx || msg)`, pure
/// FN-DSA's message representative; `None` if `ctx` passes 255 bytes.
fn message_representative(
    hashed_key: &[u8; HASHED_KEY_LEN],
    ctx: &[u8],
    msg: &[u8],
) -> Option<[u8; 64]> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let mut mu = [0; 64];
    shake256_into(&[hashed_key, &[0, ctx_len], ctx, msg], &mut mu);
    Some(mu)
}

/// `c`, uniform modulo `q`, from `SHAKE256(nonce || mu)` by rejection of
/// 16-bit values from 61445 up. The nonce is public, so the rejections are.
fn hash_to_point(nonce: &[u8; NONCE_LEN], mu: &[u8; 64], c: &mut [u16]) {
    let mut xof = shake256(&[nonce, mu]);
    let mut c = c.iter_mut().peekable();
    let mut pair = [0; 2];
    while c.peek().is_some() {
        xof.squeeze(&mut pair);
        let w = u16::from_le_bytes(pair);
        if w < 61445 {
            let mut w = u32::from(w);
            while w >= mq::Q {
                w = w.wrapping_sub(mq::Q);
            }
            if let Some(c) = c.next() {
                *c = mq::low_u16(w);
            }
        }
    }
}

/// The reference's `SHAKE256_PRNG`: `SHAKE256(seed)`'s output, read in
/// order, multi-byte values little-endian.
struct Prng(Squeeze<RATE_256>);

impl Prng {
    fn new(parts: &[&[u8]]) -> Self {
        let mut sponge = Sponge::<RATE_256>::new();
        for part in parts {
            sponge.update(part);
        }
        Self(sponge.finish(SHAKE_SUFFIX))
    }

    fn bytes(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }

    fn next_u8(&mut self) -> u8 {
        let mut b = [0];
        self.0.squeeze(&mut b);
        b[0]
    }

    fn next_u16(&mut self) -> u16 {
        let mut b = [0; 2];
        self.0.squeeze(&mut b);
        u16::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.0.squeeze(&mut b);
        u64::from_le_bytes(b)
    }
}
