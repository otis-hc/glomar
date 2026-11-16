//! Streamlined NTRU Prime and NTRU `LPRime`, every parameter set of the NTRU
//! Prime round-3 submission (2020-10-07): `sntrup653` to `sntrup1277` and
//! `ntrulpr653` to `ntrulpr1277`.
//!
//! A port of the submission's reference `kem.c`, function for function, run
//! on [`Params`] at run time: the twelve sets differ only in their numbers.
//! Polynomials are `i16` arrays of [`P_MAX`] coefficients, of which the
//! first `p` are used; small ones hold `-1`, `0` or `1`. Both schemes are
//! correct by construction (no decryption failures), and decapsulation
//! rejects implicitly.

mod arith;
mod encode;
mod sample;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::platform::ct::{Choice, bytes_equal, declassify, opaque};
use crate::sha2::sha512;
use arith::Modulus;
pub(crate) use sample::Randomness;

/// The largest `p`.
pub(crate) const P_MAX: usize = 1277;
/// NTRU `LPRime`'s `I`, the bits of its input.
const LPR_BITS: usize = 256;
const SEEDS_LEN: usize = 32;
const HASH_LEN: usize = 32;
/// `Top_bytes`.
const TOP_LEN: usize = LPR_BITS >> 1;
/// `Small_bytes` of [`P_MAX`]: Streamlined's largest input.
const MAX_INPUTS_LEN: usize = (P_MAX + 3) >> 2;

pub(crate) type Poly = [i16; P_MAX];

/// NTRU `LPRime`'s rounding constants.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Tau {
    tau0: i32,
    tau1: i32,
    tau2: i32,
    tau3: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Params {
    p: usize,
    q: Modulus,
    /// `(q - 1) / 2`: coefficients mod `q` are in `[-q12, q12]`.
    q12: i16,
    w: usize,
    /// `Rq_bytes`: Streamlined's public key.
    rq_len: usize,
    rounded_len: usize,
    /// `None` for Streamlined NTRU Prime.
    lpr: Option<Tau>,
}

/// The twelve sets: `params.h` of the submission.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ParameterSet {
    Sntrup653,
    Sntrup761,
    Sntrup857,
    Sntrup953,
    Sntrup1013,
    Sntrup1277,
    Ntrulpr653,
    Ntrulpr761,
    Ntrulpr857,
    Ntrulpr953,
    Ntrulpr1013,
    Ntrulpr1277,
}

impl ParameterSet {
    pub(crate) const ALL: [Self; 12] = [
        Self::Sntrup653,
        Self::Sntrup761,
        Self::Sntrup857,
        Self::Sntrup953,
        Self::Sntrup1013,
        Self::Sntrup1277,
        Self::Ntrulpr653,
        Self::Ntrulpr761,
        Self::Ntrulpr857,
        Self::Ntrulpr953,
        Self::Ntrulpr1013,
        Self::Ntrulpr1277,
    ];

    pub(crate) const fn params(self) -> Params {
        match self {
            Self::Sntrup653 => Params::sntrup(653, 4621, 288, 994, 865),
            Self::Sntrup761 => Params::sntrup(761, 4591, 286, 1158, 1007),
            Self::Sntrup857 => Params::sntrup(857, 5167, 322, 1322, 1152),
            Self::Sntrup953 => Params::sntrup(953, 6343, 396, 1505, 1317),
            Self::Sntrup1013 => Params::sntrup(1013, 7177, 448, 1623, 1423),
            Self::Sntrup1277 => Params::sntrup(1277, 7879, 492, 2067, 1815),
            Self::Ntrulpr653 => Params::ntrulpr(653, 4621, 252, 865, [2175, 113, 2031, 290]),
            Self::Ntrulpr761 => Params::ntrulpr(761, 4591, 250, 1007, [2156, 114, 2007, 287]),
            Self::Ntrulpr857 => Params::ntrulpr(857, 5167, 281, 1152, [2433, 101, 2265, 324]),
            Self::Ntrulpr953 => Params::ntrulpr(953, 6343, 345, 1317, [2997, 82, 2798, 400]),
            Self::Ntrulpr1013 => Params::ntrulpr(1013, 7177, 392, 1423, [3367, 73, 3143, 449]),
            Self::Ntrulpr1277 => Params::ntrulpr(1277, 7879, 429, 1815, [3724, 66, 3469, 496]),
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
pub(crate) const MAX_SK_LEN: usize = max_len!(sk_len);
pub(crate) const MAX_CT_LEN: usize = max_len!(ct_len);

impl Params {
    const fn sntrup(p: usize, q: u16, w: usize, rq_len: usize, rounded_len: usize) -> Self {
        Self {
            p,
            q: Modulus::new(q),
            q12: q12(q),
            w,
            rq_len,
            rounded_len,
            lpr: None,
        }
    }

    const fn ntrulpr(p: usize, q: u16, w: usize, rounded_len: usize, tau: [i32; 4]) -> Self {
        let [tau0, tau1, tau2, tau3] = tau;
        Self {
            p,
            q: Modulus::new(q),
            q12: q12(q),
            w,
            rq_len: 0,
            rounded_len,
            lpr: Some(Tau {
                tau0,
                tau1,
                tau2,
                tau3,
            }),
        }
    }

    /// `Small_bytes`.
    const fn small_len(&self) -> usize {
        self.p.wrapping_add(3) >> 2
    }

    /// `Inputs_bytes`: a Streamlined input is a short polynomial, an `LPRime`
    /// one `I` bits.
    const fn inputs_len(&self) -> usize {
        match self.lpr {
            None => self.small_len(),
            Some(_) => LPR_BITS >> 3,
        }
    }

    /// `SecretKeys_bytes`: Streamlined's `f` and `1/g`, `LPRime`'s `a`.
    const fn secret_len(&self) -> usize {
        match self.lpr {
            None => self.small_len().wrapping_mul(2),
            Some(_) => self.small_len(),
        }
    }

    pub(crate) const fn pk_len(&self) -> usize {
        match self.lpr {
            None => self.rq_len,
            Some(_) => SEEDS_LEN.wrapping_add(self.rounded_len),
        }
    }

    /// The secret key, then the public key, `rho` and `Hash4(pk)`.
    pub(crate) const fn sk_len(&self) -> usize {
        self.secret_len()
            .wrapping_add(self.pk_len())
            .wrapping_add(self.inputs_len())
            .wrapping_add(HASH_LEN)
    }

    /// `Ciphertexts_bytes`, before the confirmation hash.
    const fn body_len(&self) -> usize {
        match self.lpr {
            None => self.rounded_len,
            Some(_) => self.rounded_len.wrapping_add(TOP_LEN),
        }
    }

    pub(crate) const fn ct_len(&self) -> usize {
        self.body_len().wrapping_add(HASH_LEN)
    }

    /// `KEM_KeyGen`, into `sk` of [`Self::sk_len`] bytes.
    pub(crate) fn keygen(&self, rng: &mut impl Randomness, sk: &mut [u8]) {
        let Some(SecretKey {
            secret,
            pk,
            rho,
            cache,
        }) = self.split_mut(sk)
        else {
            return;
        };
        match self.lpr {
            None => self.streamlined_keygen(rng, secret, pk),
            Some(_) => self.lpr_keygen(rng, secret, pk),
        }
        rng.fill(rho);
        *cache = hash(4, &[pk]);
    }

    /// Streamlined's `ZKeyGen`: `h = g / (3f)` for invertible small `g`
    /// (redrawn until it is mod 3) and short `f`.
    fn streamlined_keygen(&self, rng: &mut impl Randomness, secret: &mut [u8], pk: &mut [u8]) {
        let (mut g, mut ginv, mut f) = ([0; P_MAX], [0; P_MAX], [0; P_MAX]);
        loop {
            self.small_random(rng, &mut g);
            // Rejection sampling: a non-invertible `g` is discarded.
            let mut failed = self.r3_recip(&g, &mut ginv);
            declassify(&mut failed);
            if failed == 0 {
                break;
            }
        }
        self.short_random(rng, &mut f);
        let mut finv = [0; P_MAX];
        // Always invertible: `q` is prime and `x^p - x - 1` irreducible mod `q`.
        self.rq_recip3(&f, &mut finv);
        // h = g / (3f).
        self.rq_mult_small(&mut finv, &g);
        self.rq_encode(&finv, pk);
        let (f_bytes, ginv_bytes) = secret.split_at_mut(secret.len() >> 1);
        self.small_encode(&f, f_bytes);
        self.small_encode(&ginv, ginv_bytes);
    }

    /// `LPRime`'s `XKeyGen`: `A = Round(a G)`, `G` expanded from a seed.
    fn lpr_keygen(&self, rng: &mut impl Randomness, secret: &mut [u8], pk: &mut [u8]) {
        let Some((seed, rounded)) = pk.split_first_chunk_mut::<SEEDS_LEN>() else {
            return;
        };
        rng.fill(seed);
        let (mut g, mut a) = ([0; P_MAX], [0; P_MAX]);
        self.generator(seed, &mut g);
        self.short_random(rng, &mut a);
        self.rq_mult_small(&mut g, &a);
        self.round(&mut g);
        self.rounded_encode(&g, rounded);
        self.small_encode(&a, secret);
    }

    /// `Encap`, with the `Hash4(pk)` the key caches: into `ct` of
    /// [`Self::ct_len`] bytes.
    pub(crate) fn encap(
        &self,
        rng: &mut impl Randomness,
        pk: &[u8],
        cache: &[u8; HASH_LEN],
        ct: &mut [u8],
    ) -> [u8; 32] {
        let mut buffer = [0; MAX_INPUTS_LEN];
        let r_enc = buffer.get_mut(..self.inputs_len()).unwrap_or_default();
        match self.lpr {
            None => self.short_input(rng, r_enc),
            Some(_) => rng.fill(r_enc),
        }
        self.hide(r_enc, pk, cache, ct);
        self.session_key(Choice::from_bit(1), r_enc, ct)
    }

    /// Streamlined's input: a random short polynomial, encoded.
    // Never inlined, so that `encap` does not hold it during `hide`.
    #[inline(never)]
    fn short_input(&self, rng: &mut impl Randomness, r_enc: &mut [u8]) {
        let mut r = [0; P_MAX];
        self.short_random(rng, &mut r);
        self.small_encode(&r, r_enc);
    }

    /// `Decap`, for `ct` of [`Self::ct_len`] bytes: a ciphertext that does
    /// not re-encrypt to itself gets the key of `rho` instead.
    pub(crate) fn decap(&self, sk: &[u8], ct: &[u8]) -> [u8; 32] {
        let Some(SecretKey {
            secret,
            pk,
            rho,
            cache,
        }) = self.split(sk)
        else {
            return [0; 32];
        };
        let mut buffer = [0; MAX_INPUTS_LEN];
        let r_enc = buffer.get_mut(..self.inputs_len()).unwrap_or_default();
        match self.lpr {
            None => self.streamlined_decrypt(secret, ct, r_enc),
            Some(tau) => self.lpr_decrypt(tau, secret, ct, r_enc),
        }
        let mut reencrypted = [0; MAX_CT_LEN];
        let reencrypted = reencrypted.get_mut(..self.ct_len()).unwrap_or_default();
        self.hide(r_enc, pk, cache, reencrypted);
        let same = bytes_equal(ct, reencrypted);
        let differ = !same.mask();
        for (r, &z) in r_enc.iter_mut().zip(rho) {
            *r ^= differ & (*r ^ z);
        }
        self.session_key(same, r_enc, ct)
    }

    /// Streamlined's `ZDecrypt`: `e = 3 f c` mod 3, `r = e / g` if of weight
    /// `w`, else a fixed short polynomial.
    // Never inlined, so that `decap` reuses one frame for both halves.
    #[inline(never)]
    fn streamlined_decrypt(&self, secret: &[u8], ct: &[u8], r_enc: &mut [u8]) {
        let (f_bytes, ginv_bytes) = secret.split_at(secret.len() >> 1);
        let (mut f, mut ginv, mut c) = ([0; P_MAX], [0; P_MAX], [0; P_MAX]);
        self.small_decode(f_bytes, &mut f);
        self.small_decode(ginv_bytes, &mut ginv);
        self.rounded_decode(ct, &mut c);
        // e = 3 c f mod 3, then e / g.
        self.rq_mult_small(&mut c, &f);
        self.triple_mod3(&mut c);
        self.r3_mult(&mut c, &ginv);
        let ev = &mut c;
        // Not of weight w: the short polynomial (1, ..., 1, 0, ..., 0).
        let keep = !self.weight_mask(ev);
        for (i, x) in ev.iter_mut().take(self.p).enumerate() {
            let one = i16::from(i < self.w);
            *x = ((*x ^ one) & keep) ^ one;
        }
        self.small_encode(ev, r_enc);
    }

    /// `LPRime`'s `ZDecrypt`: each input bit from the sign of
    /// `Right(T) - a B`.
    // Never inlined, so that `decap` reuses one frame for both halves.
    #[inline(never)]
    fn lpr_decrypt(&self, tau: Tau, secret: &[u8], ct: &[u8], r_enc: &mut [u8]) {
        let (rounded, top) = ct.split_at(self.rounded_len.min(ct.len()));
        let (mut a, mut ab) = ([0; P_MAX], [0; P_MAX]);
        self.small_decode(secret, &mut a);
        self.rounded_decode(rounded, &mut ab);
        self.rq_mult_small(&mut ab, &a);
        let offset = i32::try_from(self.w.wrapping_mul(4).wrapping_add(1)).unwrap_or(0);
        r_enc.fill(0);
        let tops = top.iter().flat_map(|&t| [t & 15, t >> 4]);
        for (i, (t, &ab)) in tops.zip(&ab).take(LPR_BITS).enumerate() {
            let right = self.freeze(tau.tau3.wrapping_mul(i32::from(t)).wrapping_sub(tau.tau2));
            let x = self.freeze(
                i32::from(right)
                    .wrapping_sub(i32::from(ab))
                    .wrapping_add(offset),
            );
            let [bit, _] = (x.cast_unsigned() >> 15).to_le_bytes();
            if let Some(byte) = r_enc.get_mut(i >> 3) {
                *byte |= bit << (i & 7);
            }
        }
    }

    /// `Hide`: the ciphertext of `r_enc`, and its confirmation hash.
    // Never inlined, so that `decap` reuses one frame for both halves.
    #[inline(never)]
    fn hide(&self, r_enc: &[u8], pk: &[u8], cache: &[u8; HASH_LEN], ct: &mut [u8]) {
        let (body, confirm) = ct.split_at_mut(self.body_len().min(ct.len()));
        match self.lpr {
            None => {
                let (mut r, mut c) = ([0; P_MAX], [0; P_MAX]);
                self.small_decode(r_enc, &mut r);
                self.rq_decode(pk, &mut c);
                self.rq_mult_small(&mut c, &r);
                self.round(&mut c);
                self.rounded_encode(&c, body);
            }
            Some(tau) => self.lpr_encrypt(tau, r_enc, pk, body),
        }
        let digest = self.input_digest(r_enc);
        if let Some(confirm) = confirm.first_chunk_mut() {
            *confirm = hash(2, &[&digest, cache]);
        }
    }

    /// `LPRime`'s `XEncrypt`: `B = Round(b G)` and `T = Top(b A + r q12)`
    /// for `b = HashShort(r)`.
    fn lpr_encrypt(&self, tau: Tau, r_enc: &[u8], pk: &[u8], body: &mut [u8]) {
        let Some((seed, rounded)) = pk.split_first_chunk::<SEEDS_LEN>() else {
            return;
        };
        let (mut bg, mut ba, mut b) = ([0; P_MAX], [0; P_MAX], [0; P_MAX]);
        self.rounded_decode(rounded, &mut ba);
        self.generator(seed, &mut bg);
        self.hash_short(r_enc, &mut b);
        self.rq_mult_small(&mut bg, &b);
        self.round(&mut bg);
        self.rq_mult_small(&mut ba, &b);
        let (rounded, top) = body.split_at_mut(self.rounded_len.min(body.len()));
        self.rounded_encode(&bg, rounded);

        // Each bit passes through `opaque`, or LLVM may turn `q12 bit` into
        // a branch ("Clangover"), as in `mlkem::poly::from_message`.
        let bits = r_enc
            .iter()
            .flat_map(|&byte| (0..8).map(move |i| opaque(u64::from(byte.wrapping_shr(i) & 1))));
        let tops = ba.iter().zip(bits).map(|(&ba, bit)| {
            let [bit, ..] = bit.to_le_bytes();
            let r_q12 = i32::from(self.q12).wrapping_mul(i32::from(bit));
            let coefficient = self.freeze(i32::from(ba).wrapping_add(r_q12));
            // `Top`: in [0, 16).
            let top = tau
                .tau1
                .wrapping_mul(i32::from(coefficient).wrapping_add(tau.tau0))
                .wrapping_add(1 << 14)
                >> 15;
            let [top, ..] = top.to_le_bytes();
            top
        });
        let mut tops = tops.take(LPR_BITS);
        for byte in top {
            let (low, high) = (tops.next().unwrap_or(0), tops.next().unwrap_or(0));
            *byte = low | (high << 4);
        }
    }

    /// The input as the hashes take it: `Hash3(r_enc)` for Streamlined,
    /// `r_enc` itself (32 bytes) for `LPRime`.
    fn input_digest(&self, r_enc: &[u8]) -> [u8; HASH_LEN] {
        match self.lpr {
            None => hash(3, &[r_enc]),
            Some(_) => r_enc.first_chunk().copied().unwrap_or([0; HASH_LEN]),
        }
    }

    /// `HashSession(1, r, ct)`, or `HashSession(0, rho, ct)` on rejection.
    fn session_key(&self, same: Choice, r_enc: &[u8], ct: &[u8]) -> [u8; 32] {
        let digest = self.input_digest(r_enc);
        hash(same.bit(), &[&digest, ct])
    }

    /// Whether `pk` is canonical: decoding and encoding it again gives it
    /// back. On public data.
    pub(crate) fn check_pk(&self, pk: &[u8]) -> bool {
        let (mut poly, mut again) = ([0; P_MAX], [0; MAX_PK_LEN]);
        let Some(again) = again
            .get_mut(..self.pk_len())
            .filter(|_| pk.len() == self.pk_len())
        else {
            return false;
        };
        if self.lpr.is_none() {
            self.rq_decode(pk, &mut poly);
            self.rq_encode(&poly, again);
        } else if let (Some((seed, rounded)), Some((seed_again, rounded_again))) = (
            pk.split_first_chunk::<SEEDS_LEN>(),
            again.split_first_chunk_mut::<SEEDS_LEN>(),
        ) {
            *seed_again = *seed;
            self.rounded_decode(rounded, &mut poly);
            self.rounded_encode(&poly, rounded_again);
        }
        again == pk
    }

    /// The public key and its cached hash inside `sk`.
    pub(crate) fn public_parts<'a>(&self, sk: &'a [u8]) -> Option<(&'a [u8], &'a [u8; HASH_LEN])> {
        self.split(sk).map(|parts| (parts.pk, parts.cache))
    }

    fn split<'a>(&self, sk: &'a [u8]) -> Option<SecretKey<&'a [u8], &'a [u8; HASH_LEN]>> {
        let (secret, rest) = sk.split_at_checked(self.secret_len())?;
        let (pk, rest) = rest.split_at_checked(self.pk_len())?;
        let (rho, cache) = rest.split_at_checked(self.inputs_len())?;
        Some(SecretKey {
            secret,
            pk,
            rho,
            cache: cache.try_into().ok()?,
        })
    }

    fn split_mut<'a>(
        &self,
        sk: &'a mut [u8],
    ) -> Option<SecretKey<&'a mut [u8], &'a mut [u8; HASH_LEN]>> {
        let (secret, rest) = sk.split_at_mut_checked(self.secret_len())?;
        let (pk, rest) = rest.split_at_mut_checked(self.pk_len())?;
        let (rho, cache) = rest.split_at_mut_checked(self.inputs_len())?;
        Some(SecretKey {
            secret,
            pk,
            rho,
            cache: cache.try_into().ok()?,
        })
    }
}

/// The parts of a secret key, in order.
struct SecretKey<B, H> {
    secret: B,
    pk: B,
    rho: B,
    cache: H,
}

/// `(q - 1) / 2`, for odd `q`.
const fn q12(q: u16) -> i16 {
    (q >> 1).cast_signed()
}

/// `Hash_prefix`: the first half of `SHA-512(b || parts)`.
pub(crate) fn hash(b: u8, parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let prefix = [b];
    let mut input: [&[u8]; 3] = [&prefix, &[], &[]];
    for (slot, part) in input.iter_mut().skip(1).zip(parts) {
        *slot = part;
    }
    let digest = sha512(input.get(..parts.len().wrapping_add(1)).unwrap_or_default());
    digest.first_chunk().copied().unwrap_or([0; HASH_LEN])
}
