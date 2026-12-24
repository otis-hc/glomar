//! ML-DSA (FIPS 204), behind [`crate::signature::PqdsaKeyPair`]: the
//! internal algorithms (§6), generic over the matrix dimensions `K × L`,
//! and pure ML-DSA's message representative (Algorithms 2, 3).

mod encode;
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
mod lanes4;
#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod neon;
mod poly;
mod soft;
#[cfg(target_feature = "sse2")]
mod sse41;
#[cfg(test)]
mod tests;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::bits::poly_len;
use crate::keccak::parallel;
use crate::keccak::sponge::{RATE_256, SHAKE_SUFFIX, Sponge, shake256_into};
use crate::platform::array::copy;
use crate::platform::ct::{Choice, bytes_equal, declassify};
use crate::platform::dit::Guard;
use crate::platform::zeroize::{Zeroize, overwrite};
use poly::{D, GAMMA2_32, GAMMA2_88, N, Poly};

/// A FIPS 204 §4 parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// FIPS 204 Table 1, bar `K` and `L`, which are const generics.
struct Params {
    eta: i32,
    /// `bitlen(2η)`.
    eta_bits: u32,
    tau: usize,
    /// `γ1 = 2^gamma1_bits`.
    gamma1_bits: u32,
    gamma2: i32,
    beta: i32,
    omega: usize,
    /// `λ / 4`, the length of `c̃`.
    c_tilde_len: usize,
    /// `bitlen((q - 1) / (2γ2) - 1)`.
    w1_bits: u32,
}

const P44: Params = Params {
    eta: 2,
    eta_bits: 3,
    tau: 39,
    gamma1_bits: 17,
    gamma2: GAMMA2_88,
    beta: 78,
    omega: 80,
    c_tilde_len: 32,
    w1_bits: 6,
};
const P65: Params = Params {
    eta: 4,
    eta_bits: 4,
    tau: 49,
    gamma1_bits: 19,
    gamma2: GAMMA2_32,
    beta: 196,
    omega: 55,
    c_tilde_len: 48,
    w1_bits: 4,
};
const P87: Params = Params {
    eta: 2,
    eta_bits: 3,
    tau: 60,
    gamma1_bits: 19,
    gamma2: GAMMA2_32,
    beta: 120,
    omega: 75,
    c_tilde_len: 64,
    w1_bits: 4,
};

pub(crate) const SEED_LEN: usize = 32;
pub(crate) const MAX_PK_LEN: usize = ParameterSet::MlDsa87.pk_len();
pub(crate) const MAX_SK_LEN: usize = ParameterSet::MlDsa87.sk_len();
/// The widest `z` (`γ1 = 2^19`) and `w1` (ML-DSA-44's) coefficients, in
/// bits.
const MAX_Z_BITS: u32 = 20;
const MAX_W1_BITS: u32 = 6;
/// `t1` takes `bitlen(q - 1) - d = 10` bits a coefficient.
const T1_BYTES: usize = 320;
const T0_BYTES: usize = 416;
/// The bound on signing attempts FIPS 204 §3.6.3 allows (at least 814);
/// reaching it has probability below `2^-256`.
const MAX_ATTEMPTS: u16 = 814;
/// Polynomials sampled at once, one Keccak state each.
const WAYS: usize = 4;

macro_rules! dispatch {
    ($set:expr, $f:ident($($arg:expr),*)) => {
        match $set {
            ParameterSet::MlDsa44 => $f::<4, 4>(&P44, $($arg),*),
            ParameterSet::MlDsa65 => $f::<6, 5>(&P65, $($arg),*),
            ParameterSet::MlDsa87 => $f::<8, 7>(&P87, $($arg),*),
        }
    };
}

impl ParameterSet {
    /// Whether the set fits the fixed buffers here. One that did not would
    /// be cut short silently, so every exposed set is asserted at compile
    /// time.
    pub(crate) const fn fits(self) -> bool {
        dispatch!(self, params_fit())
    }

    pub(crate) const fn pk_len(self) -> usize {
        dispatch!(self, pk_len())
    }

    pub(crate) const fn sk_len(self) -> usize {
        dispatch!(self, sk_len())
    }

    pub(crate) const fn sig_len(self) -> usize {
        dispatch!(self, sig_len())
    }

    /// `ML-DSA.KeyGen_internal(ξ)` (Algorithm 6), writing `pk_len` and
    /// `sk_len` bytes.
    pub(crate) fn keygen(self, xi: &[u8; SEED_LEN], pk: &mut [u8], sk: &mut [u8], _: &Guard) {
        dispatch!(self, keygen(xi, pk, sk));
    }

    /// `ML-DSA.Sign_internal` (Algorithm 7) from the message representative
    /// `μ`, writing `sig_len` bytes. `false` if every allowed attempt was
    /// rejected.
    pub(crate) fn sign(
        self,
        sk: &[u8],
        mu: &[u8; 64],
        rnd: &[u8; 32],
        sig: &mut [u8],
        _: &Guard,
    ) -> bool {
        dispatch!(self, sign(sk, mu, rnd, sig))
    }

    /// `ML-DSA.Verify_internal` (Algorithm 8) from the message
    /// representative `μ`. Variable time: every input is public.
    pub(crate) fn verify(self, pk: &[u8], mu: &[u8; 64], sig: &[u8]) -> bool {
        pk.len() == self.pk_len()
            && sig.len() == self.sig_len()
            && dispatch!(self, verify(pk, mu, sig))
    }

    /// The public key of `sk`, written to `pk`, recomputed from `s1` and
    /// `s2`: an expanded key does not contain `t1`. `false` unless `sk` is
    /// consistent: its coefficients in range, and its `t0` and `tr` those
    /// of the recomputed key.
    pub(crate) fn public_key(self, sk: &[u8], pk: &mut [u8], _: &Guard) -> bool {
        sk.len() == self.sk_len() && dispatch!(self, public_key(sk, pk))
    }
}

/// `tr = H(pk, 64)`.
pub(crate) fn public_key_hash(pk: &[u8]) -> [u8; 64] {
    let mut tr = [0; 64];
    shake256_into(&[pk], &mut tr);
    tr
}

/// `tr`, inside an encoded private key.
pub(crate) fn secret_key_hash(sk: &[u8]) -> &[u8] {
    sk.get(64..128).unwrap_or_default()
}

/// `μ = H(tr || M', 64)` for pure ML-DSA, with
/// `M' = 0 || |ctx| || ctx || M` (Algorithms 2, 3). `None` if `ctx` is
/// longer than 255 bytes.
pub(crate) fn message_representative(tr: &[u8], ctx: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let mut mu = [0; 64];
    shake256_into(&[tr, &[0, ctx_len], ctx, msg], &mut mu);
    Some(mu)
}

/// A decoded private key (Algorithm 25, `skDecode`), coefficients in
/// `[0, q)`. Wiped on drop (best effort).
struct SecretKey<const K: usize, const L: usize> {
    rho: [u8; 32],
    key: [u8; 32],
    tr: [u8; 64],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
    /// Whether every coefficient of `s1` and `s2` is in `[-η, η]`.
    in_range: bool,
}

impl<const K: usize, const L: usize> SecretKey<K, L> {
    fn decode(p: &Params, sk: &[u8]) -> Self {
        let mut rest = sk;
        let eta_len = poly_len(p.eta_bits);
        let mut in_range = true;
        let mut bounded = |bytes: &[u8]| {
            let (f, ok) = encode::unpack(bytes, p.eta, p.eta, p.eta_bits);
            in_range &= ok;
            f
        };
        let rho = array(take(&mut rest, 32));
        let key = array(take(&mut rest, 32));
        let tr = array(take(&mut rest, 64));
        let s1 = core::array::from_fn(|_| bounded(take(&mut rest, eta_len)));
        let s2 = core::array::from_fn(|_| bounded(take(&mut rest, eta_len)));
        let t0 =
            core::array::from_fn(|_| encode::unpack(take(&mut rest, T0_BYTES), 4095, 4096, D).0);
        Self {
            rho,
            key,
            tr,
            s1,
            s2,
            t0,
            in_range,
        }
    }
}

impl<const K: usize, const L: usize> Drop for SecretKey<K, L> {
    fn drop(&mut self) {
        self.key.zeroize();
        overwrite(&mut self.s1, [[0; N]; L]);
        overwrite(&mut self.s2, [[0; N]; K]);
        overwrite(&mut self.t0, [[0; N]; K]);
    }
}

/// `prefix || suffix(lane)`, one sampler seed for each Keccak state.
fn seeds<const LEN: usize>(prefix: &[u8], suffix: impl Fn(usize) -> [u8; 2]) -> [[u8; LEN]; WAYS] {
    core::array::from_fn(|lane| {
        let mut seed = [0; LEN];
        let (head, tail) = seed.split_at_mut(LEN.saturating_sub(2));
        copy(head, prefix);
        copy(tail, &suffix(lane));
        seed
    })
}

/// Algorithm 32, `ExpandA`: `Â[r][s] = RejNTTPoly(ρ || s || r)`.
fn expand_a<const K: usize, const L: usize>(rho: &[u8]) -> [[Poly; L]; K] {
    let mut a = [[[0; N]; L]; K];
    let mut cells = (0..K).flat_map(|r| (0..L).map(move |s| [byte(s), byte(r)]));
    for polys in a.as_flattened_mut().chunks_mut(WAYS) {
        let cells: [[u8; 2]; WAYS] = core::array::from_fn(|_| cells.next().unwrap_or([0; 2]));
        let seeds = seeds::<34>(rho, |lane| cells.get(lane).copied().unwrap_or([0; 2]));
        poly::rej_ntt_polys(polys, seeds.each_ref().map(<[u8; 34]>::as_slice));
    }
    a
}

/// `f[j] = RejBoundedPoly(ρ' || first + j)`, in Algorithm 33, `ExpandS`.
fn expand_s(rho_prime: &[u8], first: usize, f: &mut [Poly], eta: i32) {
    for (j, f) in (0..f.len()).step_by(WAYS).zip(f.chunks_mut(WAYS)) {
        let start = first.wrapping_add(j);
        let mut seeds = seeds::<66>(rho_prime, |lane| index(start.wrapping_add(lane)));
        poly::rej_bounded_polys(f, seeds.each_ref().map(<[u8; 66]>::as_slice), eta);
        seeds.as_flattened_mut().zeroize();
    }
}

/// Algorithm 34, `ExpandMask`, with its first nonce `kappa`.
fn expand_mask(p: &Params, rho2: &[u8], kappa: u16, y: &mut [Poly]) {
    let len = poly_len(p.gamma1_bits.wrapping_add(1));
    for (j, y) in (0..y.len()).step_by(WAYS).zip(y.chunks_mut(WAYS)) {
        let start = usize::from(kappa).wrapping_add(j);
        let mut seeds = seeds::<66>(rho2, |lane| index(start.wrapping_add(lane)));
        let mut prf = parallel::Sponge::<WAYS, RATE_256>::new();
        prf.update(seeds.each_ref().map(<[u8; 66]>::as_slice));
        let mut bytes = [[0; poly_len(MAX_Z_BITS)]; WAYS];
        prf.finish(SHAKE_SUFFIX).squeeze(
            bytes
                .each_mut()
                .map(|b| b.get_mut(..len).unwrap_or_default()),
        );
        for (y, bytes) in y.iter_mut().zip(&bytes) {
            poly::unpack_mask(y, bytes.get(..len).unwrap_or_default(), p.gamma1_bits);
        }
        seeds.as_flattened_mut().zeroize();
        bytes.as_flattened_mut().zeroize();
    }
}

/// `ExpandMask` over successive signing attempts. Their nonces run on, `L`
/// an attempt (`κ`), so the masks are sampled four nonces at a time across
/// attempts: a group's spares wait for the next. Wiped on drop (best effort).
struct Masks {
    group: [Poly; WAYS],
    /// Unused polynomials, at the end of `group`.
    spare: usize,
    next_nonce: u16,
}

impl Masks {
    const fn new() -> Self {
        Self {
            group: [[0; N]; WAYS],
            spare: 0,
            next_nonce: 0,
        }
    }

    /// The next `y.len()` masks into `y`.
    fn fill(&mut self, p: &Params, rho2: &[u8], y: &mut [Poly]) {
        for y in y {
            if self.spare == 0 {
                expand_mask(p, rho2, self.next_nonce, &mut self.group);
                self.next_nonce = self
                    .next_nonce
                    .wrapping_add(u16::try_from(WAYS).unwrap_or(0));
                self.spare = WAYS;
            }
            if let Some(mask) = self.group.get(WAYS.wrapping_sub(self.spare)) {
                *y = *mask;
            }
            self.spare = self.spare.wrapping_sub(1);
        }
    }
}

impl Drop for Masks {
    fn drop(&mut self) {
        overwrite(&mut self.group, [[0; N]; WAYS]);
    }
}

/// `t = NTT^-1(Â ∘ NTT(s1)) + s2` (Algorithm 6, step 5).
fn compute_t<const K: usize, const L: usize>(
    a: &[[Poly; L]; K],
    s1: &[Poly; L],
    s2: &[Poly; K],
) -> [Poly; K] {
    let mut s1_hat = s1.map(poly::ntt_of);
    let mut t = [[0; N]; K];
    for ((t, row), s2) in t.iter_mut().zip(a).zip(s2) {
        poly::inner_product(t, row, &s1_hat);
        poly::inverse_ntt(t);
        poly::add_assign(t, s2);
    }
    overwrite(&mut s1_hat, [[0; N]; L]);
    t
}

/// `pkEncode(ρ, t1)` (Algorithm 22).
fn encode_pk<const K: usize>(rho: &[u8], t1: &[Poly; K], pk: &mut [u8]) {
    let mut out = Cursor(pk);
    copy(out.take(32), rho);
    for t1 in t1 {
        encode::simple_pack(t1, 10, out.take(T1_BYTES));
    }
}

fn keygen<const K: usize, const L: usize>(
    p: &Params,
    xi: &[u8; SEED_LEN],
    pk: &mut [u8],
    sk: &mut [u8],
) {
    let mut seeds = [0; 128];
    shake256_into(&[xi, &[byte(K), byte(L)]], &mut seeds);
    let (rho, rest) = seeds.split_at_mut(32);
    let (rho_prime, key) = rest.split_at(64);
    // Public: `pk` carries it.
    declassify(rho);
    let rho = &*rho;
    let a = expand_a::<K, L>(rho);
    let (mut s1, mut s2) = ([[0; N]; L], [[0; N]; K]);
    expand_s(rho_prime, 0, &mut s1, p.eta);
    expand_s(rho_prime, L, &mut s2, p.eta);
    let mut t = compute_t(&a, &s1, &s2);
    let t1 = t.map(|f| f.map(|c| poly::power2round(c).0));
    let mut t0 = t.map(|f| f.map(|c| poly::power2round(c).1));
    encode_pk(rho, &t1, pk);
    declassify(pk);

    // Algorithm 24, `skEncode`.
    let mut out = Cursor(sk);
    copy(out.take(32), rho);
    copy(out.take(32), key);
    copy(out.take(64), &public_key_hash(pk));
    let eta_len = poly_len(p.eta_bits);
    for s in s1.iter().chain(&s2) {
        encode::pack(s, p.eta, p.eta_bits, out.take(eta_len));
    }
    for t0 in &t0 {
        encode::pack(t0, 4096, D, out.take(T0_BYTES));
    }

    seeds.zeroize();
    overwrite(&mut s1, [[0; N]; L]);
    overwrite(&mut s2, [[0; N]; K]);
    overwrite(&mut t, [[0; N]; K]);
    overwrite(&mut t0, [[0; N]; K]);
}

#[allow(clippy::many_single_char_names, reason = "FIPS 204's names")]
fn sign<const K: usize, const L: usize>(
    p: &Params,
    sk: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
    sig: &mut [u8],
) -> bool {
    let mut key = SecretKey::<K, L>::decode(p, sk);
    let a = expand_a::<K, L>(&key.rho);
    let mut rho2 = [0; 64];
    shake256_into(&[&key.key, rnd, mu], &mut rho2);
    key.s1.iter_mut().for_each(poly::ntt);
    key.s2.iter_mut().for_each(poly::ntt);
    key.t0.iter_mut().for_each(poly::ntt);

    let gamma1 = 1i32.wrapping_shl(p.gamma1_bits);
    let z_bits = p.gamma1_bits.wrapping_add(1);
    let (mut y, mut y_hat, mut z) = ([[0; N]; L], [[0; N]; L], [[0; N]; L]);
    let (mut w, mut r, mut r0, mut ct0) = ([[0; N]; K], [[0; N]; K], [[0; N]; K], [[0; N]; K]);
    let mut w1 = [[0; N]; K];
    let (mut r1, mut high_sum, mut low) = ([0; N], [0; N], [0; N]);
    let mut h = [[false; N]; K];
    let mut signed = false;
    let mut masks = Masks::new();
    for _ in 0..MAX_ATTEMPTS {
        masks.fill(p, &rho2, &mut y);

        y_hat = y;
        y_hat.iter_mut().for_each(poly::ntt);
        for ((w, w1), row) in w.iter_mut().zip(&mut w1).zip(&a) {
            poly::inner_product(w, row, &y_hat);
            poly::inverse_ntt(w);
            poly::decompose(w, p.gamma2, w1, &mut low);
        }
        let c_tilde = commitment_hash(p, mu, &w1);
        let c_tilde = c_tilde.get(..p.c_tilde_len).unwrap_or_default();
        let c_hat = poly::ntt_of(poly::sample_in_ball(c_tilde, p.tau));

        for ((z, y), s1_hat) in z.iter_mut().zip(&y).zip(&key.s1) {
            poly::pointwise(z, &c_hat, s1_hat);
            poly::inverse_ntt(z);
            poly::add_assign(z, y);
        }
        for ((r, w), s2_hat) in r.iter_mut().zip(&w).zip(&key.s2) {
            poly::pointwise(r, &c_hat, s2_hat);
            poly::inverse_ntt(r);
            poly::rsub_assign(r, w);
        }
        // `h = MakeHint(-ct0, w - cs2 + ct0)`: whether adding `ct0` to `r`
        // changes its high bits.
        for (((h, r0), r), (ct0, t0_hat)) in h
            .iter_mut()
            .zip(&mut r0)
            .zip(&mut r)
            .zip(ct0.iter_mut().zip(&key.t0))
        {
            poly::pointwise(ct0, &c_hat, t0_hat);
            poly::inverse_ntt(ct0);
            poly::decompose(r, p.gamma2, &mut r1, r0);
            poly::add_assign(r, ct0);
            poly::decompose(r, p.gamma2, &mut high_sum, &mut low);
            poly::make_hint(h, &r1, &high_sum);
        }
        let hints = h
            .as_flattened()
            .iter()
            .fold(0u32, |n, &set| n.wrapping_add(u32::from(set)));
        // Every bound in one verdict, so a rejection does not reveal which
        // failed.
        let accepted = poly::all_below(&z, gamma1.wrapping_sub(p.beta), true)
            & poly::all_below(&r0, p.gamma2.wrapping_sub(p.beta), false)
            & poly::all_below(&ct0, p.gamma2, true)
            & u8::from(usize::try_from(hints).is_ok_and(|hints| hints <= p.omega));
        if !Choice::from_bit(accepted).declassify() {
            continue;
        }
        // The signature reveals it.
        declassify(&mut h);

        // Algorithm 26, `sigEncode`.
        let mut out = Cursor(&mut *sig);
        copy(out.take(p.c_tilde_len), c_tilde);
        for z in &z {
            encode::pack(z, gamma1, z_bits, out.take(poly_len(z_bits)));
        }
        if encode::hint_pack(&h, p.omega, out.0) {
            signed = true;
            break;
        }
    }

    rho2.zeroize();
    for secret in [&mut y, &mut y_hat, &mut z] {
        overwrite(secret, [[0; N]; L]);
    }
    for secret in [&mut w, &mut r, &mut r0, &mut ct0] {
        overwrite(secret, [[0; N]; K]);
    }
    for secret in [&mut r1, &mut high_sum, &mut low] {
        overwrite(secret, [0; N]);
    }
    signed
}

#[allow(clippy::many_single_char_names, reason = "FIPS 204's names")]
fn verify<const K: usize, const L: usize>(
    p: &Params,
    pk: &[u8],
    mu: &[u8; 64],
    sig: &[u8],
) -> bool {
    // Algorithms 23 and 27, `pkDecode` and `sigDecode`.
    let mut pk_rest = pk;
    let rho = take(&mut pk_rest, 32);
    let mut t1: [Poly; K] =
        core::array::from_fn(|_| encode::simple_unpack(take(&mut pk_rest, T1_BYTES), 10));
    let gamma1 = 1i32.wrapping_shl(p.gamma1_bits);
    let z_bits = p.gamma1_bits.wrapping_add(1);
    let mut rest = sig;
    let c_tilde = take(&mut rest, p.c_tilde_len);
    let mut z_hat = [[0; N]; L];
    for z in &mut z_hat {
        poly::unpack_mask(z, take(&mut rest, poly_len(z_bits)), p.gamma1_bits);
    }
    let Some(h) = encode::hint_unpack::<K>(rest, p.omega) else {
        return false;
    };
    if poly::all_below(&z_hat, gamma1.wrapping_sub(p.beta), true) == 0 {
        return false;
    }

    let a = expand_a::<K, L>(rho);
    let c_hat = poly::ntt_of(poly::sample_in_ball(c_tilde, p.tau));
    z_hat.iter_mut().for_each(poly::ntt);
    let mut w1 = [[0; N]; K];
    let (mut w, mut ct1) = ([0; N], [0; N]);
    for (((w1, row), t1), h) in w1.iter_mut().zip(&a).zip(&mut t1).zip(&h) {
        for c in t1.iter_mut() {
            *c = c.wrapping_shl(D);
        }
        poly::ntt(t1);
        poly::pointwise(&mut ct1, &c_hat, t1);
        poly::inner_product(&mut w, row, &z_hat);
        poly::sub_products(&mut w, &ct1);
        poly::inverse_ntt(&mut w);
        poly::use_hint(w1, h, &w, p.gamma2);
    }
    commitment_hash(p, mu, &w1).get(..p.c_tilde_len) == Some(c_tilde)
}

fn public_key<const K: usize, const L: usize>(p: &Params, sk: &[u8], pk: &mut [u8]) -> bool {
    let key = SecretKey::<K, L>::decode(p, sk);
    let a = expand_a::<K, L>(&key.rho);
    let mut t = compute_t(&a, &key.s1, &key.s2);
    let t1 = t.map(|f| f.map(|c| poly::power2round(c).0));
    let t0_diff = t
        .iter()
        .flatten()
        .zip(key.t0.iter().flatten())
        .fold(0, |acc, (&t, &t0)| {
            acc | (poly::caddq(poly::power2round(t).1) ^ t0)
        });
    overwrite(&mut t, [[0; N]; K]);
    encode_pk(&key.rho, &t1, pk);
    // Each verdict passes a barrier, or LLVM skips the others once one fails.
    let consistent = Choice::from_bit(u8::from(key.in_range)).bit()
        & Choice::is_zero(u64::from(t0_diff.cast_unsigned())).bit()
        & bytes_equal(&public_key_hash(pk), &key.tr).bit();
    Choice::from_bit(consistent).declassify()
}

/// `H(μ || w1Encode(w1), λ/4)` (Algorithm 28), in a 64-byte buffer.
fn commitment_hash<const K: usize>(p: &Params, mu: &[u8; 64], w1: &[Poly; K]) -> [u8; 64] {
    let mut sponge = Sponge::<RATE_256>::new();
    sponge.update(mu);
    let mut bytes = [0; poly_len(MAX_W1_BITS)];
    let bytes = bytes.get_mut(..poly_len(p.w1_bits)).unwrap_or_default();
    for w1 in w1 {
        encode::simple_pack(w1, p.w1_bits, bytes);
        sponge.update(bytes);
    }
    let mut out = [0; 64];
    sponge.finish(SHAKE_SUFFIX).squeeze(&mut out);
    out
}

/// `pkEncode` (Algorithm 22): `ρ`, then `t1`.
const fn pk_len<const K: usize, const L: usize>(_: &Params) -> usize {
    K.wrapping_mul(T1_BYTES).wrapping_add(32)
}

/// `skEncode` (Algorithm 24): `ρ`, `K`, `tr`, then `s1`, `s2` and `t0`.
const fn sk_len<const K: usize, const L: usize>(p: &Params) -> usize {
    let s = K.wrapping_add(L).wrapping_mul(poly_len(p.eta_bits));
    s.wrapping_add(K.wrapping_mul(T0_BYTES)).wrapping_add(128)
}

/// `sigEncode` (Algorithm 26): `c̃`, `z` at `bitlen(γ1 - 1) + 1` bits, then
/// the hint's `ω + K` bytes.
const fn sig_len<const K: usize, const L: usize>(p: &Params) -> usize {
    let z = L.wrapping_mul(poly_len(p.gamma1_bits.wrapping_add(1)));
    p.c_tilde_len
        .wrapping_add(z)
        .wrapping_add(p.omega)
        .wrapping_add(K)
}

/// [`ParameterSet::fits`] for one set's parameters.
const fn params_fit<const K: usize, const L: usize>(p: &Params) -> bool {
    p.gamma1_bits < MAX_Z_BITS && p.w1_bits <= MAX_W1_BITS
}

/// The next `n` bytes of `rest` (fewer if it runs out).
fn take<'a>(rest: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = rest.split_at(n.min(rest.len()));
    *rest = tail;
    head
}

/// Consecutive fields of an output buffer.
struct Cursor<'a>(&'a mut [u8]);

impl<'a> Cursor<'a> {
    /// The next `n` bytes (fewer if the buffer runs out).
    fn take(&mut self, n: usize) -> &'a mut [u8] {
        let all = core::mem::take(&mut self.0);
        let (head, tail) = all.split_at_mut(n.min(all.len()));
        self.0 = tail;
        head
    }
}

fn array<const M: usize>(src: &[u8]) -> [u8; M] {
    let mut out = [0; M];
    copy(&mut out, src);
    out
}

/// `IntegerToBytes(i, 2)`.
fn index(i: usize) -> [u8; 2] {
    u16::try_from(i).unwrap_or(0).to_le_bytes()
}

/// `i`, which is below 256, as a byte.
fn byte(i: usize) -> u8 {
    u8::try_from(i).unwrap_or(0)
}
