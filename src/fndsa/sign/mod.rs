//! FN-DSA signing, from the reference's `fn-dsa-sign` (`small_context`,
//! portable paths): the basis `[[g, -f], [G, -F]]` is recomputed per
//! attempt, binary64 is emulated ([`flr`]), and fast Fourier sampling
//! draws a lattice point close to `(c, 0)`.

mod fft;
mod flr;
mod gm;
mod sampler;

use super::{MAX_N, NONCE_LEN, Prng, codec, hash_to_point, move_within};
use crate::platform::array::copy;
use crate::platform::ct::{self, Choice};
use flr::Flr;
use sampler::Sampler;

/// `1 / q`.
const INV_Q: Flr = Flr::constant(6_004_310_871_091_074, -66);

/// `floor(beta^2)` at `logn` 9 and 10.
const fn sq_beta(logn: u32) -> u32 {
    if logn == 10 { 70_265_242 } else { 34_034_726 }
}

/// The basis `[[g, -f], [G, -F]]` in FFT form, at `b[..4n]` as
/// `b00, b01, b10, b11`.
fn basis(logn: u32, f: &[i8], g: &[i8], big_f: &[i8], big_g: &[i8], b: &mut [Flr]) {
    let n = 1usize.wrapping_shl(logn);
    let (b00, rest) = b.split_at_mut(n.min(b.len()));
    let (b01, rest) = rest.split_at_mut(n.min(rest.len()));
    let (b10, rest) = rest.split_at_mut(n.min(rest.len()));
    let b11 = rest.get_mut(..n).unwrap_or_default();
    fft::set_small(b01, f);
    fft::set_small(b00, g);
    fft::set_small(b11, big_f);
    fft::set_small(b10, big_g);
    for b in [&mut *b01, &mut *b00, &mut *b11, &mut *b10] {
        fft::fft(logn, b);
    }
    fft::neg(b01);
    fft::neg(b11);
}

/// Signs `mu` into `sig` (`0x30 + logn || nonce || comp(s2)`), from the
/// 40-byte `seed` (`SHAKE256(H(sk) || mu || rnd)`), retrying up to 27
/// times (each fails with probability about 1/800 or less). `false` if
/// every attempt failed, which a valid key does with probability below
/// `2^-256`.
#[expect(clippy::too_many_arguments, reason = "the key's four polynomials")]
#[expect(
    clippy::large_stack_arrays,
    reason = "9n binary64 scratch, under the FN_DSA stack depth"
)]
pub(super) fn sign(
    logn: u32,
    seed: &[u8; NONCE_LEN],
    f: &[i8],
    g: &[i8],
    big_f: &[i8],
    big_g: &[i8],
    mu: &[u8; 64],
    sig: &mut [u8],
) -> bool {
    let n = 1usize.wrapping_shl(logn);
    let mut tmp_flr = [Flr::ZERO; 9 * MAX_N];
    let mut hm = [0u16; MAX_N];
    let mut s2 = [0i16; MAX_N];
    let tmp = tmp_flr.get_mut(..n.wrapping_mul(9)).unwrap_or_default();
    let hm = hm.get_mut(..n).unwrap_or_default();
    let s2 = s2.get_mut(..n).unwrap_or_default();
    let Some((head, body)) = sig.split_first_mut() else {
        return false;
    };
    let (sig_nonce, sig_s2) = body.split_at_mut(NONCE_LEN.min(body.len()));

    for counter in 0..27u8 {
        let mut samp = Sampler::new(Prng::new(&[seed, &[counter]]), logn);
        let mut nonce = [0; NONCE_LEN];
        samp.bytes(&mut nonce);
        // Published with the signature, or discarded with the attempt.
        ct::declassify(&mut nonce);
        hash_to_point(&nonce, mu, hm);

        basis(logn, f, g, big_f, big_g, tmp);
        gram(logn, tmp);
        target(logn, hm, tmp);
        move_within(tmp, n.wrapping_mul(5), n.wrapping_mul(2), n.wrapping_mul(3));
        {
            let (g00, rest) = tmp.split_at_mut(n.min(tmp.len()));
            let (g01, rest) = rest.split_at_mut(n.min(rest.len()));
            let (g11, rest) = rest.split_at_mut(n.min(rest.len()));
            let (t0, rest) = rest.split_at_mut(n.min(rest.len()));
            let (t1, rest) = rest.split_at_mut(n.min(rest.len()));
            samp.ffsamp(t0, t1, g00, g01, g11, rest);
        }

        lattice_point(logn, f, g, big_f, big_g, tmp);
        let point = tmp
            .get(n.wrapping_mul(4)..n.wrapping_mul(6))
            .unwrap_or_default();
        let (t0, t1) = point.split_at(n.min(point.len()));
        let sqn = squared_norm(hm, t0, t1, s2);
        // Rejecting a long candidate reveals only that it was discarded.
        let long = u64::from(sq_beta(logn)).wrapping_sub(u64::from(sqn)) >> 63;
        let short = Choice::is_zero(long);
        if !short.declassify() {
            continue;
        }
        // s2 goes into the signature; a too-long encoding discards it.
        ct::declassify(s2);
        if codec::comp_encode(s2, sig_s2) {
            *head = 0x30u8.wrapping_add(u8::try_from(logn).unwrap_or(0));
            copy(sig_nonce, &nonce);
            return true;
        }
    }
    false
}

/// The Gram matrix `B adj(B)` as `g00, g01, g11` at `0, n, 2n`, from the
/// basis at `tmp[..4n]`; `b11, b01` move to `3n, 4n`.
fn gram(logn: u32, tmp: &mut [Flr]) {
    let n = 1usize.wrapping_shl(logn);
    let (b00, rest) = tmp.split_at_mut(n.min(tmp.len()));
    let (b01, rest) = rest.split_at_mut(n.min(rest.len()));
    let (b10, rest) = rest.split_at_mut(n.min(rest.len()));
    let (b11, rest) = rest.split_at_mut(n.min(rest.len()));
    let (t0, rest) = rest.split_at_mut(n.min(rest.len()));
    let t1 = rest.get_mut(..n).unwrap_or_default();
    copy(t0, b01);
    fft::mulownadj_fft(logn, t0);
    copy(t1, b00);
    fft::muladj_fft(logn, t1, b10);
    fft::mulownadj_fft(logn, b00);
    fft::add(b00, t0);
    copy(t0, b01);
    fft::muladj_fft(logn, b01, b11);
    fft::add(b01, t1);
    fft::mulownadj_fft(logn, b10);
    copy(t1, b11);
    fft::mulownadj_fft(logn, t1);
    fft::add(b10, t1);
}

/// The target `(c, 0) B^-1` in FFT form: `t0 = c b11 / q` and
/// `t1 = -c b01 / q`, at `5n` and `6n`.
fn target(logn: u32, hm: &[u16], tmp: &mut [Flr]) {
    let n = 1usize.wrapping_shl(logn);
    let rest = tmp.get_mut(n.wrapping_mul(3)..).unwrap_or_default();
    let (b11, rest) = rest.split_at_mut(n.min(rest.len()));
    let (b01, rest) = rest.split_at_mut(n.min(rest.len()));
    let (t0, rest) = rest.split_at_mut(n.min(rest.len()));
    let t1 = rest.get_mut(..n).unwrap_or_default();
    for (t, &c) in t0.iter_mut().zip(hm) {
        *t = Flr::from_i32(i32::from(c));
    }
    fft::fft(logn, t0);
    copy(t1, t0);
    fft::mul_fft(logn, t1, b01);
    fft::mulconst(t1, INV_Q.fneg());
    fft::mul_fft(logn, t0, b11);
    fft::mulconst(t0, INV_Q);
}

/// The lattice point `(t0, t1) B`, from the sample at `3n` and `4n`, back
/// from FFT form at `4n` and `5n`.
fn lattice_point(logn: u32, f: &[i8], g: &[i8], big_f: &[i8], big_g: &[i8], tmp: &mut [Flr]) {
    let n = 1usize.wrapping_shl(logn);
    move_within(tmp, n.wrapping_mul(3), n.wrapping_mul(2), n.wrapping_mul(4));
    basis(logn, f, g, big_f, big_g, tmp);
    let (b00, rest) = tmp.split_at_mut(n.min(tmp.len()));
    let (b01, rest) = rest.split_at_mut(n.min(rest.len()));
    let (b10, rest) = rest.split_at_mut(n.min(rest.len()));
    let (b11, rest) = rest.split_at_mut(n.min(rest.len()));
    let (t0, rest) = rest.split_at_mut(n.min(rest.len()));
    let (t1, rest) = rest.split_at_mut(n.min(rest.len()));
    let (tx, rest) = rest.split_at_mut(n.min(rest.len()));
    let ty = rest.get_mut(..n).unwrap_or_default();
    copy(tx, t0);
    copy(ty, t1);
    fft::mul_fft(logn, tx, b00);
    fft::mul_fft(logn, ty, b10);
    fft::add(tx, ty);
    copy(ty, t0);
    fft::mul_fft(logn, ty, b01);
    copy(t0, tx);
    fft::mul_fft(logn, t1, b11);
    fft::add(t1, ty);
    fft::ifft(logn, t0);
    fft::ifft(logn, t1);
}

/// `||(c - t0, -t1)||^2`, saturated to `u32::MAX` on overflow or when an
/// s1 coefficient leaves `B_INF`; s2 = -t1 goes to `s2`. Each coefficient
/// is coerced to i16 as the reference does.
fn squared_norm(hm: &[u16], t0: &[Flr], t1: &[Flr], s2: &mut [i16]) -> u32 {
    let b_inf = codec::B_INF.cast_signed();
    let (mut sqn, mut ng) = (0u32, 0u32);
    for (&c, t) in hm.iter().zip(t0) {
        let z = i32::from(c).wrapping_sub(i32_of(t.rint()));
        let z = i32::from(i16_of(z));
        sqn = sqn.wrapping_add(z.wrapping_mul(z).cast_unsigned());
        ng |= sqn;
        ng |= b_inf.wrapping_sub(z).cast_unsigned() | b_inf.wrapping_add(z).cast_unsigned();
    }
    for (s, t) in s2.iter_mut().zip(t1) {
        let sz = i16_of(i32_of(t.rint()).wrapping_neg());
        let z = i32::from(sz);
        sqn = sqn.wrapping_add(z.wrapping_mul(z).cast_unsigned());
        ng |= sqn;
        *s = sz;
    }
    sqn |= (ng.cast_signed() >> 31).cast_unsigned();
    sqn
}

const fn i32_of(x: i64) -> i32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

const fn i16_of(x: i32) -> i16 {
    let [b0, b1, ..] = x.to_le_bytes();
    i16::from_le_bytes([b0, b1])
}
