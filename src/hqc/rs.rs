//! The Reed-Solomon code over `GF(2^8)` (`x^8 + x^4 + x^3 + x + 1`,
//! `alpha = 3`): systematic encoding, and the reference's constant-time
//! decoder, which corrects message positions only.

use super::{MAX_K, MAX_N1, MAX_T, Params};
use crate::platform::array::copy;
use crate::platform::ct::Choice;

/// `alpha^i`, for `i <= 255`: public points only. Each power is the last
/// times `x + 1`.
const EXP: [u8; 256] = {
    let mut t = [0; 256];
    let mut rest: &mut [u8] = &mut t;
    let mut power: u8 = 1;
    while let [p, tail @ ..] = rest {
        *p = power;
        let reduce = if power & 0x80 == 0 { 0 } else { 0x1b };
        power ^= power.wrapping_shl(1) ^ reduce;
        rest = tail;
    }
    t
};

/// `alpha^e`, for `e < 2^16`. `256 = 1 mod 255`, so summing base-256
/// digits keeps the exponent; twice brings it to at most 255.
fn exp(e: usize) -> u8 {
    let digit_sum = |x: usize| (x & 0xff).wrapping_add(x >> 8);
    EXP.get(digit_sum(digit_sum(e)))
        .copied()
        .unwrap_or_default()
}

/// `a x` in `GF(2^8)`, `x^8 = x^4 + x^3 + x + 1`.
const fn xtime(a: u8) -> u8 {
    a.wrapping_shl(1) ^ (0x1b & (a >> 7).wrapping_neg())
}

/// `c x^i` in byte `i`. A product with `c` is the sum of the bytes that
/// [`spread`] of the other factor selects, so sums of products take one
/// [`fold`] at the end.
fn multiples(c: u8) -> u64 {
    let mut bytes = [0; 8];
    let mut m = c;
    for b in &mut bytes {
        *b = m;
        m = xtime(m);
    }
    u64::from_le_bytes(bytes)
}

/// All ones in byte `i` where bit `i` of `b` is set.
fn spread(b: u8) -> u64 {
    // Byte `i` of the product's copies of `b` holds bit `7 - i` at its top.
    let copies = u64::from(b.reverse_bits()).wrapping_mul(0x8040_2010_0804_0201);
    ((copies & 0x8080_8080_8080_8080) >> 7).wrapping_mul(0xff)
}

/// The sum of `x`'s bytes.
const fn fold(x: u64) -> u8 {
    let x = x ^ (x >> 32);
    let x = x ^ (x >> 16);
    let [low, high, ..] = x.to_le_bytes();
    low ^ high
}

/// The product in `GF(2^8)`, without branches or tables.
fn mul(a: u8, b: u8) -> u8 {
    fold(multiples(a) & spread(b))
}

/// `a^254`: `1 / a`, and 0 for 0.
fn inverse(a: u8) -> u8 {
    let a2 = mul(a, a);
    let a3 = mul(a2, a);
    let a4 = mul(a2, a2);
    let a7 = mul(a4, a3);
    let a11 = mul(a4, a7);
    let a15 = mul(a11, a4);
    let a30 = mul(a15, a15);
    let a60 = mul(a30, a30);
    let a120 = mul(a60, a60);
    let a127 = mul(a120, a7);
    mul(a127, a127)
}

/// The codeword of `msg` (`k` bytes): parity in its first `2t` bytes, then
/// `msg`.
pub(super) fn encode(p: &Params, msg: &[u8]) -> [u8; MAX_N1] {
    let mut cdw = [0; MAX_N1];
    let Some((parity, rest)) = cdw.split_at_mut_checked(p.t() << 1) else {
        return cdw;
    };
    for &byte in msg.iter().rev() {
        let gate = byte ^ parity.last().copied().unwrap_or_default();
        let mut carry = 0;
        for (c, &g) in parity.iter_mut().zip(p.generator) {
            let shifted = *c;
            *c = carry ^ mul(gate, g);
            carry = shifted;
        }
    }
    copy(rest, msg);
    cdw
}

/// The message of `cdw` (`n1` bytes), up to `t` errors corrected.
pub(super) fn decode(p: &Params, cdw: &[u8]) -> [u8; MAX_K] {
    let t = p.t();
    let mut message = [0; MAX_K];
    let cdw = cdw.get(..p.n1).unwrap_or_default();
    let mut syndromes = [0; 2 * MAX_T];
    let mut sigma = [0; MAX_T + 1];
    let (Some(syndromes), Some(sigma), Some(received)) = (
        syndromes.get_mut(..t << 1),
        sigma.get_mut(..=t),
        cdw.get(t << 1..),
    ) else {
        return message;
    };
    compute_syndromes(cdw, syndromes);
    berlekamp(syndromes, sigma);

    // Forney's numerator `z` and denominator, `sigma`'s odd terms.
    let mut z = [0; MAX_T + 1];
    let mut odd = [0; MAX_T + 1];
    let (Some(z), Some(odd)) = (z.get_mut(..=t), odd.get_mut(..=t)) else {
        return message;
    };
    for (i, out) in z.iter_mut().enumerate() {
        let Some(i) = i.checked_sub(1) else {
            *out = 1;
            continue;
        };
        let earlier = syndromes.get(..i).unwrap_or_default();
        let mut acc = syndromes.get(i).copied().unwrap_or_default();
        acc ^= sigma.get(i.wrapping_add(1)).copied().unwrap_or_default();
        for (&s, &e) in sigma.iter().skip(1).zip(earlier.iter().rev()) {
            acc ^= mul(s, e);
        }
        *out = acc;
    }
    for (o, &s) in odd.iter_mut().zip(sigma.iter()).skip(1).step_by(2) {
        *o = s;
    }

    // Message position `i` is codeword position `2t + i`, at `alpha^-(2t + i)`,
    // a public point: each evaluation is a sum of products by its powers.
    let mut terms = [[0; 3]; MAX_T + 1];
    for (((term, &s), &o), &z) in terms.iter_mut().zip(&*sigma).zip(&*odd).zip(&*z) {
        *term = [multiples(s), multiples(o), multiples(z)];
    }
    let terms = terms.get(..=t).unwrap_or_default();
    for ((out, &c), position) in message.iter_mut().zip(received).zip(t << 1..255).take(p.k) {
        let point = 255usize.wrapping_sub(position);
        let mut sums = [0; 3];
        for (m, term) in (0..=t).zip(terms) {
            let power = spread(exp(point.wrapping_mul(m)));
            for (sum, &t) in sums.iter_mut().zip(term) {
                *sum ^= t & power;
            }
        }
        let [locator, denominator, numerator] = sums.map(fold);
        let located = Choice::is_zero(u64::from(locator));
        let nonzero = !Choice::is_zero(u64::from(denominator)).mask();
        let error = mul(numerator, inverse(denominator));
        *out = c ^ (error & located.mask() & nonzero);
    }
    message
}

/// `S_i = cdw(alpha^(i + 1))`, sums of products by public powers.
fn compute_syndromes(cdw: &[u8], syndromes: &mut [u8]) {
    let mut sums = [0; 2 * MAX_T];
    let sums = sums.get_mut(..syndromes.len()).unwrap_or_default();
    for (j, &c) in (0..255usize).zip(cdw) {
        let c = multiples(c);
        for (i, sum) in (1..=255usize).zip(sums.iter_mut()) {
            *sum ^= c & spread(exp(i.wrapping_mul(j)));
        }
    }
    for (s, &sum) in syndromes.iter_mut().zip(&*sums) {
        *s = fold(sum);
    }
}

/// The error locator `sigma` (`t + 1` coefficients) of `syndromes`: the
/// reference's Berlekamp, with masks for its branches.
fn berlekamp(syndromes: &[u8], sigma: &mut [u8]) {
    let t = sigma.len().wrapping_sub(1);
    let mut x_sigma_rho = [0; MAX_T + 1];
    let Some(x_sigma_rho) = x_sigma_rho.get_mut(..sigma.len()) else {
        return;
    };
    if let (Some(s), Some(x)) = (sigma.first_mut(), x_sigma_rho.get_mut(1)) {
        (*s, *x) = (1, 1);
    }
    let (mut deg_sigma, mut deg_sigma_rho, mut rho) = (0u16, 0u16, u16::MAX);
    let mut d_rho = 1;
    let mut d_mu = syndromes.first().copied().unwrap_or_default();
    for (mu, next) in (0..=u16::MAX).zip(1..=syndromes.len()) {
        let d_nonzero = (u16::from(d_mu).wrapping_neg() >> 15).wrapping_neg();
        let mut sigma_mu = [0; MAX_T + 1];
        copy(&mut sigma_mu, sigma);
        let deg_sigma_mu = deg_sigma;
        let terms = next.min(t);

        let ratio = mul(d_mu, inverse(d_rho));
        for (s, &x) in sigma.iter_mut().zip(x_sigma_rho.iter()).skip(1).take(terms) {
            *s ^= mul(ratio, x);
        }

        let deg_x_sigma_rho = mu.wrapping_sub(rho).wrapping_add(deg_sigma_rho);
        let grows = (deg_sigma_mu.wrapping_sub(deg_x_sigma_rho) >> 15).wrapping_neg();
        let [promote, _] = (d_nonzero & grows).to_le_bytes();
        let promote = Choice::from_bit(promote & 1);
        let (wide, byte) = (u16::from(promote.bit()).wrapping_neg(), promote.mask());
        deg_sigma ^= wide & (deg_x_sigma_rho ^ deg_sigma);
        // X times the promoted `sigma_mu` or the old `x_sigma_rho`.
        let mut shifted = [0; MAX_T + 1];
        for (out, (&a, &b)) in shifted
            .iter_mut()
            .skip(1)
            .zip(sigma_mu.iter().zip(x_sigma_rho.iter()))
        {
            *out = (byte & a) | (!byte & b);
        }
        copy(x_sigma_rho, &shifted);
        deg_sigma_rho ^= wide & (deg_sigma_mu ^ deg_sigma_rho);
        rho ^= wide & (mu ^ rho);
        d_rho ^= byte & (d_mu ^ d_rho);

        if let (Some(&s), Some(earlier)) = (syndromes.get(next), syndromes.get(..next)) {
            d_mu = s;
            for (&sig, &e) in sigma.iter().skip(1).take(terms).zip(earlier.iter().rev()) {
                d_mu ^= mul(sig, e);
            }
        }
    }
}
