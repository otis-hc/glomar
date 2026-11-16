//! The Reed-Solomon code over `GF(2^8)` (`x^8 + x^4 + x^3 + x + 1`,
//! `alpha = 3`): systematic encoding, and the reference's constant-time
//! decoder, which corrects message positions only.

use super::{MAX_K, MAX_N1, MAX_T, Params};
use crate::platform::array::copy;
use crate::platform::ct::{Choice, opaque};

const ALPHA: u8 = 3;

/// The product in `GF(2^8)`, without branches or tables.
fn mul(a: u8, b: u8) -> u8 {
    let (a, b) = (u64::from(a), u64::from(b));
    // Each mask hidden: AVX-512 LLVM otherwise vectorises the loop with
    // `VPEXPANDD`, which isn't in Intel's DOIT table.
    let mut product = 0;
    for i in 0..8 {
        product ^= a.wrapping_shl(i) & opaque(b.wrapping_shr(i) & 1).wrapping_neg();
    }
    // `x^8 = x^4 + x^3 + x + 1`, folded twice: degree 14, then 10, then 6.
    for _ in 0..2 {
        let high = product >> 8;
        product = (product & 0xff) ^ high ^ (high << 1) ^ (high << 3) ^ (high << 4);
    }
    let [low, ..] = product.to_le_bytes();
    low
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

/// `poly(x)`.
fn eval(poly: &[u8], x: u8) -> u8 {
    let (mut out, mut power) = (0, 1);
    for &c in poly {
        out ^= mul(c, power);
        power = mul(power, x);
    }
    out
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

    // Message position `i` is codeword position `2t + i`, at `alpha^-(2t + i)`.
    let alpha_inverse = inverse(ALPHA);
    let mut point = inverse((0..t << 1).fold(1, |acc, _| mul(acc, ALPHA)));
    for (out, &c) in message.iter_mut().zip(received).take(p.k) {
        let located = Choice::is_zero(u64::from(eval(sigma, point)));
        let denominator = eval(odd, point);
        let nonzero = !Choice::is_zero(u64::from(denominator)).mask();
        let error = mul(eval(z, point), inverse(denominator));
        *out = c ^ (error & located.mask() & nonzero);
        point = mul(point, alpha_inverse);
    }
    message
}

/// `S_i = cdw(alpha^(i + 1))`.
fn compute_syndromes(cdw: &[u8], syndromes: &mut [u8]) {
    let mut root = 1;
    for s in syndromes {
        root = mul(root, ALPHA);
        *s = eval(cdw, root);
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
