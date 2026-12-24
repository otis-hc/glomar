//! FN-DSA key generation, ported from the reference's `fn-dsa-kgen`
//! (portable path) step for step, so that its KATs pin it: (f, g) from a
//! discrete Gaussian, then F and G by solving the NTRU equation.
//!
//! Rejected candidates (f not invertible, (f, g) too long, no solution)
//! are drawn again; each verdict is computed in constant time and only
//! the verdict is declassified, as the draws it rejects are discarded.

mod fxp;
mod gm_tab;
mod mp31;
mod ntru;
mod poly;
mod primes;
#[cfg(test)]
mod tests;
mod zint31;

use super::{MAX_N, Prng, mq};
use crate::platform::ct::Choice;
use fxp::Fxr;

pub(super) fn rd(a: &[u32], i: usize) -> u32 {
    a.get(i).copied().unwrap_or(0)
}

pub(super) fn wr(a: &mut [u32], i: usize, v: u32) {
    if let Some(x) = a.get_mut(i) {
        *x = v;
    }
}

pub(super) const fn lo32(x: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

pub(super) const fn hi32(x: u64) -> u32 {
    lo32(x >> 32)
}

/// The reference's cumulative tables for f and g's coefficients at
/// `n = 512` and `n = 1024`, scaled to `2^15`.
const KGDIST_512: [u16; 17] = [
    29_543, 23_286, 17_574, 12_669, 8_706, 5_692, 3_535, 2_083, 1_164, 615, 308, 146, 65, 28, 11,
    4, 1,
];
const KGDIST_1024: [u16; 12] = [
    28_207, 19_623, 12_472, 7_198, 3_753, 1_761, 742, 280, 94, 28, 8, 2,
];

/// Whether a candidate passed: `bad` is zero. The one declassification
/// of key generation, for verdicts on draws that are discarded if bad.
fn passed(bad: u32) -> bool {
    Choice::is_zero(u64::from(bad)).declassify()
}

/// One coefficient: `#{j | v < tab[j]}` for a 15-bit `v`, signed by one
/// more random bit.
fn sample_coefficient(tab: &[u16], rng: &mut Prng) -> u32 {
    let u = u32::from(rng.next_u16());
    let v = u >> 1;
    let a = tab.iter().fold(0u32, |a, &t| {
        a.wrapping_sub(v.wrapping_sub(u32::from(t)) & 0xffff_0000)
    });
    let a = a.wrapping_sub((a << 1) & (u & 1).wrapping_neg());
    (a.cast_signed() >> 16).cast_unsigned()
}

/// f (or g) with odd parity: the last coefficient is drawn again until
/// the sum is odd.
fn sample_f(logn: u32, rng: &mut Prng, f: &mut [i8]) {
    let tab: &[u16] = if logn == 10 {
        &KGDIST_1024
    } else {
        &KGDIST_512
    };
    let Some((last, body)) = f.split_last_mut() else {
        return;
    };
    let mut parity = 0u32;
    for x in body {
        let a = sample_coefficient(tab, rng);
        parity ^= a;
        let [b, ..] = a.to_le_bytes();
        *x = b.cast_signed();
    }
    loop {
        let a = sample_coefficient(tab, rng);
        if passed(!(parity ^ a) & 1) {
            let [b, ..] = a.to_le_bytes();
            *last = b.cast_signed();
            return;
        }
    }
}

/// f, g, F and G (each `2^logn` long, `logn` 9 or 10) from a 32-byte seed,
/// as the reference's `keygen_from_seed`.
#[expect(
    clippy::large_stack_arrays,
    reason = "the reference's keygen scratch, under the FN_DSA stack depth"
)]
pub(super) fn generate(
    logn: u32,
    seed: &[u8],
    f: &mut [i8],
    g: &mut [i8],
    big_f: &mut [i8],
    big_g: &mut [i8],
) {
    let n = 1usize.wrapping_shl(logn);
    let mut tmp_u16 = [0u16; MAX_N];
    let mut tmp_u32 = [0u32; 5 * MAX_N];
    let mut tmp_fxr = [Fxr::ZERO; (5 * MAX_N) >> 1];
    let tmp_u16 = tmp_u16.get_mut(..n).unwrap_or_default();
    let tmp_u32 = tmp_u32.get_mut(..n.wrapping_mul(5)).unwrap_or_default();
    let tmp_fxr = tmp_fxr
        .get_mut(..n.wrapping_mul(5) >> 1)
        .unwrap_or_default();

    let mut rng = Prng::new(&[seed]);
    loop {
        sample_f(logn, &mut rng, f);
        if !passed(mq::small_not_invertible(logn, f, tmp_u16)) {
            continue;
        }
        sample_f(logn, &mut rng, g);
        // ||(g, -f)||^2 < (1.17 sqrt(q))^2 = 16822.41.
        let sn = f.iter().chain(&*g).fold(0u32, |sn, &x| {
            let x = i32::from(x);
            sn.wrapping_add(x.wrapping_mul(x).cast_unsigned())
        });
        if !passed(mp31::tbmask(16_822u32.wrapping_sub(sn))) {
            continue;
        }
        if !passed(ntru::ortho_norm_too_large(logn, f, g, tmp_fxr)) {
            continue;
        }
        if passed(ntru::solve(logn, f, g, big_f, big_g, tmp_u32, tmp_fxr)) {
            return;
        }
    }
}
