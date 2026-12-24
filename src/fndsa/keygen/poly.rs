//! Polynomials modulo `X^n + 1` whose coefficients are big integers
//! ([`zint31`](super::zint31) words, coefficient `i`'s word `j` at
//! `i + (j << logn)`).

use super::fxp::Fxr;
use super::mp31::{self, add, half, mmul, norm, prime, set, set_u, sub, tbmask};
use super::zint31::{add_scaled_mul_small, bitlength, rebuild_crt, sub_scaled};
use super::{lo32, rd};

/// The largest bit length of `x`'s coefficients, `xlen` words each.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn max_bitlength(logn: u32, x: &[u32], xlen: usize) -> u32 {
    let n = 1usize.wrapping_shl(logn);
    let (mut t, mut tk) = (0u32, 0u32);
    for i in 0..n {
        let m = (rd(x, i.wrapping_add(xlen.wrapping_sub(1).wrapping_shl(logn))) >> 30)
            .wrapping_neg()
            & 0x7fff_ffff;
        let (mut c, mut ck) = (0u32, 0u32);
        for (j, jw) in (0..xlen).zip(0..u32::MAX) {
            let w = rd(x, i.wrapping_add(j.wrapping_shl(logn))) ^ m;
            let nz = (w.wrapping_sub(1) >> 31).wrapping_sub(1);
            c ^= nz & (c ^ w);
            ck ^= nz & (ck ^ jw);
        }
        let nz1 = tk.wrapping_sub(ck);
        let nz2 = (tk ^ ck).wrapping_sub(1) & t.wrapping_sub(c);
        let nz = tbmask(nz1 | nz2);
        t ^= nz & (t ^ c);
        tk ^= nz & (tk ^ ck);
    }
    tk.wrapping_mul(31).wrapping_add(bitlength(t))
}

/// `(x / 31, x % 31)` for `x <= 63_487`, without a division.
pub(super) const fn divrem31(x: u32) -> (u32, u32) {
    let q = x.wrapping_mul(67_651) >> 21;
    (q, x.wrapping_sub(q.wrapping_mul(31)))
}

/// `d = f / 2^sc` in fixed point, for `|f| < 2^(30 + sc)`; constant time in
/// `sc` too.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn big_to_fixed(logn: u32, f: &[u32], flen: usize, sc: u32, d: &mut [Fxr]) {
    let n = 1usize.wrapping_shl(logn);
    let d = d.get_mut(..n).unwrap_or_default();
    if flen == 0 {
        d.fill(Fxr::ZERO);
        return;
    }
    // sc = 31 sch + scl with scl in 1..=31; sc = 0 wraps sch, harmlessly.
    let (sch, scl) = divrem31(sc);
    let t = scl.wrapping_sub(1) >> 5;
    let sch = sch.wrapping_sub(t & 1);
    let scl = scl | (t & 31);
    let t0 = sch.wrapping_sub(1) & 0xffff;
    let t1 = sch & 0xffff;
    let t2 = sch.wrapping_add(1) & 0xffff;
    let select = |t: u32, u: u32| ((t ^ u).wrapping_sub(1).cast_signed() >> 16).cast_unsigned();
    let ff = u32::try_from(flen)
        .unwrap_or(u32::MAX)
        .wrapping_sub(sch)
        .cast_signed();
    for (i, d) in (0..n).zip(d) {
        let (mut w0, mut w1, mut w2) = (0u32, 0u32, 0u32);
        for (j, u) in (0..flen).zip(0..u32::MAX) {
            let w = rd(f, i.wrapping_add(j.wrapping_shl(logn)));
            w0 |= w & select(u, t0);
            w1 |= w & select(u, t1);
            w2 |= w & select(u, t2);
        }
        // Words past the top are copies of the sign.
        let ws = (rd(f, i.wrapping_add(flen.wrapping_sub(1).wrapping_shl(logn))) >> 30)
            .wrapping_neg()
            >> 1;
        w0 |= ws & (ff >> 31).cast_unsigned();
        w1 |= ws & (ff.wrapping_sub(1) >> 31).cast_unsigned();
        w2 |= ws & (ff.wrapping_sub(2) >> 31).cast_unsigned();
        w2 |= (w2 & 0x4000_0000) << 1;
        let xl = w0.wrapping_shr(scl.wrapping_sub(1)) | w1.wrapping_shl(32u32.wrapping_sub(scl));
        let xh = w1.wrapping_shr(scl) | w2.wrapping_shl(31u32.wrapping_sub(scl));
        *d = Fxr(u64::from(xl) | u64::from(xh) << 32);
    }
}

/// `F -= f k 2^sc`, `k` signed 32-bit, by schoolbook products.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn sub_scaled_plain(
    logn: u32,
    big_f: &mut [u32],
    big_flen: usize,
    f: &[u32],
    flen: usize,
    k: &[u32],
    sc: u32,
) {
    if flen == 0 {
        return;
    }
    let (sch, scl) = divrem31(sc);
    let Some(room) = usize::try_from(sch)
        .ok()
        .and_then(|s| big_flen.checked_sub(s))
        .filter(|&r| r > 0)
    else {
        return;
    };
    let flen = flen.min(room);
    let n = 1usize.wrapping_shl(logn);
    for (i, &ki) in (0..n).zip(k) {
        let kf = ki.wrapping_neg().cast_signed();
        for j in i..n {
            let x = big_f.get_mut(j..).unwrap_or_default();
            let y = f.get(j.wrapping_sub(i)..).unwrap_or_default();
            add_scaled_mul_small(x, big_flen, y, flen, n, kf, sch, scl);
        }
        for j in 0..i {
            let x = big_f.get_mut(j..).unwrap_or_default();
            let y = f
                .get(j.wrapping_add(n).wrapping_sub(i)..)
                .unwrap_or_default();
            add_scaled_mul_small(x, big_flen, y, flen, n, kf.wrapping_neg(), sch, scl);
        }
    }
}

/// [`sub_scaled_plain`] through the NTT, for `logn >= 3`: `f` in RNS+NTT
/// over `flen + 1` primes; `tmp` holds `n (flen + 4)` words.
#[expect(clippy::too_many_arguments, reason = "the reference's layout")]
pub(super) fn sub_scaled_ntt(
    logn: u32,
    big_f: &mut [u32],
    big_flen: usize,
    f: &[u32],
    flen: usize,
    k: &[u32],
    sc: u32,
    tmp: &mut [u32],
) {
    let n = 1usize.wrapping_shl(logn);
    let tlen = flen.wrapping_add(1);
    let (gm, work) = tmp.split_at_mut(n.min(tmp.len()));
    let (igm, work) = work.split_at_mut(n.min(work.len()));
    let (fk, t1) = work.split_at_mut(tlen.wrapping_mul(n).min(work.len()));
    for i in 0..tlen {
        let pr = prime(i);
        let (p, p0i) = (pr.p, pr.p0i);
        mp31::mkgmigm(logn, pr, gm, igm);
        for (t, &kj) in t1.iter_mut().zip(k.get(..n).unwrap_or_default()) {
            *t = set(kj.cast_signed(), p);
        }
        mp31::ntt(logn, t1, gm, p, p0i);
        let fs = f.get(i.wrapping_shl(logn)..).unwrap_or_default();
        let ff = fk.get_mut(i.wrapping_shl(logn)..).unwrap_or_default();
        for ((d, &t), &x) in ff.iter_mut().zip(&*t1).zip(fs).take(n) {
            *d = mmul(mmul(t, x, p, p0i), pr.r2, p, p0i);
        }
        mp31::intt(logn, ff, igm, p, p0i);
    }
    rebuild_crt(fk, tlen, n, 1, true, t1);
    let (sch, scl) = divrem31(sc);
    for i in 0..n {
        let x = big_f.get_mut(i..).unwrap_or_default();
        sub_scaled(
            x,
            big_flen,
            fk.get(i..).unwrap_or_default(),
            tlen,
            n,
            sch,
            scl,
        );
    }
}

/// `F -= k 2^sc N(f)` at depth 1, `N(f)` recomputed from the top-level `f`
/// through the NTT; `F` has 1 or 2 words per coefficient, `k` is restored.
/// `tmp` holds `3n` words.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn sub_kf_scaled_depth1(
    logn_top: u32,
    big_f: &mut [u32],
    fg_len: usize,
    k: &mut [u32],
    sc: u32,
    f: &[i8],
    tmp: &mut [u32],
) {
    let logn = logn_top.wrapping_sub(1);
    let n = 1usize.wrapping_shl(logn);
    let hn = n >> 1;
    let (gm, tmp) = tmp.split_at_mut(n.min(tmp.len()));
    let (t1, t2) = tmp.split_at_mut(n.min(tmp.len()));
    let k = k.get_mut(..n).unwrap_or_default();

    // F to RNS.
    let (p0, p1) = (prime(0), prime(1));
    if fg_len == 1 {
        for x in big_f.get_mut(..n).unwrap_or_default() {
            *x = set((*x | (*x & 0x4000_0000) << 1).cast_signed(), p0.p);
        }
    } else {
        let z0 = half(p0.r2, p0.p);
        let z1 = half(p1.r2, p1.p);
        let (lo, hi) = big_f.split_at_mut(n.min(big_f.len()));
        for (xl, xh) in lo.iter_mut().zip(hi.iter_mut()) {
            let h = (*xh | (*xh & 0x4000_0000) << 1).cast_signed();
            let r0 = add(set_u(*xl, p0.p), p0.mmul(set(h, p0.p), z0), p0.p);
            let r1 = add(set_u(*xl, p1.p), p1.mmul(set(h, p1.p), z1), p1.p);
            (*xl, *xh) = (r0, r1);
        }
    }

    for i in 0..fg_len {
        let pr = prime(i);
        let (p, p0i) = (pr.p, pr.p0i);
        let r3 = pr.mmul(pr.r2, pr.r2);
        mp31::mkgm(logn, pr, gm);

        // k = 2^sc k, in NTT form, in place.
        let mut scv = pr.mmul(1u32.wrapping_shl(sc & 31), pr.r2);
        for _ in 0..sc >> 5 {
            scv = pr.mmul(scv, pr.r2);
        }
        for x in k.iter_mut() {
            *x = pr.mmul(scv, set(x.cast_signed(), p));
        }
        mp31::ntt(logn, k, gm, p, p0i);

        let fu = big_f.get_mut(i.wrapping_shl(logn)..).unwrap_or_default();
        mp31::ntt(logn, fu, gm, p, p0i);

        // N(f) = f_e^2 - X f_o^2 for f = f_e(X^2) + X f_o(X^2); NTT(X) at
        // 2j and 2j + 1 is gm[j + n/2] and its negation.
        for ((e, o), pair) in t1.iter_mut().zip(t2.iter_mut()).zip(f.as_chunks::<2>().0) {
            let [fe, fo] = *pair;
            (*e, *o) = (set(i32::from(fe), p), set(i32::from(fo), p));
        }
        mp31::ntt(logn, t1, gm, p, p0i);
        mp31::ntt(logn, t2, gm, p, p0i);
        let roots = gm.get(hn..n).unwrap_or_default();
        let pairs = t1.as_chunks::<2>().0.iter().zip(t2.as_chunks::<2>().0);
        let targets = fu
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(k.as_chunks::<2>().0);
        for (((&[e0, e1], &[o0, o1]), (fu, &[k0, k1])), &xv0) in pairs.zip(targets).zip(roots) {
            let xv1 = p.wrapping_sub(xv0);
            let xf0 = sub(
                mmul(e0, e0, p, p0i),
                mmul(mmul(o0, o0, p, p0i), xv0, p, p0i),
                p,
            );
            let xf1 = sub(
                mmul(e1, e1, p, p0i),
                mmul(mmul(o1, o1, p, p0i), xv1, p, p0i),
                p,
            );
            let [fu0, fu1] = fu;
            *fu0 = sub(*fu0, mmul(mmul(xf0, k0, p, p0i), r3, p, p0i), p);
            *fu1 = sub(*fu1, mmul(mmul(xf1, k1, p, p0i), r3, p, p0i), p);
        }

        mp31::mkigm(logn, pr, t1);
        mp31::intt(logn, fu, t1, p, p0i);

        // Restore k for the next prime.
        if i.wrapping_add(1) < fg_len {
            mp31::intt(logn, k, t1, p, p0i);
            let mut scv = 1u32.wrapping_shl(sc.wrapping_neg() & 31);
            for _ in 0..sc >> 5 {
                scv = pr.mmul(scv, 1);
            }
            for x in k.iter_mut() {
                *x = norm(pr.mmul(scv, *x), p).cast_unsigned();
            }
        }
    }

    // F back to plain integers.
    if fg_len == 1 {
        for x in big_f.get_mut(..n).unwrap_or_default() {
            *x = norm(*x, p0.p).cast_unsigned() & 0x7fff_ffff;
        }
    } else {
        let pp = u64::from(p0.p).wrapping_mul(u64::from(p1.p));
        let hpp = pp >> 1;
        let (lo, hi) = big_f.split_at_mut(n.min(big_f.len()));
        for (x0, x1) in lo.iter_mut().zip(hi.iter_mut()) {
            let x0m1 = x0.wrapping_sub(p1.p & !tbmask(x0.wrapping_sub(p1.p)));
            let y = p1.mmul(sub(*x1, x0m1, p1.p), p1.s);
            let z = u64::from(*x0).wrapping_add(u64::from(p0.p).wrapping_mul(u64::from(y)));
            let z = z.wrapping_sub(pp & (hpp.wrapping_sub(z) >> 63).wrapping_neg());
            *x0 = lo32(z) & 0x7fff_ffff;
            *x1 = lo32(z >> 31) & 0x7fff_ffff;
        }
    }
}
