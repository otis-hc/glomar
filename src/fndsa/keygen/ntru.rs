//! Solving the NTRU equation `f G - g F = q` (Pornin and Prest's
//! recursion over field norms), and the orthogonalised-norm check.
//!
//! The reference returns early on a failed candidate; here each failure
//! only sets bits of a `bad` word, which the caller declassifies once.

use super::fxp::{self, Fxr};
use super::mp31::{self, add, div, mmul, prime, set, tbmask};
use super::poly::{
    big_to_fixed, divrem31, max_bitlength, sub_kf_scaled_depth1, sub_scaled_ntt, sub_scaled_plain,
};
use super::zint31::{bezout, mod_small_signed, mul_small, rebuild_crt};
use super::{rd, wr};
use crate::fndsa::move_within;
use crate::platform::array::copy;

const Q: u32 = 12_289;

/// Words per coefficient at depth `d`: (f, g) and reduced (F, G) use
/// `MOD_SMALL_BL[d]`, unreduced F `MOD_LARGE_BL[d]`.
const MOD_SMALL_BL: [usize; 11] = [1, 1, 2, 3, 4, 8, 14, 27, 53, 104, 207];
const MOD_LARGE_BL: [usize; 10] = [1, 2, 3, 6, 11, 21, 40, 78, 155, 308];
/// The first depth whose (f, g) is saved rather than recomputed.
const MIN_SAVE_FG: [u32; 11] = [0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 4];
const MIN_LOGN_FGNTT: u32 = 4;
/// Top words of f the reduction looks at.
const WORD_WIN: [usize; 10] = [1, 1, 2, 2, 2, 3, 3, 4, 5, 7];
/// Bits each reduction round gains.
const REDUCE_BITS: [u32; 11] = [10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 8];

fn at<T: Copy + Default>(table: &[T], i: u32) -> T {
    usize::try_from(i)
        .ok()
        .and_then(|i| table.get(i))
        .copied()
        .unwrap_or_default()
}

/// All ones if `x` is nonzero.
const fn nonzero(x: u32) -> u32 {
    tbmask(x | x.wrapping_neg())
}

/// All ones if the signed `x`, at most `2^30` in size, is outside
/// `[-127, 127]`.
const fn out_of_i8(x: u32) -> u32 {
    let v = x.wrapping_add(127);
    tbmask(v) | tbmask(254u32.wrapping_sub(v))
}

/// Whether (f, g)'s orthogonalised norm is below `1.17 sqrt(q)` (times
/// 0.999): all ones if not. `tmp` holds `2.5 n`.
pub(super) fn ortho_norm_too_large(logn: u32, f: &[i8], g: &[i8], tmp: &mut [Fxr]) -> u32 {
    let n = 1usize.wrapping_shl(logn);
    let (fx, tmp) = tmp.split_at_mut(n.min(tmp.len()));
    let (gx, rt3) = tmp.split_at_mut(n.min(tmp.len()));
    fxp::from_small(fx, f);
    fxp::from_small(gx, g);
    fxp::fft(logn, fx);
    fxp::fft(logn, gx);
    fxp::invnorm_fft(logn, rt3, fx, gx, 0);
    fxp::adj_fft(logn, fx);
    fxp::adj_fft(logn, gx);
    let q = Fxr::from_i32(Q.cast_signed());
    fxp::mul_realconst(fx, q);
    fxp::mul_realconst(gx, q);
    fxp::mul_selfadj_fft(logn, fx, rt3);
    fxp::mul_selfadj_fft(logn, gx, rt3);
    fxp::ifft(logn, fx);
    fxp::ifft(logn, gx);
    let sn = fx
        .iter()
        .zip(&*gx)
        .fold(Fxr::ZERO, |sn, (x, y)| sn.fadd(x.sqr().fadd(y.sqr())));
    // (0.999 * 1.17 * sqrt(q))^2, times 2^32.
    let less = sn.lt_mask(Fxr(72_107_278_641_426));
    !lo32_mask(less)
}

const fn lo32_mask(m: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = m.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// F and G with `-127 <= F[i], G[i] <= 127` and `f G - g F = q`: zero on
/// success, else nonzero, with F and G then meaningless. `tmp_u32` holds
/// `5n` words, `tmp_fxr` `2.5n`.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn solve(
    logn: u32,
    f: &[i8],
    g: &[i8],
    big_f: &mut [i8],
    big_g: &mut [i8],
    tmp_u32: &mut [u32],
    tmp_fxr: &mut [Fxr],
) -> u32 {
    let n = 1usize.wrapping_shl(logn);
    let mut bad = solve_deepest(logn, f, g, tmp_u32);
    for depth in (1..logn).rev() {
        bad |= solve_intermediate(logn, f, g, depth, tmp_u32, tmp_fxr);
    }
    bad |= solve_depth0(logn, f, g, tmp_u32, tmp_fxr);

    let (fs, gs) = tmp_u32.split_at(n.min(tmp_u32.len()));
    for ((out_f, out_g), (&x, &y)) in big_f
        .iter_mut()
        .zip(big_g.iter_mut())
        .zip(fs.iter().zip(gs))
    {
        bad |= out_of_i8(x) | out_of_i8(y);
        let ([x, ..], [y, ..]) = (x.to_le_bytes(), y.to_le_bytes());
        (*out_f, *out_g) = (x.cast_signed(), y.cast_signed());
    }
    bad
}

/// The deepest level: the integers F and G with `Res(f) G - Res(g) F = q`,
/// each over `MOD_SMALL_BL[logn]` words at the start of `tmp`.
fn solve_deepest(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) -> u32 {
    let slen = at(&MOD_SMALL_BL, logn);
    make_fg_deepest(logn, f, g, tmp);
    move_within(tmp, 0, slen.wrapping_mul(2), slen.wrapping_mul(2));
    let (big_f, tmp) = tmp.split_at_mut(slen.min(tmp.len()));
    let (big_g, tmp) = tmp.split_at_mut(slen.min(tmp.len()));
    let (resultants, t1) = tmp.split_at_mut(slen.wrapping_mul(2).min(tmp.len()));
    // Resultants are non-negative.
    rebuild_crt(resultants, slen, 1, 2, false, t1);
    let (res_f, res_g) = resultants.split_at(slen.min(resultants.len()));
    // Coprime resultants only (a gcd of exactly q is rejected too).
    let coprime = bezout(big_g, big_f, res_f, res_g, t1);
    // Only F is kept, times q; it must not overflow.
    let carry = mul_small(big_f, Q);
    !coprime | nonzero(carry)
}

/// One intermediate level, F from the deeper level at the start of
/// `tmp_u32` to this level's reduced F.
fn solve_intermediate(
    logn_top: u32,
    f: &[i8],
    g: &[i8],
    depth: u32,
    tmp_u32: &mut [u32],
    tmp_fxr: &mut [Fxr],
) -> u32 {
    let logn = logn_top.wrapping_sub(depth);
    let n = 1usize.wrapping_shl(logn);
    let hn = n >> 1;
    let slen = at(&MOD_SMALL_BL, depth);
    let llen = at(&MOD_LARGE_BL, depth);
    let tlen = at(&MOD_SMALL_BL, depth.wrapping_add(1));
    let deeper_len = tlen.wrapping_mul(hn);
    let fg_len = slen.wrapping_mul(n).wrapping_mul(2);

    // Layout: Fd (tlen hn), then this level's (f, g) in RNS+NTT.
    let min_sav = at(&MIN_SAVE_FG, logn_top);
    if depth < min_sav {
        make_fg_intermediate(
            logn_top,
            f,
            g,
            depth,
            tmp_u32.get_mut(deeper_len..).unwrap_or_default(),
        );
    } else {
        let mut sav_off = tmp_u32.len();
        for d in min_sav..=depth {
            let saved = at(&MOD_SMALL_BL, d).wrapping_shl(logn_top.wrapping_add(1).wrapping_sub(d));
            sav_off = sav_off.saturating_sub(saved);
        }
        move_within(tmp_u32, sav_off, fg_len, deeper_len);
    }
    // To: Ft (llen n), ft, gt, Fd.
    move_within(
        tmp_u32,
        0,
        deeper_len,
        llen.wrapping_mul(n).wrapping_add(fg_len),
    );
    move_within(tmp_u32, deeper_len, fg_len, llen.wrapping_mul(n));

    lift_f(logn, depth, tmp_u32);

    // Babai reduction: k = round(F / f) from the top words, applied to
    // the full F until it shrinks to slen words.
    let use_sub_ntt = depth > 1 && logn >= MIN_LOGN_FGNTT;
    let slen_adj = if use_sub_ntt {
        slen.wrapping_add(1)
    } else {
        slen
    };
    let rlen = at(&WORD_WIN, depth);
    let blen = slen.wrapping_sub(rlen);
    let scale_fg = u32::try_from(blen).unwrap_or(0).wrapping_mul(31);
    let mut scale_big_fg = u32::try_from(llen).unwrap_or(0).wrapping_mul(31);

    let ft_top = tmp_u32
        .get(n.wrapping_mul(llen.wrapping_add(blen))..)
        .unwrap_or_default();
    let scale_x = f_inverse_fft(logn, ft_top, rlen, tmp_fxr.get_mut(..n).unwrap_or_default());

    let mut bad = 0u32;
    {
        let (ft_big, work) = tmp_u32.split_at_mut(llen.wrapping_mul(n).min(tmp_u32.len()));
        let (ft, work) = work.split_at_mut(slen_adj.wrapping_mul(n).min(work.len()));
        let (k, t2) = work.split_at_mut(n.min(work.len()));
        let (rt3, rt1) = tmp_fxr.split_at_mut(n.min(tmp_fxr.len()));
        let rt1 = rt1.get_mut(..n).unwrap_or_default();

        if use_sub_ntt {
            f_to_ntt(logn, slen, ft, t2);
        }

        let mut big_len = llen;
        let reduce_bits = at(&REDUCE_BITS, logn_top);
        loop {
            // F / 2^(scale_FG + scale_x) in fixed point; k = round(F adj(f) / (f adj(f))),
            // scaled by the public scale_FG - scale_fg.
            let (sch, coff) = divrem31(scale_big_fg);
            let clen = usize::try_from(sch).unwrap_or(0);
            big_to_fixed(
                logn,
                ft_big.get(clen.wrapping_mul(n)..).unwrap_or_default(),
                big_len.wrapping_sub(clen),
                scale_x.wrapping_add(coff),
                rt1,
            );
            fxp::fft(logn, rt1);
            fxp::mul_fft(logn, rt1, rt3);
            fxp::ifft(logn, rt1);
            for (k, x) in k.iter_mut().zip(&*rt1) {
                *k = x.round().cast_unsigned();
            }
            let scale_k = scale_big_fg.wrapping_sub(scale_fg);
            if depth == 1 {
                sub_kf_scaled_depth1(logn_top, ft_big, big_len, k, scale_k, f, t2);
            } else if use_sub_ntt {
                sub_scaled_ntt(logn, ft_big, big_len, ft, slen, k, scale_k, t2);
            } else {
                sub_scaled_plain(logn, ft_big, big_len, ft, slen, k, scale_k);
            }

            if scale_big_fg <= scale_fg {
                break;
            }
            scale_big_fg = if scale_big_fg <= scale_fg.wrapping_add(reduce_bits) {
                scale_fg
            } else {
                scale_big_fg.wrapping_sub(reduce_bits)
            };
            let excess = scale_big_fg.wrapping_sub(scale_fg);
            bad |= drop_sign_words(logn, ft_big, &mut big_len, slen, excess);
        }
    }
    nonzero(bad)
}

/// Drops F's top words that must be sign copies once F fits in `excess`
/// bits above `slen` words; nonzero if one is not.
fn drop_sign_words(
    logn: u32,
    ft_big: &[u32],
    big_len: &mut usize,
    slen: usize,
    excess: u32,
) -> u32 {
    let n = 1usize.wrapping_shl(logn);
    let mut bad = 0;
    while *big_len > slen
        && u32::try_from(big_len.wrapping_sub(slen))
            .unwrap_or(u32::MAX)
            .wrapping_mul(31)
            > excess.wrapping_add(30)
    {
        *big_len = big_len.wrapping_sub(1);
        let off = big_len.wrapping_sub(1).wrapping_shl(logn);
        for i in 0..n {
            let sw = (rd(ft_big, off.wrapping_add(i)) >> 30).wrapping_neg() >> 1;
            bad |= rd(ft_big, off.wrapping_add(i).wrapping_add(n)) ^ sw;
        }
    }
    bad
}

/// f (`slen` words at the start of `ft`) to RNS+NTT over `slen + 1` primes,
/// in place.
fn f_to_ntt(logn: u32, slen: usize, ft: &mut [u32], t2: &mut [u32]) {
    let n = 1usize.wrapping_shl(logn);
    let slen_adj = slen.wrapping_add(1);
    let (gm, tn) = t2.split_at_mut(n.min(t2.len()));
    let slen_words = u32::try_from(slen).unwrap_or(0);
    for i in 0..slen_adj {
        let pr = prime(i);
        let rx = mp31::rx31(slen_words, pr.p, pr.p0i, pr.r2);
        mp31::mkgm(logn, pr, gm);
        let row = tn.get_mut(i.wrapping_shl(logn)..).unwrap_or_default();
        for (j, x) in (0..n).zip(row.iter_mut()) {
            *x = mod_small_signed(
                ft.get(j..).unwrap_or_default(),
                slen,
                n,
                pr.p,
                pr.p0i,
                pr.r2,
                rx,
            );
        }
        mp31::ntt(logn, row, gm, pr.p, pr.p0i);
    }
    copy(ft, tn.get(..slen_adj.wrapping_mul(n)).unwrap_or_default());
}

/// From the layout Ft, (f, g) in RNS+NTT, Fd: this level's unreduced F over
/// `llen` words, then (f, g) as plain integers over `slen` words.
fn lift_f(logn: u32, depth: u32, tmp_u32: &mut [u32]) {
    let n = 1usize.wrapping_shl(logn);
    let hn = n >> 1;
    let slen = at(&MOD_SMALL_BL, depth);
    let llen = at(&MOD_LARGE_BL, depth);
    let tlen = at(&MOD_SMALL_BL, depth.wrapping_add(1));
    let fg_len = slen.wrapping_mul(n).wrapping_mul(2);
    {
        // Fd to RNS, into the high half of each prime's row of Ft.
        let (ft_big, work) = tmp_u32.split_at_mut(llen.wrapping_mul(n).min(tmp_u32.len()));
        let fd = work.get(fg_len..).unwrap_or_default();
        let fd_words = u32::try_from(tlen).unwrap_or(0);
        for i in 0..llen {
            let pr = prime(i);
            let rx = mp31::rx31(fd_words, pr.p, pr.p0i, pr.r2);
            let row = ft_big
                .get_mut(i.wrapping_mul(n).wrapping_add(hn)..)
                .unwrap_or_default();
            for (j, x) in (0..hn).zip(row) {
                *x = mod_small_signed(
                    fd.get(j..).unwrap_or_default(),
                    tlen,
                    hn,
                    pr.p,
                    pr.p0i,
                    pr.r2,
                    rx,
                );
            }
        }
    }

    {
        // Unreduced F modulo each prime; (f, g) leave the NTT as we go,
        // and become plain once slen primes are done.
        let (ft_big, work) = tmp_u32.split_at_mut(llen.wrapping_mul(n).min(tmp_u32.len()));
        let (fgt, work) = work.split_at_mut(fg_len.min(work.len()));
        let slen_words = u32::try_from(slen).unwrap_or(0);
        for i in 0..llen {
            let pr = prime(i);
            let (p, p0i) = (pr.p, pr.p0i);
            {
                let (ft, gt) = fgt.split_at_mut(slen.wrapping_mul(n).min(fgt.len()));
                let (gm, rest) = work.split_at_mut(n.min(work.len()));
                let (igm, rest) = rest.split_at_mut(n.min(rest.len()));
                let gx = rest.get_mut(..n).unwrap_or_default();
                mp31::mkgmigm(logn, pr, gm, igm);
                let row = i.wrapping_mul(n);
                if i < slen {
                    copy(gx, gt.get(row..row.wrapping_add(n)).unwrap_or_default());
                    mp31::intt(logn, ft.get_mut(row..).unwrap_or_default(), igm, p, p0i);
                    mp31::intt(logn, gt.get_mut(row..).unwrap_or_default(), igm, p, p0i);
                } else {
                    let rx = mp31::rx31(slen_words, p, p0i, pr.r2);
                    for (j, x) in (0..n).zip(gx.iter_mut()) {
                        *x = mod_small_signed(
                            gt.get(j..).unwrap_or_default(),
                            slen,
                            n,
                            p,
                            p0i,
                            pr.r2,
                            rx,
                        );
                    }
                    mp31::ntt(logn, gx, gm, p, p0i);
                }
                // F(X^2) to F: degree n/2 NTT on the row's high half (gm
                // serves), then in place: index hn + j is read before 2j
                // and 2j + 1 are written.
                let ft_row = ft_big.get_mut(row..row.wrapping_add(n)).unwrap_or_default();
                mp31::ntt(
                    logn.wrapping_sub(1),
                    ft_row.get_mut(hn..).unwrap_or_default(),
                    gm,
                    p,
                    p0i,
                );
                for j in 0..hn {
                    let ga = rd(gx, j.wrapping_mul(2));
                    let gb = rd(gx, j.wrapping_mul(2).wrapping_add(1));
                    let m_fp = mmul(rd(ft_row, hn.wrapping_add(j)), pr.r2, p, p0i);
                    wr(ft_row, j.wrapping_mul(2), mmul(gb, m_fp, p, p0i));
                    wr(
                        ft_row,
                        j.wrapping_mul(2).wrapping_add(1),
                        mmul(ga, m_fp, p, p0i),
                    );
                }
                mp31::intt(logn, ft_row, igm, p, p0i);
            }
            if i.wrapping_add(1) == slen {
                rebuild_crt(fgt, slen, n, 2, true, work);
            }
        }
        rebuild_crt(ft_big, llen, n, 1, true, work);
    }
}

/// 1/f in FFT form from f's top `rlen` words, scaled down; returns the
/// scale.
fn f_inverse_fft(logn: u32, ft_top: &[u32], rlen: usize, rt3: &mut [Fxr]) -> u32 {
    let scale_x = max_bitlength(logn, ft_top, rlen);
    // scale_t = min(15 - logn, scale_x), so f adj(f) stays below 2^31.
    let scale_t = 15u32.wrapping_sub(logn);
    let scale_t = scale_t ^ ((scale_t ^ scale_x) & tbmask(scale_x.wrapping_sub(scale_t)));
    big_to_fixed(logn, ft_top, rlen, scale_x.wrapping_sub(scale_t), rt3);
    fxp::fft(logn, rt3);
    fxp::inv_mul2e_fft(logn, rt3, scale_t);
    scale_x
}

/// The top level, at one prime: reduces F exactly with
/// `k = round((F adj(f) + G adj(g)) / (f adj(f) + g adj(g)))`, then
/// leaves F and G in `tmp_u32[..2n]`.
#[expect(clippy::similar_names, reason = "f, g, F and G terms side by side")]
fn solve_depth0(logn: u32, f: &[i8], g: &[i8], tmp_u32: &mut [u32], tmp_fxr: &mut [Fxr]) -> u32 {
    let n = 1usize.wrapping_shl(logn);
    let hn = n >> 1;
    let pr = prime(0);
    let (p, p0i, r2) = (pr.p, pr.p0i, pr.r2);
    let (t1, work) = tmp_u32.split_at_mut(n.min(tmp_u32.len()));
    let (t2, work) = work.split_at_mut(n.min(work.len()));
    let (t3, work) = work.split_at_mut(n.min(work.len()));
    let (t4, work) = work.split_at_mut(n.min(work.len()));
    let t5 = work.get_mut(..n).unwrap_or_default();

    // Fd (degree n/2, in t1) to RNS+NTT.
    mp31::mkgm(logn, pr, t4);
    let fd = t1.get_mut(..hn).unwrap_or_default();
    mp31::poly_set(fd, p);
    mp31::ntt(logn.wrapping_sub(1), fd, t4, p, p0i);
    copy(t3.get_mut(..hn).unwrap_or_default(), fd);

    // Unreduced F, RNS+NTT, into t1.
    mp31::poly_set_small(g, p, t2);
    mp31::ntt(logn, t2, t4, p, p0i);
    for (j, &fd) in (0..hn).zip(&*t3) {
        let ga = rd(t2, j.wrapping_mul(2));
        let gb = rd(t2, j.wrapping_mul(2).wrapping_add(1));
        let m_f = mmul(fd, r2, p, p0i);
        wr(t1, j.wrapping_mul(2), mmul(gb, m_f, p, p0i));
        wr(t1, j.wrapping_mul(2).wrapping_add(1), mmul(ga, m_f, p, p0i));
    }

    // f in RNS+NTT; it must be invertible modulo p: `x - 1` has its top bit
    // set only for a zero x, as x < p < 2^31.
    mp31::poly_set_small(f, p, t3);
    mp31::ntt(logn, t3, t4, p, p0i);
    let bad = t3.iter().fold(0, |bad, &x| bad | x.wrapping_sub(1));

    // Numerator (t2) and denominator (t3) of k, with G = (q + g F) / f.
    for i in 0..hn {
        let i1 = n.wrapping_sub(1).wrapping_sub(i);
        let (tf0, tf1) = (rd(t3, i), rd(t3, i1));
        let (tg0, tg1) = (rd(t2, i), rd(t2, i1));
        let (big_f0, big_f1) = (rd(t1, i), rd(t1, i1));
        let mf0 = mmul(tf0, r2, p, p0i);
        let mf1 = mmul(tf1, r2, p, p0i);
        let mg0 = mmul(tg0, r2, p, p0i);
        let mg1 = mmul(tg1, r2, p, p0i);
        let big_g0 = div(add(Q, mmul(mg0, big_f0, p, p0i), p), tf0, p);
        let big_g1 = div(add(Q, mmul(mg1, big_f1, p, p0i), p), tf1, p);
        let kn0 = add(mmul(mf1, big_f0, p, p0i), mmul(mg1, big_g0, p, p0i), p);
        let kn1 = add(mmul(mf0, big_f1, p, p0i), mmul(mg0, big_g1, p, p0i), p);
        let kd = add(mmul(mf0, tf1, p, p0i), mmul(mg0, tg1, p, p0i), p);
        wr(t2, i, kn0);
        wr(t2, i1, kn1);
        wr(t3, i, kd);
        wr(t3, i1, kd);
    }
    mp31::mkigm(logn, pr, t4);
    mp31::intt(logn, t2, t4, p, p0i);
    mp31::intt(logn, t3, t4, p, p0i);
    mp31::poly_norm(t2, p);
    mp31::poly_norm(t3, p);

    // Divide in fixed point, scaled down by 2^10.
    let scaled = |x: u32| Fxr(i64::from(x.cast_signed()).wrapping_shl(22).cast_unsigned());
    for (d, &x) in tmp_fxr.iter_mut().zip(&*t3) {
        *d = scaled(x);
    }
    fxp::fft(logn, tmp_fxr);
    let (rt5, rt3) = tmp_fxr.split_at_mut(hn.min(tmp_fxr.len()));
    for (d, &x) in rt3.iter_mut().zip(&*t2) {
        *d = scaled(x);
    }
    fxp::fft(logn, rt3);
    fxp::div_selfadj_fft(logn, rt3, rt5);
    fxp::ifft(logn, rt3);
    for (k, x) in t2.iter_mut().zip(&*rt3) {
        *k = set(x.round(), p);
    }

    // F -= k f; G = (q + g F) / f.
    mp31::mkgm(logn, pr, t5);
    mp31::poly_set_small(f, p, t3);
    mp31::poly_set_small(g, p, t4);
    mp31::ntt(logn, t2, t5, p, p0i);
    mp31::ntt(logn, t3, t5, p, p0i);
    mp31::ntt(logn, t4, t5, p, p0i);
    for (((tbf, tk), &tf), &tg) in t1.iter_mut().zip(t2.iter_mut()).zip(&*t3).zip(&*t4) {
        let mf = mmul(tf, r2, p, p0i);
        let mg = mmul(tg, r2, p, p0i);
        let reduced = mp31::sub(*tbf, mmul(mf, *tk, p, p0i), p);
        *tk = div(add(Q, mmul(mg, reduced, p, p0i), p), tf, p);
        *tbf = reduced;
    }
    mp31::mkigm(logn, pr, t3);
    mp31::intt(logn, t1, t3, p, p0i);
    mp31::intt(logn, t2, t3, p, p0i);
    mp31::poly_norm(t1, p);
    mp31::poly_norm(t2, p);
    tbmask(bad)
}

/// (f, g) to RNS+NTT modulo the first prime, at `tmp[..2n]`.
fn make_fg_depth0(logn: u32, f: &[i8], g: &[i8], tmp: &mut [u32]) {
    let n = 1usize.wrapping_shl(logn);
    let pr = prime(0);
    let (ft, tmp) = tmp.split_at_mut(n.min(tmp.len()));
    let (gt, tmp) = tmp.split_at_mut(n.min(tmp.len()));
    let gm = tmp.get_mut(..n).unwrap_or_default();
    mp31::poly_set_small(f, pr.p, ft);
    mp31::poly_set_small(g, pr.p, gt);
    mp31::mkgm(logn, pr, gm);
    mp31::ntt(logn, ft, gm, pr.p, pr.p0i);
    mp31::ntt(logn, gt, gm, pr.p, pr.p0i);
}

/// (f, g) at `depth` (RNS+NTT) to their field norms at `depth + 1`.
fn make_fg_step(logn_top: u32, depth: u32, data: &mut [u32]) {
    let logn = logn_top.wrapping_sub(depth);
    let n = 1usize.wrapping_shl(logn);
    let hn = n >> 1;
    let slen = at(&MOD_SMALL_BL, depth);
    let tlen = at(&MOD_SMALL_BL, depth.wrapping_add(1));
    let out_len = hn.wrapping_mul(tlen);
    let src_len = n.wrapping_mul(slen);

    move_within(data, 0, src_len.wrapping_mul(2), out_len.wrapping_mul(2));
    let (fd, data) = data.split_at_mut(out_len.min(data.len()));
    let (gd, data) = data.split_at_mut(out_len.min(data.len()));
    let (fgs, data) = data.split_at_mut(src_len.wrapping_mul(2).min(data.len()));

    // N(f) in NTT form is the product of the NTT's adjacent pairs.
    let norm_pairs = |d: &mut [u32], s: &[u32], pr: mp31::SmallPrime| {
        for (d, &[a, b]) in d.iter_mut().zip(s.as_chunks::<2>().0).take(hn) {
            *d = pr.mmul(pr.mmul(a, b), pr.r2);
        }
    };

    {
        let (fs, gs) = fgs.split_at_mut(src_len.min(fgs.len()));
        let igm = data.get_mut(..n).unwrap_or_default();
        for i in 0..slen {
            let pr = prime(i);
            let (ks, kd) = (i.wrapping_mul(n), i.wrapping_mul(hn));
            let f_row = fs.get_mut(ks..).unwrap_or_default();
            let g_row = gs.get_mut(ks..).unwrap_or_default();
            norm_pairs(fd.get_mut(kd..).unwrap_or_default(), f_row, pr);
            norm_pairs(gd.get_mut(kd..).unwrap_or_default(), g_row, pr);
            mp31::mkigm(logn, pr, igm);
            mp31::intt(logn, f_row, igm, pr.p, pr.p0i);
            mp31::intt(logn, g_row, igm, pr.p, pr.p0i);
        }
    }

    if tlen > slen {
        rebuild_crt(fgs, slen, n, 2, true, data);
        let (fs, gs) = fgs.split_at(src_len.min(fgs.len()));
        let (gm, data) = data.split_at_mut(n.min(data.len()));
        let t2 = data.get_mut(..n).unwrap_or_default();
        let slen_words = u32::try_from(slen).unwrap_or(0);
        for i in slen..tlen {
            let pr = prime(i);
            let rx = mp31::rx31(slen_words, pr.p, pr.p0i, pr.r2);
            mp31::mkgm(logn, pr, gm);
            let kd = i.wrapping_mul(hn);
            for (src, out) in [(fs, &mut *fd), (gs, &mut *gd)] {
                for (j, x) in (0..n).zip(t2.iter_mut()) {
                    *x = mod_small_signed(
                        src.get(j..).unwrap_or_default(),
                        slen,
                        n,
                        pr.p,
                        pr.p0i,
                        pr.r2,
                        rx,
                    );
                }
                mp31::ntt(logn, t2, gm, pr.p, pr.p0i);
                norm_pairs(out.get_mut(kd..).unwrap_or_default(), t2, pr);
            }
        }
    }
}

fn make_fg_intermediate(logn_top: u32, f: &[i8], g: &[i8], depth: u32, work: &mut [u32]) {
    make_fg_depth0(logn_top, f, g, work);
    for d in 0..depth {
        make_fg_step(logn_top, d, work);
    }
}

/// (f, g) at the deepest level; the levels from `MIN_SAVE_FG` down are
/// saved at the end of `work`, deepest last.
fn make_fg_deepest(logn: u32, f: &[i8], g: &[i8], mut work: &mut [u32]) {
    make_fg_depth0(logn, f, g, work);
    let min_save = at(&MIN_SAVE_FG, logn);
    for d in 0..logn {
        make_fg_step(logn, d, work);
        let d2 = d.wrapping_add(1);
        if d2 < logn && d2 >= min_save {
            let fglen = at(&MOD_SMALL_BL, d2).wrapping_shl(logn.wrapping_add(1).wrapping_sub(d2));
            let sav_off = work.len().saturating_sub(fglen);
            move_within(work, 0, fglen, sav_off);
            work = core::mem::take(&mut work)
                .get_mut(..sav_off)
                .unwrap_or_default();
        }
    }
}
