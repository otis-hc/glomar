//! The NTT and its inverse on rows of four 32-bit coefficients, for the
//! 128-bit tiers: `x86`'s layout at half the width. The first three layers
//! run on columns of eight rows (rows `c`, `c + 8`, ..., `c + 56`), the next
//! three on each block of eight rows, and the last two on each half block
//! transposed, a zeta per lane.

use super::poly::ZETAS;

/// Four coefficients, a register's worth.
pub(super) type Row = [i32; 4];

/// `ZETAS[k]` in a const context, where indexing is linted.
const fn zeta(k: usize) -> i32 {
    match ZETAS.split_at_checked(k) {
        Some((_, [z, ..])) => *z,
        _ => 0,
    }
}

/// `ZETAS[first + step * t]` in lane `t`; `step` wraps to count down.
const fn zeta_row(first: usize, step: usize) -> Row {
    let mut row = [0; 4];
    let (mut k, mut lanes) = (first, row.as_mut_slice());
    while let [lane, rest @ ..] = lanes {
        *lane = zeta(k);
        k = k.wrapping_add(step);
        lanes = rest;
    }
    row
}

/// The per-lane zetas of half block `h` (sixteen coefficients): the layer
/// of length 2, then the two blocks of the layer of length 1.
const fn ntt_half_zetas(h: usize) -> [Row; 3] {
    let (h4, h8) = (h << 2, h << 3);
    [
        zeta_row(64usize.wrapping_add(h4), 1),
        zeta_row(128usize.wrapping_add(h8), 2),
        zeta_row(129usize.wrapping_add(h8), 2),
    ]
}

/// The inverse's, in the order it runs them.
const fn inverse_half_zetas(h: usize) -> [Row; 3] {
    let (h4, h8, down1, down2) = (h << 2, h << 3, 1usize.wrapping_neg(), 2usize.wrapping_neg());
    [
        zeta_row(255usize.wrapping_sub(h8), down2),
        zeta_row(254usize.wrapping_sub(h8), down2),
        zeta_row(127usize.wrapping_sub(h4), down1),
    ]
}

const fn half_zetas(inverse: bool) -> [[Row; 3]; 16] {
    let mut table = [[[0; 4]; 3]; 16];
    let (mut h, mut rows) = (0, table.as_mut_slice());
    while let [row, rest @ ..] = rows {
        *row = if inverse {
            inverse_half_zetas(h)
        } else {
            ntt_half_zetas(h)
        };
        h = h.wrapping_add(1);
        rows = rest;
    }
    table
}

pub(super) static NTT_HALF_ZETAS: [[Row; 3]; 16] = half_zetas(false);
pub(super) static INVERSE_HALF_ZETAS: [[Row; 3]; 16] = half_zetas(true);

/// Defines `ntt4` and `inverse_ntt4` with target feature `$feature`, from
/// the vector type `V` and these functions in scope: `load`, `store`,
/// `splat`, `add`, `sub`, `fqmul`, `times_qinv`, `caddq` and `transpose`.
macro_rules! ntt4 {
    ($feature:literal) => {
        /// Cooley-Tukey butterflies between rows `D` apart, a zeta row per
        /// block of `2D` rows.
        #[target_feature(enable = $feature)]
        fn ntt_layer<const D: usize>(r: &mut [V], zetas: &[V]) {
            for ([lo, hi], &zeta) in blocks::<D>(r).zip(zetas) {
                let zeta_qinv = times_qinv(zeta);
                for (a, b) in lo.iter_mut().zip(hi) {
                    let t = fqmul(*b, zeta, zeta_qinv);
                    *b = sub(*a, t);
                    *a = add(*a, t);
                }
            }
        }

        /// Gentleman-Sande butterflies, as [`ntt_layer`].
        #[target_feature(enable = $feature)]
        fn inverse_ntt_layer<const D: usize>(r: &mut [V], zetas: &[V]) {
            for ([lo, hi], &zeta) in blocks::<D>(r).zip(zetas) {
                let zeta_qinv = times_qinv(zeta);
                for (a, b) in lo.iter_mut().zip(hi) {
                    let t = *a;
                    *a = add(t, *b);
                    *b = fqmul(sub(*b, t), zeta, zeta_qinv);
                }
            }
        }

        /// The rows in blocks of `2D`, each split into halves.
        fn blocks<const D: usize>(r: &mut [V]) -> impl Iterator<Item = &mut [[V; D]; 2]> {
            r.as_chunks_mut::<D>().0.as_chunks_mut::<2>().0.iter_mut()
        }

        /// `ZETAS[first..first + N]`, each in every lane, in reverse if
        /// `rev`.
        #[target_feature(enable = $feature)]
        fn splat_zetas<const N: usize>(first: usize, rev: bool) -> [V; N] {
            let mut out = [splat(0); N];
            let zetas = super::poly::ZETAS.get(first..).unwrap_or_default().iter();
            for (o, &z) in out.iter_mut().zip(zetas) {
                *o = splat(z);
            }
            if rev {
                out.reverse();
            }
            out
        }

        /// Rows `c`, `c + 8`, ..., `c + 56` of `f`.
        #[target_feature(enable = $feature)]
        fn column(f: &Poly, c: usize) -> [V; 8] {
            let rows = f.as_chunks::<4>().0;
            let mut x = [splat(0); 8];
            for (k, x) in (0..8usize).zip(x.iter_mut()) {
                if let Some(row) = rows.get(c.wrapping_add(k << 3)) {
                    *x = load(row);
                }
            }
            x
        }

        #[target_feature(enable = $feature)]
        fn set_column(f: &mut Poly, c: usize, x: &[V; 8]) {
            let rows = f.as_chunks_mut::<4>().0;
            for (k, &x) in (0..8usize).zip(x) {
                if let Some(row) = rows.get_mut(c.wrapping_add(k << 3)) {
                    *row = store(x);
                }
            }
        }

        #[target_feature(enable = $feature)]
        fn load_rows(rows: &[[i32; 4]; 8]) -> [V; 8] {
            let mut x = [splat(0); 8];
            for (x, row) in x.iter_mut().zip(rows) {
                *x = load(row);
            }
            x
        }

        #[target_feature(enable = $feature)]
        fn store_rows(x: &[V; 8], rows: &mut [[i32; 4]; 8]) {
            for (row, &x) in rows.iter_mut().zip(x) {
                *row = store(x);
            }
        }

        #[target_feature(enable = $feature)]
        fn lanes(zetas: &[super::lanes4::Row; 3]) -> [V; 3] {
            let [a, b, c] = zetas;
            [load(a), load(b), load(c)]
        }

        /// The blocks of eight rows of `f`.
        fn blocks_of_8(f: &mut Poly) -> impl Iterator<Item = &mut [[i32; 4]; 8]> {
            f.as_chunks_mut::<4>().0.as_chunks_mut::<8>().0.iter_mut()
        }

        #[target_feature(enable = $feature)]
        fn ntt4(f: &mut Poly) {
            for c in 0..8 {
                let mut x = column(f, c);
                ntt_layer::<4>(&mut x, &splat_zetas::<1>(1, false));
                ntt_layer::<2>(&mut x, &splat_zetas::<2>(2, false));
                ntt_layer::<1>(&mut x, &splat_zetas::<4>(4, false));
                set_column(f, c, &x);
            }
            let halves = super::lanes4::NTT_HALF_ZETAS.as_chunks::<2>().0;
            for (b, (block, halves)) in (0..8usize).zip(blocks_of_8(f).zip(halves)) {
                let mut x = load_rows(block);
                ntt_layer::<4>(&mut x, &splat_zetas::<1>(8usize.wrapping_add(b), false));
                ntt_layer::<2>(
                    &mut x,
                    &splat_zetas::<2>(16usize.wrapping_add(b << 1), false),
                );
                ntt_layer::<1>(
                    &mut x,
                    &splat_zetas::<4>(32usize.wrapping_add(b << 2), false),
                );
                for (half, zetas) in x.as_chunks_mut::<4>().0.iter_mut().zip(halves) {
                    let [len2, len1a, len1b] = lanes(zetas);
                    transpose(half);
                    ntt_layer::<2>(half, &[len2]);
                    ntt_layer::<1>(half, &[len1a, len1b]);
                    transpose(half);
                }
                store_rows(&x, block);
            }
        }

        /// [`ntt4`]'s passes in reverse, the scaling in the last.
        #[target_feature(enable = $feature)]
        fn inverse_ntt4(f: &mut Poly) {
            let halves = super::lanes4::INVERSE_HALF_ZETAS.as_chunks::<2>().0;
            for (b, (block, halves)) in (0..8usize).zip(blocks_of_8(f).zip(halves)) {
                let mut x = load_rows(block);
                for (half, zetas) in x.as_chunks_mut::<4>().0.iter_mut().zip(halves) {
                    let [len1a, len1b, len2] = lanes(zetas);
                    transpose(half);
                    inverse_ntt_layer::<1>(half, &[len1a, len1b]);
                    inverse_ntt_layer::<2>(half, &[len2]);
                    transpose(half);
                }
                inverse_ntt_layer::<1>(
                    &mut x,
                    &splat_zetas::<4>(60usize.wrapping_sub(b << 2), true),
                );
                inverse_ntt_layer::<2>(
                    &mut x,
                    &splat_zetas::<2>(30usize.wrapping_sub(b << 1), true),
                );
                inverse_ntt_layer::<4>(&mut x, &splat_zetas::<1>(15usize.wrapping_sub(b), false));
                store_rows(&x, block);
            }
            // 2^64 / 256 mod q.
            let f_scale = splat(41978);
            let f_scale_qinv = times_qinv(f_scale);
            for c in 0..8 {
                let mut x = column(f, c);
                inverse_ntt_layer::<1>(&mut x, &splat_zetas::<4>(4, true));
                inverse_ntt_layer::<2>(&mut x, &splat_zetas::<2>(2, true));
                inverse_ntt_layer::<4>(&mut x, &splat_zetas::<1>(1, false));
                for row in &mut x {
                    *row = caddq(fqmul(*row, f_scale, f_scale_qinv));
                }
                set_column(f, c, &x);
            }
        }
    };
}

pub(super) use ntt4;
