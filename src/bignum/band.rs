//! Montgomery multiplication for moduli of `16k` or `16k + 8` limbs (RSA,
//! DSA and DH primes and moduli): operand scanning by bands of `b`, product
//! scanning within a band. Each band of `B` limbs of `b` takes
//! `t = (t + a * band + q * m) / 2^(64 B)`, its `B` quotient digits `q` made
//! in the band's first `B` columns. Every column of the band's middle holds
//! `2 B` products, and the triangles at its two ends are unrolled, so no
//! loop runs a varying number of times. On 64-bit targets only: with the
//! products in software, the unrolled code would add hundreds of KiB.

use super::Column;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use crate::platform::cpu::BignumTier;
use crate::platform::unroll;

/// Whether [`mont_mul`] takes a modulus of `len` limbs.
pub(super) const fn supports(len: usize) -> bool {
    len >= 16 && len.is_multiple_of(8)
}

/// `a * b / R mod m` into `out`, as long as `m`, for `a, b < m` and `m`'s
/// length [supported](supports). `out` must be zero.
pub(super) fn mont_mul(out: &mut [u64], a: &[u64], b: &[u64], m: &[u64], n0: u64) {
    dispatch(out, a, b, m, n0, false);
}

/// `a^2 / R mod m`, as [`mont_mul`]. Where both factors of a column come
/// from the same limbs of `a` (the first band's first columns, the last
/// band's last ones), each cross product is taken once and doubled: a
/// quarter fewer products at 16 limbs.
pub(super) fn mont_sqr(out: &mut [u64], a: &[u64], m: &[u64], n0: u64) {
    dispatch(out, a, a, m, n0, true);
}

fn dispatch(out: &mut [u64], a: &[u64], b: &[u64], m: &[u64], n0: u64, square: bool) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if let BignumTier::BignumBmi2(t) = BignumTier::get() {
        return bands_bmi2(t, out, a, b, m, n0, square);
    }
    bands(out, a, b, m, n0, square);
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
crate::platform::cpu::kernel! { BignumBmi2 =>
    fn bands_bmi2(out: &mut [u64], a: &[u64], b: &[u64], m: &[u64], n0: u64, square: bool) {
        bands_mulx(out, a, b, m, n0, square);
    }
}

/// Runs `$body` for each `$i < $b`, a constant in each copy; `$b` is at
/// most 16.
macro_rules! below {
    ($i:ident < $b:ident $body:block) => {
        unroll!($i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            if $i < $b $body
        })
    };
}

/// Adds column `$s` of `$x * $x`, `sum x_i x_j` over `i + j = s` with
/// `i, j < B`: each cross product once, doubled, then the square.
macro_rules! square_column {
    ($acc:expr, $x:expr, $s:expr) => {{
        let mut cross = Column::ZERO;
        below!(i < B {
            let j = $s.wrapping_sub(i);
            if i < j && j < B {
                cross.mac(limb($x, i), limb($x, j));
            }
        });
        $acc.add(cross.doubled());
        if $s & 1 == 0 {
            let half = limb($x, $s >> 1);
            $acc.mac(half, half);
        }
    }};
}

/// The kernel, as written and under `$attr`: a function with more target
/// features than its callee may not inline it, so each copy carries them.
macro_rules! kernel {
    ($(#[$attr:meta])* $bands:ident, $step:ident) => {
        /// The portable kernel; `square` says that `b` is `a`.
        $(#[$attr])*
        pub(super) fn $bands(
            out: &mut [u64],
            a: &[u64],
            b: &[u64],
            m: &[u64],
            n0: u64,
            square: bool,
        ) {
            let mut top = 0;
            let (wide, rest) = b.as_chunks::<16>();
            let last = wide.len().wrapping_sub(usize::from(rest.is_empty()));
            for (index, band) in wide.iter().enumerate() {
                let ends = [square && index == 0, square && index == last];
                $step(out, &mut top, (a, band), m, n0, ends);
            }
            if let Ok(band) = <&[u64; 8]>::try_from(rest) {
                $step(out, &mut top, (a, band), m, n0, [false, square]);
            }
            super::reduce_top(out, top, m);
        }

        /// One band: `t = (t + a * band + q * m) / 2^(64 B)` for `t` =
        /// `top` and `state`, below `2m`. `a`, `m` and `state` are as long,
        /// at least `B` limbs. `square_ends` says that `band` is `a`'s first
        /// `B` limbs, and its last.
        $(#[$attr])*
        fn $step<const B: usize>(
            state: &mut [u64],
            top: &mut u64,
            (a, band): (&[u64], &[u64; B]),
            m: &[u64],
            n0: u64,
            [square_head, square_tail]: [bool; 2],
        ) {
            let len = m.len();
            let (Some(a_head), Some(m_head), Some(&state_head)) =
                (a.first_chunk::<B>(), m.first_chunk::<B>(), state.first_chunk::<B>())
            else {
                return;
            };
            let mut digits = [0; B];
            let mut acc = Column::ZERO;
            // Columns `col < B` make `digits[col]`.
            below!(col < B {
                acc.add_limb(limb(&state_head, col));
                if square_head {
                    square_column!(acc, band, col);
                } else {
                    below!(row < B {
                        if row <= col {
                            acc.mac(limb(a_head, col.wrapping_sub(row)), limb(band, row));
                        }
                    });
                }
                below!(row < B {
                    if row < col {
                        acc.mac(limb(&digits, row), limb(m_head, col.wrapping_sub(row)));
                    }
                });
                let digit = acc.low_limb().wrapping_mul(n0);
                acc.mac(digit, limb(m_head, 0));
                if let Some(slot) = digits.get_mut(col) {
                    *slot = digit;
                }
                acc.shift();
            });
            // Columns `B <= c < len`: `a` and `m` from `c + 1 - B` to `c`.
            for c in B..len {
                acc.add_limb(limb(state, c));
                let start = c.wrapping_add(1).wrapping_sub(B);
                let (Some(aw), Some(mw)) = (window::<B>(a, start), window::<B>(m, start)) else {
                    continue;
                };
                below!(row < B {
                    let back = B.wrapping_sub(1).wrapping_sub(row);
                    acc.mac(limb(aw, back), limb(band, row));
                    acc.mac(limb(mw, back), limb(&digits, row));
                });
                if let Some(slot) = state.get_mut(c.wrapping_sub(B)) {
                    *slot = acc.shift();
                }
            }
            // Columns `len + k` for `k < B`, into `state`'s last `B` limbs,
            // and the top.
            let (Some(a_tail), Some(m_tail), Some(state_tail)) =
                (a.last_chunk::<B>(), m.last_chunk::<B>(), state.last_chunk_mut::<B>())
            else {
                return;
            };
            acc.add_limb(*top);
            below!(k < B {
                if square_tail {
                    square_column!(acc, band, k.wrapping_add(B));
                }
                below!(row < B {
                    if row > k {
                        let index = k.wrapping_add(B).wrapping_sub(row);
                        if !square_tail {
                            acc.mac(limb(a_tail, index), limb(band, row));
                        }
                        acc.mac(limb(m_tail, index), limb(&digits, row));
                    }
                });
                if let Some(slot) = state_tail.get_mut(k) {
                    *slot = acc.shift();
                }
            });
            *top = acc.shift();
        }
    };
}

kernel!(bands, step);
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
kernel!(
    #[target_feature(enable = "bmi2")]
    bands_mulx,
    step_mulx
);

impl Column {
    /// Adds `x` to the low limb.
    #[inline]
    fn add_limb(&mut self, x: u64) {
        self.add(Self([x, 0, 0]));
    }
}

/// `x[i]`, or 0 past its end.
#[inline]
fn limb(x: &[u64], i: usize) -> u64 {
    x.get(i).copied().unwrap_or(0)
}

/// `x[start..start + B]`.
#[inline]
fn window<const B: usize>(x: &[u64], start: usize) -> Option<&[u64; B]> {
    x.get(start..)?.first_chunk()
}
