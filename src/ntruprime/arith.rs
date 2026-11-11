//! Arithmetic mod 3 and mod `q`, and in `R = Z[x] / (x^p - x - 1)`: the
//! reference's `F3`, `Fq`, `R3` and `Rq` functions. Reduction multiplies
//! by a reciprocal, as the reference's `uint32_divmod_uint14` does: `/` and
//! `%` are variable time.

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::x86;
use super::{P_MAX, Params, Poly};
use crate::platform::cpu::NtruPrimeTier;
use crate::platform::ct::opaque;

/// A modulus `0 < m < 2^14`, with `v = floor(2^31 / m)`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Modulus {
    m: u32,
    v: u32,
    /// `2^31 mod m`, which [`Self::rem_signed`] subtracts.
    bias: u32,
}

const THREE: Modulus = Modulus::new(3);

impl Modulus {
    pub(super) const fn new(m: u16) -> Self {
        let m = widen16(m);
        // floor(2^31 / m) by long division.
        let (mut v, mut rem, mut bit) = (0u32, 0u32, 32u32);
        while bit > 0 {
            bit = bit.wrapping_sub(1);
            rem = (rem << 1) | if bit == 31 { 1 } else { 0 };
            if rem >= m {
                rem = rem.wrapping_sub(m);
                v |= 1 << bit;
            }
        }
        let modulus = Self { m, v, bias: 0 };
        let (_, bias) = modulus.divmod_public(1 << 31);
        Self { bias, ..modulus }
    }

    pub(super) const fn get(self) -> u32 {
        self.m
    }

    /// `floor(2^31 / m)`.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub(super) const fn reciprocal(self) -> u32 {
        self.v
    }

    /// `(x / m, x mod m)`: `uint32_divmod_uint14`.
    pub(super) fn divmod(self, x: u32) -> (u32, u32) {
        let (quotient, x) = self.estimate(x);
        let mask = sign_mask(x);
        (quotient.wrapping_add(mask), x.wrapping_add(mask & self.m))
    }

    /// [`Self::divmod`] of a public `x`, in constants.
    pub(super) const fn divmod_public(self, x: u32) -> (u32, u32) {
        let (quotient, x) = self.estimate(x);
        let mask = 0u32.wrapping_sub(x >> 31);
        (quotient.wrapping_add(mask), x.wrapping_add(mask & self.m))
    }

    /// `x / m + 1` and `x mod m - m`, which `divmod` adds `m` back to if it
    /// went negative.
    const fn estimate(self, mut x: u32) -> (u32, u32) {
        let (m, v) = (self.m, self.v);
        // Two estimates, each within m of the remainder after the last.
        let mut quotient = high31(x, v);
        x = x.wrapping_sub(quotient.wrapping_mul(m));
        let part = high31(x, v);
        x = x.wrapping_sub(part.wrapping_mul(m));
        quotient = quotient.wrapping_add(part).wrapping_add(1);
        (quotient, x.wrapping_sub(m))
    }

    /// `x mod m`, in `[0, m)`: `int32_mod_uint14`.
    pub(super) fn rem_signed(self, x: i32) -> u32 {
        let (_, r) = self.divmod(x.cast_unsigned().wrapping_add(1 << 31));
        let r = r.wrapping_sub(self.bias);
        r.wrapping_add(sign_mask(r) & self.m)
    }
}

/// `-1` if `x`'s top bit is set, else `0`. Behind a barrier: from a plain
/// `0 - (x >> 31)`, LLVM branches on the bit for `AArch64` (`tbnz`).
fn sign_mask(x: u32) -> u32 {
    let [b0, b1, b2, b3, ..] = opaque(u64::from(x >> 31)).wrapping_neg().to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

/// `x v / 2^31`.
const fn high31(x: u32, v: u32) -> u32 {
    let [b0, b1, b2, b3, ..] = (widen32(x).wrapping_mul(widen32(v)) >> 31).to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

const fn widen16(x: u16) -> u32 {
    let [b0, b1] = x.to_le_bytes();
    u32::from_le_bytes([b0, b1, 0, 0])
}

const fn widen32(x: u32) -> u64 {
    let [b0, b1, b2, b3] = x.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, 0, 0, 0, 0])
}

pub(super) const fn low_i16(x: i32) -> i16 {
    let [b0, b1, ..] = x.to_le_bytes();
    i16::from_le_bytes([b0, b1])
}

/// `x` mod 3, in `{-1, 0, 1}`: `F3_freeze`.
pub(super) fn f3_freeze(x: i32) -> i16 {
    low_i16(THREE.rem_signed(x.wrapping_add(1)).cast_signed()).wrapping_sub(1)
}

/// `-1` if `x != 0`, else `0`.
pub(super) fn nonzero_mask(x: i32) -> i16 {
    let x = opaque(u64::from(x.cast_unsigned()));
    let [b0, b1, ..] = (0u64.wrapping_sub(x) >> 63).wrapping_neg().to_le_bytes();
    i16::from_le_bytes([b0, b1])
}

/// `-1` if `x < 0`, else `0`.
pub(super) fn negative_mask(x: i32) -> i16 {
    let x = opaque(u64::from(x.cast_unsigned()) >> 31);
    let [b0, b1, ..] = x.wrapping_neg().to_le_bytes();
    i16::from_le_bytes([b0, b1])
}

impl Params {
    /// `x` mod `q`, in `[-q12, q12]`: `Fq_freeze`.
    pub(super) fn freeze(&self, x: i32) -> i16 {
        let r = self.q.rem_signed(x.wrapping_add(i32::from(self.q12)));
        low_i16(r.cast_signed()).wrapping_sub(self.q12)
    }

    /// `1 / a` mod `q`, as `a^(q - 2)`: `Fq_recip`. Square and multiply,
    /// on the exponent's public bits.
    fn recip(&self, a: i16) -> i16 {
        let exponent = self.q.get().wrapping_sub(2);
        let mut power = 1;
        for bit in (0..16).rev() {
            power = self.freeze(i32::from(power).wrapping_mul(i32::from(power)));
            if (exponent >> bit) & 1 == 1 {
                power = self.freeze(i32::from(power).wrapping_mul(i32::from(a)));
            }
        }
        power
    }

    /// `x` reduced in `field`.
    fn reduce(&self, field: Field, x: i32) -> i16 {
        match field {
            Field::Three => f3_freeze(x),
            Field::Q => self.freeze(x),
        }
    }

    /// `f g` in `R`, unreduced, for small `g`: the first `p` of `out`.
    /// Summed in 32 bits and reduced once by the caller, where the reference
    /// reduces each product; `|f g| < 3 p q < 2^25`.
    fn convolve(&self, f: &Poly, g: &Poly, out: &mut [i32; P_MAX]) {
        let p = self.p;
        let g = g.get(..p).unwrap_or_default();
        out.fill(0);
        for (i, &fi) in f.iter().take(p).enumerate() {
            let fi = i32::from(fi);
            let add = |out: &mut [i32], g: &[i16]| {
                for (o, &gj) in out.iter_mut().zip(g) {
                    *o = o.wrapping_add(fi.wrapping_mul(i32::from(gj)));
                }
            };
            // x^(i + j) below x^p, then x^(p + k) = x^(k + 1) + x^k.
            let (low, high) = g.split_at(p.wrapping_sub(i).min(g.len()));
            add(out.get_mut(i..).unwrap_or_default(), low);
            add(out, high);
            add(out.get_mut(1..).unwrap_or_default(), high);
        }
    }

    /// `f = f g` in `R/q`, for `|f| <= q12` and `g` in `[-1, 2]`:
    /// `Rq_mult_small`.
    pub(super) fn rq_mult_small(&self, f: &mut Poly, g: &Poly) {
        self.mult(NtruPrimeTier::get(), Field::Q, f, g);
    }

    /// `f = f g` in `R/3`, for `f` in `[-1, 1]` and `g` in `[-1, 2]`:
    /// `R3_mult`.
    pub(super) fn r3_mult(&self, f: &mut Poly, g: &Poly) {
        self.mult(NtruPrimeTier::get(), Field::Three, f, g);
    }

    /// `f = f g`, zero past `p`.
    pub(super) fn mult(&self, tier: NtruPrimeTier, field: Field, f: &mut Poly, g: &Poly) {
        match (tier, field) {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            (NtruPrimeTier::NtruPrimeAvx2(t), Field::Q) => {
                x86::mult_q(t, self.p, x86::Lanes::new(self.q), f, g);
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            (NtruPrimeTier::NtruPrimeAvx2(t), Field::Three) => x86::mult_3(t, self.p, f, g),
            (NtruPrimeTier::SoftNtruPrime(_), _) => {
                let mut product = [0; P_MAX];
                self.convolve(f, g, &mut product);
                for (f, &x) in f.iter_mut().zip(&product) {
                    *f = self.reduce(field, x);
                }
            }
        }
    }

    /// `(3 a mod q) mod 3` of each coefficient, for `|a| <= q12`: the start
    /// of `ZDecrypt`.
    pub(super) fn triple_mod3(&self, a: &mut Poly) {
        match NtruPrimeTier::get() {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            NtruPrimeTier::NtruPrimeAvx2(t) => x86::triple_mod3(t, x86::Lanes::new(self.q), a),
            NtruPrimeTier::SoftNtruPrime(_) => {
                for x in a.iter_mut() {
                    *x = f3_freeze(i32::from(self.freeze(i32::from(*x).wrapping_mul(3))));
                }
            }
        }
    }

    /// `a - (a mod 3)`, the nearest multiple of 3: `Round`.
    pub(super) fn round(&self, a: &mut Poly) {
        for x in a.iter_mut().take(self.p) {
            *x = x.wrapping_sub(f3_freeze(i32::from(*x)));
        }
    }

    /// `0` if `r` has `w` nonzero coefficients, else `-1`: `Weightw_mask`.
    pub(super) fn weight_mask(&self, r: &Poly) -> i16 {
        let weight = r
            .iter()
            .take(self.p)
            .fold(0i32, |n, &x| n.wrapping_add(i32::from(x & 1)));
        nonzero_mask(weight.wrapping_sub(i32::try_from(self.w).unwrap_or(0)))
    }

    /// `1 / g` in `R/3`; the mask is `0` if `g` is invertible, else `-1`:
    /// `R3_recip`.
    pub(super) fn r3_recip(&self, g: &Poly, out: &mut Poly) -> i16 {
        self.recip_divsteps(NtruPrimeTier::get(), Field::Three, g, out)
    }

    /// `1 / (3 f)` in `R/q`: `Rq_recip3`. Always succeeds for `f` nonzero.
    pub(super) fn rq_recip3(&self, f: &Poly, out: &mut Poly) -> i16 {
        self.recip_divsteps(NtruPrimeTier::get(), Field::Q, f, out)
    }

    /// Bernstein and Yang's constant-time inversion, shared by `R3_recip`
    /// and `Rq_recip3`: `out = r0 / input`, with `r0 = 1` mod 3 and
    /// `1 / 3` mod `q`.
    pub(super) fn recip_divsteps(
        &self,
        tier: NtruPrimeTier,
        field: Field,
        input: &Poly,
        out: &mut Poly,
    ) -> i16 {
        let reduce = |x| self.reduce(field, x);
        let steps = match (tier, field) {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            (NtruPrimeTier::NtruPrimeAvx2(t), Field::Q) => x86::divsteps_q(
                t,
                self.p,
                x86::Lanes::new(self.q),
                input,
                self.recip(3),
                reduce,
            ),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            (NtruPrimeTier::NtruPrimeAvx2(t), Field::Three) => x86::divsteps_3(t, self.p, input),
            (NtruPrimeTier::SoftNtruPrime(_), Field::Q) => {
                self.divsteps(input, self.recip(3), reduce)
            }
            (NtruPrimeTier::SoftNtruPrime(_), Field::Three) => self.divsteps(input, 1, reduce),
        };
        // In F3, `1 / f0 = f0`.
        let scale = i32::from(match field {
            Field::Three => steps.f0,
            Field::Q => self.recip(steps.f0),
        });
        for (o, &x) in out.iter_mut().zip(steps.v.iter().take(self.p).rev()) {
            *o = reduce(scale.wrapping_mul(i32::from(x)));
        }
        nonzero_mask(steps.delta)
    }

    /// The `2p - 1` division steps from `f = x^p - x - 1` and `g = input`,
    /// both reversed, `r = r0` and `v = 0`.
    ///
    /// Both steps are the reference's `Rq_recip3`, `g = f0 g - g0 f`. Mod 3
    /// the reference's `R3_recip` takes `g - (g0 / f0) f` instead, which
    /// is that times the unit `f0`; `g` and `r` scale together, so the
    /// inverse, and whether there is one, come out the same.
    fn divsteps(&self, input: &Poly, r0: i16, reduce: impl Fn(i32) -> i16) -> Divsteps {
        let len = self.p.wrapping_add(1);
        let mut polys = [[0; P_MAX + 1]; 4];
        let [f, g, v, r] = &mut polys;
        let (Some(f), Some(g), Some(v), Some(r)) = (
            f.get_mut(..len),
            g.get_mut(..len),
            v.get_mut(..len),
            r.get_mut(..len),
        ) else {
            return Divsteps::default();
        };
        for (i, x) in f.iter_mut().enumerate() {
            *x = if i == 0 {
                1
            } else if i.wrapping_add(1) >= self.p {
                -1
            } else {
                0
            };
        }
        for (x, &y) in g.iter_mut().take(self.p).rev().zip(input) {
            *x = y;
        }
        if let Some(x) = r.first_mut() {
            *x = r0;
        }

        let mut delta = 1i32;
        for _ in 1..self.p.wrapping_mul(2) {
            // v *= x.
            let mut carry = 0;
            for x in v.iter_mut() {
                (*x, carry) = (carry, *x);
            }
            let swap = negative_mask(delta.wrapping_neg()) & nonzero_mask(i32::from(first(g)));
            delta ^= i32::from(swap) & (delta ^ delta.wrapping_neg());
            delta = delta.wrapping_add(1);
            for (a, b) in f
                .iter_mut()
                .zip(g.iter_mut())
                .chain(v.iter_mut().zip(r.iter_mut()))
            {
                let diff = swap & (*a ^ *b);
                *a ^= diff;
                *b ^= diff;
            }

            let (f0, g0) = (i32::from(first(f)), i32::from(first(g)));
            for (gi, &fi) in g.iter_mut().zip(f.iter()) {
                *gi = reduce(
                    f0.wrapping_mul(i32::from(*gi))
                        .wrapping_sub(g0.wrapping_mul(i32::from(fi))),
                );
            }
            for (ri, &vi) in r.iter_mut().zip(v.iter()) {
                *ri = reduce(
                    f0.wrapping_mul(i32::from(*ri))
                        .wrapping_sub(g0.wrapping_mul(i32::from(vi))),
                );
            }
            // g /= x.
            let mut carry = 0;
            for x in g.iter_mut().rev() {
                (*x, carry) = (carry, *x);
            }
        }

        let mut steps = Divsteps {
            delta,
            f0: first(f),
            ..Divsteps::default()
        };
        for (o, &x) in steps.v.iter_mut().zip(v.iter()) {
            *o = x;
        }
        steps
    }
}

/// The ring a product or inverse is in: `R/3` or `R/q`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Field {
    Three,
    Q,
}

/// What the division steps leave: `delta`, `f`'s constant term and `v`,
/// reversed, `1 / input` up to the factor `f0` once `delta` is `0`.
pub(super) struct Divsteps {
    pub(super) delta: i32,
    pub(super) f0: i16,
    pub(super) v: [i16; P_MAX + 1],
}

impl Default for Divsteps {
    fn default() -> Self {
        Self {
            delta: 0,
            f0: 0,
            v: [0; P_MAX + 1],
        }
    }
}

fn first(x: &[i16]) -> i16 {
    x.first().copied().unwrap_or(0)
}
