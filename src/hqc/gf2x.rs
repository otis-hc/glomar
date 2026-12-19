//! Multiplication in `GF(2)[X]/(X^n - 1)`: Karatsuba on 64-bit words, down
//! to schoolbook products of at most [`LEAF`] words by carry-less
//! multiplication (PCLMULQDQ, PMULL, or integer multiplies), or of at most
//! `x86::LEAF` with AVX2.

use super::{MAX_WORDS, Params, Poly};
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
use crate::platform::cpu;
use crate::platform::cpu::{ClmulTier, HqcTier};
use crate::polyval::soft;

/// Words up to which a schoolbook product beats another Karatsuba level.
const LEAF: usize = 16;

/// Karatsuba's scratch for `n` words: `2 ceil(n / 2)` at each level.
const fn scratch_len(mut n: usize) -> usize {
    let mut total = 0;
    while n > LEAF {
        n = n.wrapping_sub(n >> 1);
        total = n.wrapping_mul(2).wrapping_add(total);
    }
    total
}

/// `out = a b mod X^n - 1`.
pub(super) fn mul(p: &Params, tier: HqcTier, out: &mut Poly, a: &Poly, b: &Poly) {
    let words = p.words();
    let mut product = [0; 2 * MAX_WORDS];
    let mut scratch = [0; scratch_len(MAX_WORDS)];
    let (Some(a), Some(b), Some(product)) = (
        a.get(..words),
        b.get(..words),
        product.get_mut(..words << 1),
    ) else {
        return;
    };
    karatsuba(product, a, b, &mut scratch, Leaf::new(tier));
    // Bit `n + j` folds onto bit `j`.
    let shift = u32::try_from(p.n & 63).unwrap_or_default();
    let high = product.get(words.wrapping_sub(1)..).unwrap_or_default();
    for ((o, &low), pair) in out.iter_mut().zip(product.iter()).zip(high.windows(2)) {
        if let &[below, above] = pair {
            *o = low ^ below.wrapping_shr(shift) ^ above.wrapping_shl(64u32.wrapping_sub(shift));
        }
    }
    p.mask_top(out);
}

/// `r = a b`, `2 len` words for `a` and `b` of `len` words, with `scratch`
/// of `scratch_len(len)` words.
fn karatsuba(r: &mut [u64], a: &[u64], b: &[u64], scratch: &mut [u64], leaf: Leaf) {
    let n = a.len();
    if n <= leaf.max_len() {
        leaf.mul(r, a, b);
        return;
    }
    let half = n >> 1;
    let upper = n.wrapping_sub(half);
    let (Some((a0, a1)), Some((b0, b1)), Some((r0, r1)), Some((middle, rest))) = (
        a.split_at_checked(half),
        b.split_at_checked(half),
        r.split_at_mut_checked(half << 1),
        scratch.split_at_mut_checked(upper << 1),
    ) else {
        return;
    };

    // (a0 + a1)(b0 + b1), with the sums in `r1` until `a1 b1` replaces them.
    let Some((sum_a, sum_b)) = r1.split_at_mut_checked(upper) else {
        return;
    };
    for (s, (&hi, &lo)) in sum_a.iter_mut().zip(a1.iter().zip(a0.iter().chain([&0]))) {
        *s = hi ^ lo;
    }
    for (s, (&hi, &lo)) in sum_b.iter_mut().zip(b1.iter().zip(b0.iter().chain([&0]))) {
        *s = hi ^ lo;
    }
    karatsuba(middle, sum_a, sum_b, rest, leaf);
    karatsuba(r0, a0, b0, rest, leaf);
    karatsuba(r1, a1, b1, rest, leaf);

    // Minus `a0 b0` and `a1 b1`, added at `X^(64 half)`.
    for (m, (&low, &high)) in middle
        .iter_mut()
        .zip(r0.iter().chain([&0, &0]).zip(r1.iter()))
    {
        *m ^= low ^ high;
    }
    for (x, &m) in r.iter_mut().skip(half).zip(middle.iter()) {
        *x ^= m;
    }
}

/// `r = a b`, `2 len` words for `a` and `b` of `len` words, one word
/// product at a time.
#[inline]
fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64], clmul: impl Fn(u64, u64) -> (u64, u64)) {
    r.fill(0);
    for (i, &x) in a.iter().enumerate() {
        let Some(row) = r.get_mut(i..) else {
            return;
        };
        let mut carry = 0;
        for (out, &y) in row.iter_mut().zip(b) {
            let (low, high) = clmul(x, y);
            *out ^= low ^ carry;
            carry = high;
        }
        if let Some(out) = row.get_mut(b.len()) {
            *out ^= carry;
        }
    }
}

/// The carry-less multiplier for the leaves.
#[derive(Clone, Copy)]
enum Leaf {
    Soft,
    #[cfg(target_feature = "sse2")]
    Clmul(cpu::Clmul),
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    Pmull(cpu::Pmull),
    #[cfg(target_feature = "sse2")]
    Avx2(cpu::HqcAvx2),
}

impl From<ClmulTier> for Leaf {
    fn from(tier: ClmulTier) -> Self {
        match tier {
            ClmulTier::SoftClmul(_) => Self::Soft,
            #[cfg(target_feature = "sse2")]
            ClmulTier::Clmul(t) => Self::Clmul(t.narrow()),
            #[cfg(target_feature = "sse2")]
            ClmulTier::Vpclmul256(t) => Self::Clmul(t.narrow()),
            #[cfg(target_feature = "sse2")]
            ClmulTier::Vpclmul512(t) => Self::Clmul(t.narrow()),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            ClmulTier::Pmull(t) => Self::Pmull(t),
        }
    }
}

impl Leaf {
    fn new(tier: HqcTier) -> Self {
        match tier {
            #[cfg(target_feature = "sse2")]
            HqcTier::HqcAvx2(t) => Self::Avx2(t),
            HqcTier::SoftHqc(_) => ClmulTier::get().into(),
        }
    }

    const fn max_len(self) -> usize {
        match self {
            #[cfg(target_feature = "sse2")]
            Self::Avx2(_) => super::x86::LEAF,
            _ => LEAF,
        }
    }

    fn mul(self, r: &mut [u64], a: &[u64], b: &[u64]) {
        match self {
            Self::Soft => schoolbook(r, a, b, soft::clmul),
            #[cfg(target_feature = "sse2")]
            Self::Clmul(t) => x86::schoolbook(t, r, a, b),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            Self::Pmull(t) => aarch64::schoolbook(t, r, a, b),
            #[cfg(target_feature = "sse2")]
            Self::Avx2(t) => super::x86::mul_leaf(t, r, a, b),
        }
    }
}

#[cfg(target_feature = "sse2")]
mod x86 {
    use crate::platform::cpu;
    use crate::platform::simd::arch::_mm_clmulepi64_si128;
    use crate::polyval::soft::split;
    use crate::polyval::x86::{from_vector, to_vector};

    cpu::kernel! { Clmul =>
        pub(super) fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
            schoolbook_clmul(r, a, b);
        }
    }

    #[target_feature(enable = "pclmulqdq")]
    fn schoolbook_clmul(r: &mut [u64], a: &[u64], b: &[u64]) {
        super::schoolbook(r, a, b, |x, y| {
            let product =
                _mm_clmulepi64_si128::<0x00>(to_vector(u128::from(x)), to_vector(u128::from(y)));
            split(from_vector(product))
        });
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64 {
    use crate::platform::cpu;
    use crate::polyval::soft::split;
    use core::arch::aarch64::vmull_p64;

    cpu::kernel! { Pmull =>
        pub(super) fn schoolbook(r: &mut [u64], a: &[u64], b: &[u64]) {
            schoolbook_pmull(r, a, b);
        }
    }

    #[target_feature(enable = "aes")]
    fn schoolbook_pmull(r: &mut [u64], a: &[u64], b: &[u64]) {
        super::schoolbook(r, a, b, |x, y| split(vmull_p64(x, y)));
    }
}
