//! GF(16) (modulo `x^4 + x + 1`) and GF(256) (modulo the AES polynomial
//! `x^8 + x^4 + x^3 + x + 1`), as the specification's §2.1 fixes them.
//!
//! A vector packs its elements two per byte in GF(16), low nibble first,
//! and one per byte in GF(256). The kernels multiply vectors by scalars in
//! constant time: here bitsliced over 64-bit words, in the vector tiers
//! with 16-entry byte-shuffle tables built from the scalar in registers
//! ([`Field::table_scalars`]).

use crate::platform::array::copy;
use crate::platform::buffer::{blocks, blocks_mut};
use crate::platform::cpu::UovTier;
use crate::platform::ct::opaque;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Field {
    Gf16,
    Gf256,
}

impl Field {
    /// Bytes of `len` packed elements.
    pub(super) const fn bytes(self, len: usize) -> usize {
        match self {
            Self::Gf16 => len >> 1,
            Self::Gf256 => len,
        }
    }

    /// `a x`, in constant time.
    const fn xtime(self, a: u8) -> u8 {
        match self {
            Self::Gf16 => {
                let top = (a >> 3) & 1;
                ((a << 1) & 0x0f) ^ top ^ (top << 1)
            }
            Self::Gf256 => (a << 1) ^ (0u8.wrapping_sub(a >> 7) & 0x1b),
        }
    }

    /// `a b`, in constant time.
    pub(super) fn mul(self, a: u8, b: u8) -> u8 {
        let [low, ..] = self.mul_word(u64::from(a), &masks(b)).to_le_bytes();
        low
    }

    /// `a^-1`, or 0 for 0, in constant time: `a^14` or `a^254`.
    pub(super) fn inv(self, a: u8) -> u8 {
        let square = |x: u8| self.mul(x, x);
        let a2 = square(a);
        let a3 = self.mul(a2, a);
        match self {
            Self::Gf16 => self.mul(square(square(a3)), a2),
            Self::Gf256 => {
                let a12 = square(square(a3));
                let a240 = (0..4).fold(self.mul(a12, a3), |x, _| square(x));
                self.mul(a240, self.mul(a12, a2))
            }
        }
    }

    /// The scalars that make the vector tiers' two byte-shuffle tables of
    /// `c`: the table for index `i` sums `first[j]` (or `second[j]`) over
    /// the bits `j` set in `i`. GF(16): `c i` and `(c i) << 4`, for the low
    /// and high nibble of a byte; GF(256): `c i` and `c (i << 4)`.
    pub(super) fn table_scalars(self, c: u8) -> ([u8; 4], [u8; 4]) {
        let c = opaque_u8(c);
        let mut powers = [c; 8];
        let mut x = c;
        for p in powers.iter_mut().skip(1) {
            x = self.xtime(x);
            *p = x;
        }
        let [p0, p1, p2, p3, p4, p5, p6, p7] = powers;
        match self {
            Self::Gf16 => ([p0, p1, p2, p3], [p0 << 4, p1 << 4, p2 << 4, p3 << 4]),
            Self::Gf256 => ([p0, p1, p2, p3], [p4, p5, p6, p7]),
        }
    }

    /// Each element of the packed word `a` times the scalar whose bit masks
    /// are `m`.
    fn mul_word(self, mut a: u64, m: &[u64; 8]) -> u64 {
        let mut r = 0;
        match self {
            Self::Gf16 => {
                for &m in m.iter().take(4) {
                    r ^= a & m;
                    let top = (a >> 3) & 0x1111_1111_1111_1111;
                    a = ((a & 0x7777_7777_7777_7777) << 1) ^ top ^ (top << 1);
                }
            }
            Self::Gf256 => {
                for &m in m {
                    r ^= a & m;
                    let top = (a >> 7) & 0x0101_0101_0101_0101;
                    a = ((a & 0x7f7f_7f7f_7f7f_7f7f) << 1)
                        ^ top
                        ^ (top << 1)
                        ^ (top << 3)
                        ^ (top << 4);
                }
            }
        }
        r
    }
}

/// Element `i` of a packed vector; 0 past its end.
pub(super) fn get(field: Field, v: &[u8], i: usize) -> u8 {
    match field {
        Field::Gf16 => {
            let byte = v.get(i >> 1).copied().unwrap_or(0);
            byte.wrapping_shr(u32::from(i & 1 == 1) << 2) & 0x0f
        }
        Field::Gf256 => v.get(i).copied().unwrap_or(0),
    }
}

/// Sets element `i` of a packed vector to `x`, an element.
pub(super) fn set(field: Field, v: &mut [u8], i: usize, x: u8) {
    match field {
        Field::Gf16 => {
            if let Some(byte) = v.get_mut(i >> 1) {
                let shift = u32::from(i & 1 == 1) << 2;
                *byte = (*byte & 0xf0u8.wrapping_shr(shift)) | x.wrapping_shl(shift);
            }
        }
        Field::Gf256 => {
            if let Some(byte) = v.get_mut(i) {
                *byte = x;
            }
        }
    }
}

/// The first elements of a packed vector, one per byte.
pub(super) fn unpack(field: Field, out: &mut [u8], v: &[u8]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = get(field, v, i);
    }
}

/// `x` behind the optimiser's back, so arithmetic on it stays arithmetic.
fn opaque_u8(x: u8) -> u8 {
    let [low, ..] = opaque(u64::from(x)).to_le_bytes();
    low
}

/// All ones for each bit set in `c`.
fn masks(c: u8) -> [u64; 8] {
    let c = opaque(u64::from(c));
    [0, 1, 2, 3, 4, 5, 6, 7].map(|j: u32| (c.wrapping_shr(j) & 1).wrapping_neg())
}

/// `y += c x` over `y`'s length.
pub(super) fn axpy(tier: UovTier, field: Field, y: &mut [u8], x: &[u8], c: u8) {
    // The kernels pair the two tails: `x` must not run past `y`.
    let x = x.get(..y.len()).unwrap_or(x);
    match tier {
        #[cfg(target_feature = "sse2")]
        UovTier::UovAvx2(t) => super::x86::axpy_avx2(t, field, y, x, c),
        #[cfg(target_feature = "sse2")]
        UovTier::UovSsse3(t) => super::x86::axpy_ssse3(t, field, y, x, c),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        UovTier::UovNeon(t) => super::aarch64::axpy_neon(t, field, y, x, c),
        UovTier::SoftUov(_) => soft_axpy(field, y, x, c),
    }
}

/// `y_k += cs[k] x` for each `x.len()`-byte vector `y_k` of `ys`.
pub(super) fn outer(tier: UovTier, field: Field, ys: &mut [u8], x: &[u8], cs: &[u8]) {
    match tier {
        #[cfg(target_feature = "sse2")]
        UovTier::UovAvx2(t) => super::x86::outer_avx2(t, field, ys, x, cs),
        #[cfg(target_feature = "sse2")]
        UovTier::UovSsse3(t) => super::x86::outer_ssse3(t, field, ys, x, cs),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        UovTier::UovNeon(t) => super::aarch64::outer_neon(t, field, ys, x, cs),
        UovTier::SoftUov(_) => {
            for (y, &c) in blocks_mut(ys, x.len()).zip(cs) {
                soft_axpy(field, y, x, c);
            }
        }
    }
}

/// `y += sum_k cs[k] x_k` over the `y.len()`-byte vectors `x_k` of `xs`.
pub(super) fn combine(tier: UovTier, field: Field, y: &mut [u8], xs: &[u8], cs: &[u8]) {
    match tier {
        #[cfg(target_feature = "sse2")]
        UovTier::UovAvx2(t) => super::x86::combine_avx2(t, field, y, xs, cs),
        #[cfg(target_feature = "sse2")]
        UovTier::UovSsse3(t) => super::x86::combine_ssse3(t, field, y, xs, cs),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        UovTier::UovNeon(t) => super::aarch64::combine_neon(t, field, y, xs, cs),
        UovTier::SoftUov(_) => {
            for (x, &c) in blocks(xs, y.len()).zip(cs) {
                soft_axpy(field, y, x, c);
            }
        }
    }
}

fn soft_axpy(field: Field, y: &mut [u8], x: &[u8], c: u8) {
    let m = masks(c);
    let (ys, y_tail) = y.as_chunks_mut::<8>();
    let (xs, x_tail) = x.as_chunks::<8>();
    for (y, x) in ys.iter_mut().zip(xs) {
        let product = field.mul_word(u64::from_le_bytes(*x), &m);
        *y = (u64::from_le_bytes(*y) ^ product).to_le_bytes();
    }
    let mut last = [0; 8];
    copy(&mut last, x_tail);
    let product = field.mul_word(u64::from_le_bytes(last), &m).to_le_bytes();
    for (y, p) in y_tail.iter_mut().zip(product) {
        *y ^= p;
    }
}
