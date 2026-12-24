//! IEEE-754 binary64 on integers, from the reference's `flr_emu.rs`:
//! correctly rounded (ties to even) add, mul, div and sqrt over the values
//! FN-DSA uses (no denormals, infinities or NaNs), in constant time.
//! Rounding after every operation and no fused multiply-add keep it bit
//! for bit equal to hardware binary64, which the KATs rely on.

use crate::platform::ct::opaque;

#[derive(Clone, Copy, Default)]
pub(super) struct Flr(u64);

const M63: u64 = 0x7fff_ffff_ffff_ffff;
const M52: u64 = 0x000f_ffff_ffff_ffff;
/// The `make` exponent that encodes a zero.
const ZERO_EXP: i32 = -1076;

const fn lo32(x: u64) -> u32 {
    let [b0, b1, b2, b3, ..] = x.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

const fn widen(x: u32) -> u64 {
    let [b0, b1, b2, b3] = x.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, 0, 0, 0, 0])
}

/// All ones if the `i32` is negative, as a `u64`.
const fn sign_mask(x: i32) -> u64 {
    widen((x >> 31).cast_unsigned()) | widen((x >> 31).cast_unsigned()) << 32
}

/// A secret shift count, behind a barrier: LLVM otherwise vectorises the
/// arithmetic around it into double-domain masks and `movmskpd` tests.
fn count(n: u32) -> u32 {
    lo32(opaque(widen(n)))
}

/// Whether to round `m >> 2` up, for `m` with a sticky low bit: ties to even.
const fn round_up(m: u64) -> u64 {
    (m >> 1) & (m | m >> 2) & 1
}

/// Leading zeros of a nonzero `x`, by masks (BSR and BSF are not
/// constant time everywhere).
const fn lzcnt_nz(x: u64) -> u32 {
    #[expect(
        clippy::many_single_char_names,
        reason = "the reference's names, for review side by side"
    )]
    const fn step(x: u32, n: u32, c: u32) -> (u32, u32) {
        let y = x.wrapping_shr(n);
        let m = y
            .wrapping_sub(1)
            .cast_signed()
            .wrapping_shr(n)
            .cast_unsigned();
        (y | (m & x), c.wrapping_add(n & m))
    }
    let y = x >> 32;
    let m = lo32(y.wrapping_sub(1) >> 32);
    let x = lo32(y) | (m & lo32(x));
    let (x, c) = step(x, 16, m & 32);
    let (x, c) = step(x, 8, c);
    let (x, c) = step(x, 4, c);
    let (x, c) = step(x, 2, c);
    c.wrapping_add(1u32.wrapping_sub(x >> 1))
}

/// `(m 2^k, e - k)` with `2^63 <= m 2^k < 2^64`; `(0, e - 63)` for zero.
fn norm64(m: u64, e: i32) -> (u64, i32) {
    let c = count(lzcnt_nz(m | 1));
    (m.wrapping_shl(c), e.wrapping_sub(c.cast_signed()))
}

/// Drops 9 bits of `m`, keeping a sticky low bit.
const fn sticky9(m: u64) -> u64 {
    (m | (m & 0x1ff).wrapping_add(0x1ff)) >> 9
}

/// `(m, 0)` for `m < 2^55`, or `(m / 2, 1)` with a sticky low bit for
/// `2^55 <= m < 2^56`. No shift by a secret count, as in [`count`].
fn halve_carry(m: u64) -> (u64, i32) {
    let carry = opaque(((m >> 55) & 1).wrapping_neg());
    let halved = m ^ ((m ^ (m >> 1)) & carry);
    (halved | (m & 1), (lo32(carry) & 1).cast_signed())
}

impl Flr {
    pub(super) const ZERO: Self = Self(0);
    pub(super) const ONE: Self = Self::constant(1 << 52, -52);

    /// `m 2^sc`, exactly, for `2^52 <= m < 2^53`.
    pub(super) const fn constant(m: u64, sc: i32) -> Self {
        let exp = widen(sc.wrapping_add(1075).cast_unsigned());
        Self(exp << 52 | m & M52)
    }

    /// `(-1)^s 2^e m` for `2^54 <= m < 2^55` (sticky low bit), rounded:
    /// the reference's `make`. Only `s`'s low bit counts.
    const fn make(s: u64, e: i32, m: u64) -> Self {
        let exp = widen(e.wrapping_add(1076).cast_unsigned()) << 52;
        Self(
            (s << 63)
                .wrapping_add(exp)
                .wrapping_add(m >> 2)
                .wrapping_add(round_up(m)),
        )
    }

    /// [`Self::make`], also for `m = 0`.
    const fn make_z(s: u64, e: i32, m: u64) -> Self {
        let t = lo32(m >> 54).wrapping_neg();
        let e = e.wrapping_add(1076).cast_unsigned() & t;
        Self(
            (s << 63)
                .wrapping_add(widen(e) << 52)
                .wrapping_add(m >> 2)
                .wrapping_add(round_up(m)),
        )
    }

    /// `j 2^sc`, for `|j| < 2^63`.
    fn scaled(j: i64, sc: i32) -> Self {
        let s = (j >> 63).cast_unsigned();
        let j = (j.cast_unsigned() ^ s).wrapping_sub(s);
        let (m, e) = norm64(j, sc.wrapping_add(9));
        Self::make_z(s, e, sticky9(m))
    }

    pub(super) fn from_i32(j: i32) -> Self {
        let wide = widen(j.cast_unsigned()) | (sign_mask(j) & 0xffff_ffff_0000_0000);
        Self::scaled(wide.cast_signed(), 0)
    }

    pub(super) fn from_i64(j: i64) -> Self {
        Self::scaled(j, 0)
    }

    pub(super) const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub(super) const fn fneg(self) -> Self {
        Self(self.0 ^ 1 << 63)
    }

    pub(super) const fn half(self) -> Self {
        let x = self.0;
        let y = x.wrapping_sub(1 << 52);
        // Zero's exponent borrows into the sign: undo.
        Self(y.wrapping_add(((x ^ y) >> 11) & 1 << 52))
    }

    /// `self 2^63`; zero stays zero.
    const fn mul2p63(self) -> Self {
        let x = self.0;
        let d = (x & 0x7ff0_0000_0000_0000).wrapping_add(0x7ff0_0000_0000_0000);
        let d = (d.cast_signed() >> 11).cast_unsigned() & 63 << 52;
        Self(x.wrapping_add(d))
    }

    /// Divides each value by `2^e`, `1 <= e <= 9`, public.
    pub(super) fn slice_div2e(f: &mut [Self], e: u32) {
        let ee = widen(e) << 52;
        for x in f {
            let y = x.0.wrapping_sub(ee);
            let ov = ((x.0 ^ y).cast_signed() >> 11).cast_unsigned();
            x.0 = y.wrapping_add(ov & ee);
        }
    }

    /// The exponent field.
    const fn exponent(self) -> i32 {
        (lo32(self.0 >> 52) & 0x7ff).cast_signed()
    }

    /// The mantissa with its implicit bit, in `[2^62, 2^63)`.
    const fn mantissa62(self) -> u64 {
        ((self.0 << 10) | 1 << 62) & M63
    }

    /// Rounded to nearest, ties to even, for `|self| < 2^63`.
    #[expect(
        clippy::many_single_char_names,
        reason = "the reference's names, for review side by side"
    )]
    pub(super) fn rint(self) -> i64 {
        let m = self.mantissa62();
        let e = 1085i32.wrapping_sub(self.exponent());
        // A shift of 64 or more rounds to zero (zero included).
        let m = m & sign_mask(e.wrapping_sub(64));
        let e = e.cast_unsigned() & 63;
        let z = m.wrapping_shl(count(63u32.wrapping_sub(e)));
        let y = (z & 0x3fff_ffff_ffff_ffff).wrapping_add(0x3fff_ffff_ffff_ffff) >> 1;
        let x = m
            .wrapping_shr(count(e))
            .wrapping_add(round_up((z | y) >> 61));
        let s = (self.0.cast_signed() >> 63).cast_unsigned();
        (x ^ s).wrapping_sub(s).cast_signed()
    }

    /// Rounded toward minus infinity, for `|self| < 2^63`.
    pub(super) fn floor(self) -> i64 {
        let m = self.mantissa62();
        let s = self.0.cast_signed() >> 63;
        let x = (m.cast_signed() ^ s).wrapping_sub(s);
        let e = 1085i32.wrapping_sub(self.exponent());
        let e = (e | (63i32.wrapping_sub(e) >> 16)).cast_unsigned() & 63;
        x.wrapping_shr(count(e))
    }

    /// Rounded toward zero, for `|self| < 2^63`.
    pub(super) fn trunc(self) -> i64 {
        let m = self.mantissa62();
        let e = 1085i32.wrapping_sub(self.exponent());
        let e = (e | (63i32.wrapping_sub(e) >> 16)).cast_unsigned() & 63;
        let x = m.wrapping_shr(count(e)).cast_signed();
        let s = self.0.cast_signed() >> 63;
        (x ^ s).wrapping_sub(s)
    }

    pub(super) fn fadd(self, other: Self) -> Self {
        // x gets the larger magnitude (the positive one on a tie), so the
        // sum has x's sign and y only shifts right.
        let (x, y) = (self.0, other.0);
        let za = (x & M63).wrapping_sub(y & M63);
        let za = za | (za.wrapping_sub(1) & x);
        let m = (x ^ y) & (za.cast_signed() >> 63).cast_unsigned();
        let (x, y) = (x ^ m, y ^ m);

        // Mantissas in [2^55, 2^56) (0 for zero), unbiased exponents.
        let ex = lo32(x >> 52);
        let sx = ex >> 11;
        let ex = ex & 0x7ff;
        let xu = ((x & M52) << 3) | widen(ex.wrapping_add(0x7ff) >> 11) << 55;
        let ex = ex.cast_signed().wrapping_sub(1078);
        let ey = lo32(y >> 52);
        let sy = ey >> 11;
        let ey = ey & 0x7ff;
        let yu = ((y & M52) << 3) | widen(ey.wrapping_add(0x7ff) >> 11) << 55;
        let ey = ey.cast_signed().wrapping_sub(1078);

        // Shift y right, sticky; past 59 bits it is zero.
        let n = ex.wrapping_sub(ey);
        let yu = yu & sign_mask(n.wrapping_sub(60) >> 16);
        let n = count(n.cast_unsigned() & 63);
        let m = 1u64.wrapping_shl(n).wrapping_sub(1);
        let yu = (yu | (yu & m).wrapping_add(m)).wrapping_shr(n);

        let dm = widen(sx ^ sy).wrapping_neg();
        let zu = xu.wrapping_add(yu.wrapping_sub((yu << 1) & dm));
        let (zu, ez) = norm64(zu, ex);
        Self::make_z(widen(sx), ez.wrapping_add(9), sticky9(zu))
    }

    pub(super) fn fsub(self, other: Self) -> Self {
        self.fadd(other.fneg())
    }

    pub(super) fn fmul(self, other: Self) -> Self {
        // The 106-bit mantissa product in base 2^25 (32-bit products: a
        // 64x64 product is not constant time on every core).
        const M25: u32 = 0x01ff_ffff;
        let xu = (self.0 & M52) | 1 << 52;
        let yu = (other.0 & M52) | 1 << 52;
        let (x0, x1) = (lo32(xu) & M25, lo32(xu >> 25));
        let (y0, y1) = (lo32(yu) & M25, lo32(yu >> 25));
        let w = widen(x0).wrapping_mul(widen(y0));
        let (z0, z1) = (lo32(w) & M25, lo32(w >> 25));
        let w = widen(x1).wrapping_mul(widen(y0));
        let (z1, h) = (z1.wrapping_add(lo32(w) & M25), lo32(w >> 25));
        let w = widen(x0).wrapping_mul(widen(y1));
        let (z1, h) = (
            z1.wrapping_add(lo32(w) & M25),
            h.wrapping_add(lo32(w >> 25)),
        );
        let w = widen(x1).wrapping_mul(widen(y1));
        let zu = w.wrapping_add(widen(h.wrapping_add(z1 >> 25)));
        let z1 = z1 & M25;

        // To [2^54, 2^55) with a sticky low bit.
        let zu = zu | widen((z0 | z1).wrapping_add(M25) >> 25);
        let (zu, es) = halve_carry(zu);

        let (ex, ey) = (self.exponent(), other.exponent());
        let e = ex.wrapping_add(ey).wrapping_sub(2100).wrapping_add(es);
        let s = (self.0 ^ other.0) >> 63;
        // A zero operand: zero result.
        let dz = (ex.wrapping_sub(1) | ey.wrapping_sub(1)) >> 16;
        let e = e ^ (dz & (e ^ ZERO_EXP));
        let zu = zu & !sign_mask(dz);
        Self::make(s, e, zu)
    }

    pub(super) fn square(self) -> Self {
        self.fmul(self)
    }

    /// Division by a nonzero value.
    pub(super) fn fdiv(self, other: Self) -> Self {
        let mut xu = (self.0 & M52) | 1 << 52;
        let yu = (other.0 & M52) | 1 << 52;
        let mut q = 0u64;
        let mut i = 0u32;
        while i < 55 {
            let b = opaque((xu.wrapping_sub(yu) >> 63).wrapping_sub(1));
            xu = xu.wrapping_sub(b & yu);
            q |= b & 1;
            xu <<= 1;
            q <<= 1;
            i = i.wrapping_add(1);
        }
        q |= (xu | xu.wrapping_neg()) >> 63;
        let (q, es) = halve_carry(q);

        let (ex, ey) = (self.exponent(), other.exponent());
        let e = ex.wrapping_sub(ey).wrapping_sub(55).wrapping_add(es);
        let s = (self.0 ^ other.0) >> 63;
        // A zero dividend: zero result.
        let dz = ex.wrapping_sub(1) >> 16;
        let e = e ^ (dz & (e ^ ZERO_EXP));
        let dm = !sign_mask(dz);
        Self::make(s & dm, e, q & dm)
    }

    /// Square root of a value `>= 0` (or `-0`).
    #[expect(
        clippy::many_single_char_names,
        reason = "the reference's names, for review side by side"
    )]
    pub(super) fn sqrt(self) -> Self {
        let mut xu = (self.0 & M52) | 1 << 52;
        let ex = lo32(self.0 >> 52) & 0x7ff;
        let e = ex.cast_signed().wrapping_sub(1023);
        // An odd exponent doubles the mantissa instead.
        xu = xu.wrapping_add(sign_mask((e & 1).wrapping_neg()) & xu);
        let mut e = e >> 1;
        xu <<= 1;
        let (mut q, mut s, mut r) = (0u64, 0u64, 1u64 << 53);
        let mut i = 0u32;
        while i < 54 {
            let t = s.wrapping_add(r);
            let b = opaque((xu.wrapping_sub(t) >> 63).wrapping_sub(1));
            s = s.wrapping_add((r << 1) & b);
            xu = xu.wrapping_sub(t & b);
            q = q.wrapping_add(r & b);
            xu <<= 1;
            r >>= 1;
            i = i.wrapping_add(1);
        }
        q <<= 1;
        q |= (xu | xu.wrapping_neg()) >> 63;
        e = e.wrapping_sub(54);
        q &= widen(ex.wrapping_add(0x7ff) >> 11).wrapping_neg();
        Self::make_z(0, e, q)
    }

    /// `2^63 ccs exp(-self)`, rounded, for `0 <= self < log 2` and
    /// `0 <= ccs <= 1`: FACCT's polynomial, in fixed point.
    pub(super) fn expm_p63(self, ccs: Self) -> u64 {
        const EXPM_COEFFS: [u64; 13] = [
            0x0000_0004_7411_83a3,
            0x0000_0036_548c_fc06,
            0x0000_024f_dcbf_140a,
            0x0000_171d_939d_e045,
            0x0000_d00c_f58f_6f84,
            0x0006_8068_1cf7_96e3,
            0x002d_82d8_305b_0fea,
            0x0111_1111_0e06_6fd0,
            0x0555_5555_5507_0f00,
            0x1555_5555_5581_ff00,
            0x4000_0000_0002_b400,
            0x7fff_ffff_ffff_4800,
            0x8000_0000_0000_0000,
        ];
        let z = self.mul2p63().trunc().cast_unsigned() << 1;
        let [first, rest @ ..] = EXPM_COEFFS;
        let y = rest.iter().fold(first, |y, &c| c.wrapping_sub(mulhi(z, y)));
        let z = ccs.mul2p63().trunc().cast_unsigned() << 1;
        mulhi(z, y)
    }
}

/// The high 64 bits of `z y`, from 32-bit products.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
const fn mulhi(z: u64, y: u64) -> u64 {
    let (z0, z1) = (widen(lo32(z)), z >> 32);
    let (y0, y1) = (widen(lo32(y)), y >> 32);
    let f = z0.wrapping_mul(y0);
    let a = z0.wrapping_mul(y1).wrapping_add(f >> 32);
    let b = z1.wrapping_mul(y0);
    (a >> 32)
        .wrapping_add(b >> 32)
        .wrapping_add(widen(lo32(a)).wrapping_add(widen(lo32(b))) >> 32)
        .wrapping_add(z1.wrapping_mul(y1))
}
