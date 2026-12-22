//! Prime fields and scalar rings on fiat-crypto's verified arithmetic, for
//! the Weierstrass curves and edwards448's scalars.
//!
//! Every element is fully reduced: fiat's precondition for each input and its
//! postcondition for each output used here. Constant time, except where a
//! function says otherwise.

use crate::platform::ct::{Choice, Select};
use crate::platform::zeroize::{Zeroize, overwrite};

/// Arithmetic modulo a prime `m`, with big-endian encodings of `LEN` bytes.
pub(crate) trait Field: Copy + Select + Zeroize {
    const ZERO: Self;
    const ONE: Self;
    const LEN: usize;

    fn add(&self, rhs: &Self) -> Self;
    fn sub(&self, rhs: &Self) -> Self;
    fn mul(&self, rhs: &Self) -> Self;
    fn square(&self) -> Self;
    fn negate(&self) -> Self;
    fn is_zero(&self) -> Choice;

    /// `be` as an element, and whether it is `LEN` bytes encoding a value
    /// below `m`; the element is zero if not. Constant time.
    fn from_be_ct(be: &[u8]) -> (Self, Choice);

    /// [`Self::from_be_ct`], revealing only whether it succeeded.
    fn from_be(be: &[u8]) -> Option<Self> {
        let (x, valid) = Self::from_be_ct(be);
        valid.declassify().then_some(x)
    }

    /// The canonical encoding, into the first `LEN` bytes of `out`. `None`,
    /// writing nothing, if `out` is shorter.
    #[must_use]
    fn write_be(&self, out: &mut [u8]) -> Option<()>;

    /// The canonical encoding, in the first `LEN` bytes.
    fn to_be(&self) -> [u8; MAX_LEN] {
        const { assert!(Self::LEN <= MAX_LEN) };
        let mut out = [0; MAX_LEN];
        let _ = self.write_be(&mut out);
        out
    }

    /// `self^(m - 2)`: the inverse, or zero for zero.
    fn invert(&self) -> Self;

    /// Equality, for public values only.
    fn vartime_eq(&self, other: &Self) -> bool {
        crate::platform::ct::public_equal(&self.to_be(), &other.to_be())
    }
}

/// The scalars mod a group order `n`.
pub(crate) trait Scalar: Field {
    /// `x mod n` for a big-endian `x` below `2n`, of at most `LEN` bytes.
    fn reduce_be(be: &[u8]) -> Self;
}

/// The longest encoding of any field here (P-521's), in bytes.
pub(crate) const MAX_LEN: usize = 66;

/// `x^e` by fixed 4-bit windows from the top: constant time in `x`, not in
/// the exponent, which must be public.
pub(crate) fn pow<F: Field>(x: &F, e: &[u64]) -> F {
    let mut powers = [*x; 16];
    powers[0] = F::ONE;
    let mut power = *x;
    // Not `skip(2)`: at `opt-level = "z"` it divides by `size_of::<F>()`.
    for p in powers.get_mut(2..).unwrap_or_default() {
        power = power.mul(x);
        *p = power;
    }
    // `None` until the first nonzero window: no squarings of one.
    let mut acc: Option<F> = None;
    for word in e.iter().rev() {
        for shift in (0..64u32).step_by(4).rev() {
            acc = acc.map(|a| a.square().square().square().square());
            let window = usize::try_from(word.wrapping_shr(shift) & 0xf).unwrap_or(0);
            if let Some(p) = powers.get(window).filter(|_| window != 0) {
                acc = Some(acc.map_or(*p, |a| a.mul(p)));
            }
        }
    }
    power.zeroize();
    overwrite(&mut powers, [F::ZERO; 16]);
    acc.unwrap_or(F::ONE)
}

/// `x^(2^k) y`: one step of an addition chain.
pub(crate) fn square_mul<F: Field>(x: &F, k: u32, y: &F) -> F {
    (0..k).fold(*x, |x, _| x.square()).mul(y)
}

/// The width-`w` NAF of the scalar whose bit `i` is `bit(i)` (zero past its
/// end), little-endian: each digit zero or odd in `(-2^(w-1), 2^(w-1))`, and
/// any nonzero one followed by `w - 1` zeros. `N` must exceed the bit length;
/// `2 <= w <= 7`. Variable time.
pub(crate) fn wnaf<const N: usize>(w: u32, bit: impl Fn(u32) -> u8) -> [i8; N] {
    let (half, full) = (1u8 << (w.wrapping_sub(1) & 7), 1u8 << (w & 7));
    let mut naf = [0; N];
    let (mut i, mut carry) = (0u32, 0);
    while let Some(slot) = naf.get_mut(usize::try_from(i).unwrap_or(usize::MAX)) {
        let bits = (0..w)
            .rev()
            .fold(0u8, |window, j| (window << 1) | bit(i.wrapping_add(j)));
        let window = bits.wrapping_add(carry);
        if window & 1 == 0 {
            i = i.wrapping_add(1);
            continue;
        }
        carry = u8::from(window > half);
        *slot = i8::try_from(window).map_or(0, |d| {
            if window < half {
                d
            } else {
                d.wrapping_sub_unsigned(full)
            }
        });
        i = i.wrapping_add(w);
    }
    naf
}

/// Big-endian bytes, at most `8 * W` of them, as little-endian words.
///
/// Splits eight bytes at a time off the end: `rchunks` divides the length
/// by the chunk size, which LLVM leaves as a `div` at `opt-level = "z"`.
pub(crate) fn words_from_be<const W: usize>(be: &[u8]) -> [u64; W] {
    let mut words = [0; W];
    let mut rest = be;
    for word in &mut words {
        let (head, last) = rest.split_at(rest.len().saturating_sub(8));
        let mut bytes = [0; 8];
        for (b, &l) in bytes.iter_mut().rev().zip(last.iter().rev()) {
            *b = l;
        }
        *word = u64::from_be_bytes(bytes);
        rest = head;
    }
    words
}

/// Little-endian words as the big-endian bytes of `out`, at most `8 * W`,
/// split as in [`words_from_be`].
pub(crate) fn words_to_be<const W: usize>(words: &[u64; W], out: &mut [u8]) {
    let mut rest = out;
    for word in words {
        let current = core::mem::take(&mut rest);
        let (head, last) = current.split_at_mut(current.len().saturating_sub(8));
        for (o, &b) in last.iter_mut().rev().zip(word.to_be_bytes().iter().rev()) {
            *o = b;
        }
        rest = head;
    }
}

/// `x - m` and the final borrow, 1 exactly when `x < m`.
pub(crate) fn sub_borrow<const W: usize>(x: &[u64; W], m: &[u64; W]) -> ([u64; W], u8) {
    let mut out = [0; W];
    let mut borrow = 0;
    // The barriers keep the chain scalar; LLVM vectorises it otherwise.
    for ((o, &a), &b) in out.iter_mut().zip(x).zip(m) {
        let (d, b1) = crate::platform::ct::opaque(a).overflowing_sub(b);
        let (d, b2) = d.overflowing_sub(borrow);
        *o = d;
        borrow = crate::platform::ct::opaque(u64::from(b1) | u64::from(b2));
    }
    (out, u8::from(borrow == 1))
}

/// The bit length of `m`.
pub(crate) const fn bit_length<const W: usize>(m: &[u64; W]) -> usize {
    let mut bits = 0usize;
    let mut words: &[u64] = m;
    while let [rest @ .., top] = words {
        if bits > 0 {
            bits = bits.wrapping_add(64);
        } else {
            let mut word = *top;
            while word != 0 {
                word >>= 1;
                bits = bits.wrapping_add(1);
            }
        }
        words = rest;
    }
    bits
}

/// `x^-1 mod m` for `x < m`, or zero for zero, by binary GCD
/// ([`Modulus::invert`](crate::bignum::Modulus::invert)). Constant time in
/// `x`; `m` is a public odd prime of `bits` bits.
pub(crate) fn invert_mod<const W: usize>(x: &[u64; W], m: &[u64; W], bits: usize) -> [u64; W] {
    let modulus = crate::bignum::Modulus::new(m, bits);
    let (mut inverse, invertible) = modulus.invert(x);
    let keep = u64::from(invertible.bit()).wrapping_neg();
    let mut out = [0; W];
    for (o, &w) in out.iter_mut().zip(&inverse) {
        *o = w & keep;
    }
    inverse.zeroize();
    out
}

/// `(m >> 2) + 1`: for a prime `m ≡ 3 (mod 4)`, `(m + 1) / 4`, the exponent
/// of square roots.
pub(crate) const fn sqrt_exponent<const W: usize>(m: &[u64; W]) -> [u64; W] {
    let mut out = [0; W];
    let mut carry: u64 = 1;
    let (mut words, mut outs): (&[u64], &mut [u64]) = (m, &mut out);
    while let ([word, rest @ ..], [o, outs_rest @ ..]) = (words, outs) {
        let next = if let [next, ..] = rest { *next } else { 0 };
        let (sum, overflow) = ((*word >> 2) | (next << 62)).overflowing_add(carry);
        *o = sum;
        carry = if overflow { 1 } else { 0 };
        (words, outs) = (rest, outs_rest);
    }
    out
}

/// Big-endian bytes from hex, at compile time; a bad digit or length fails
/// the build.
pub(crate) const fn hex<const N: usize>(digits: &str) -> [u8; N] {
    /// The digit's value, or 16 if it is not a lowercase hex digit.
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c.wrapping_sub(b'0'),
            b'a'..=b'f' => c.wrapping_sub(b'a').wrapping_add(10),
            _ => 16,
        }
    }
    assert!(
        digits.len() == N.saturating_mul(2),
        "wrong number of hex digits"
    );
    let mut out = [0; N];
    let mut digits = digits.as_bytes();
    let mut bytes: &mut [u8] = &mut out;
    while let ([hi, lo, more @ ..], [byte, rest @ ..]) = (digits, bytes) {
        let (hi, lo) = (nibble(*hi), nibble(*lo));
        assert!(hi < 16 && lo < 16, "not a lowercase hex digit");
        *byte = hi.wrapping_shl(4) | lo;
        digits = more;
        bytes = rest;
    }
    out
}

/// `bytes` in reverse order, at compile time.
pub(crate) const fn reversed<const N: usize>(bytes: &[u8; N]) -> [u8; N] {
    let mut out = [0; N];
    let mut src: &[u8] = bytes;
    let mut dst: &mut [u8] = &mut out;
    while let ([first, more @ ..], [rest @ .., last]) = (src, dst) {
        *last = *first;
        src = more;
        dst = rest;
    }
    out
}

/// A [`Field`] (and, with `scalar`, a [`Scalar`]) named `$name` on fiat's
/// word-by-word Montgomery arithmetic, for `W` words and `$len`-byte
/// encodings. Expects fiat's functions and types in scope under the short
/// names `use`d by its callers. Inverts by [`invert_mod`] unless given an
/// `invert = f` for `f(&$name) -> $name`.
macro_rules! montgomery {
    ($name:ident, $words:literal, $len:literal, invert = $invert:path) => {
        $crate::field::montgomery!(@field $name, $words, $len; ; $invert);
    };
    ($name:ident, $words:literal, $len:literal $(, $scalar:ident)?) => {
        $crate::field::montgomery!(@field $name, $words, $len; $($scalar)?;);
    };
    (@invert $x:expr) => {{
        let mut plain = Plain([0; Self::MODULUS.len()]);
        from_montgomery(&mut plain, &$x.0);
        let bits = const { $crate::field::bit_length(&Self::MODULUS) };
        let inverse = $crate::field::invert_mod(&plain.0, &Self::MODULUS, bits);
        $crate::platform::zeroize::overwrite(&mut plain.0, [0; Self::MODULUS.len()]);
        Self::from_words(inverse)
    }};
    (@invert $x:expr, $invert:path) => {
        $invert($x)
    };
    (@field $name:ident, $words:literal, $len:literal; $($scalar:ident)?; $($invert:path)?) => {
        #[derive(Clone, Copy)]
        pub(crate) struct $name(Montgomery);

        impl $name {
            /// `m`, little-endian.
            pub(crate) const MODULUS: [u64; $words] = {
                let mut m = [0; $words + 1];
                msat(&mut m);
                match m.first_chunk::<$words>() {
                    Some(low) => *low,
                    None => [0; $words],
                }
            };

            /// `be` must encode a value below `m`.
            #[allow(dead_code, reason = "for constants, which only some rings have")]
            pub(crate) const fn from_be_unchecked(be: &[u8; $len]) -> Self {
                let mut words = [0; $words];
                from_bytes(&mut words, &$crate::field::reversed(be));
                let mut out = Montgomery([0; $words]);
                to_montgomery(&mut out, &Plain(words));
                Self(out)
            }

            /// The Montgomery form, as s2n-bignum takes it.
            #[allow(dead_code, reason = "s2n-bignum's operands, which only P-256 and P-384 are")]
            pub(crate) const fn to_montgomery_words(self) -> [u64; $words] {
                self.0.0
            }

            /// [`Self::to_montgomery_words`]'s inverse; `words` must be below `m`.
            #[allow(dead_code, reason = "s2n-bignum's results, which only P-256 and P-384 are")]
            pub(crate) const fn from_montgomery_words(words: [u64; $words]) -> Self {
                Self(Montgomery(words))
            }

            /// `words` must be below `m`.
            fn from_words(mut words: [u64; $words]) -> Self {
                let mut out = Montgomery([0; $words]);
                to_montgomery(&mut out, &Plain(words));
                $crate::platform::zeroize::overwrite(&mut words, [0; $words]);
                Self(out)
            }
        }

        impl $crate::field::Field for $name {
            const ZERO: Self = Self(Montgomery([0; $words]));
            const ONE: Self = {
                let mut one = Montgomery([0; $words]);
                set_one(&mut one);
                Self(one)
            };
            const LEN: usize = $len;

            #[inline(always)]
            fn add(&self, rhs: &Self) -> Self {
                let mut out = Montgomery([0; $words]);
                add(&mut out, &self.0, &rhs.0);
                Self(out)
            }

            #[inline(always)]
            fn sub(&self, rhs: &Self) -> Self {
                let mut out = Montgomery([0; $words]);
                sub(&mut out, &self.0, &rhs.0);
                Self(out)
            }

            #[inline(always)]
            fn mul(&self, rhs: &Self) -> Self {
                let mut out = Montgomery([0; $words]);
                mul(&mut out, &self.0, &rhs.0);
                Self(out)
            }

            #[inline(always)]
            fn square(&self) -> Self {
                let mut out = Montgomery([0; $words]);
                square(&mut out, &self.0);
                Self(out)
            }

            fn negate(&self) -> Self {
                let mut out = Montgomery([0; $words]);
                opp(&mut out, &self.0);
                Self(out)
            }

            fn is_zero(&self) -> $crate::platform::ct::Choice {
                let mut any = 0;
                nonzero(&mut any, &self.0.0);
                $crate::platform::ct::Choice::is_zero(any)
            }

            fn from_be_ct(be: &[u8]) -> (Self, $crate::platform::ct::Choice) {
                if be.len() != $len {
                    return (Self::ZERO, $crate::platform::ct::Choice::from_bit(0));
                }
                let mut words = $crate::field::words_from_be::<$words>(be);
                let (_, below) = $crate::field::sub_borrow(&words, &Self::MODULUS);
                let below = $crate::platform::ct::Choice::from_bit(below);
                // Zero unless below `m`, which fiat requires of its input.
                let mut kept = [0; $words];
                selectznz(&mut kept, below.bit(), &[0; $words], &words);
                $crate::platform::zeroize::overwrite(&mut words, [0; $words]);
                (Self::from_words(kept), below)
            }

            fn write_be(&self, out: &mut [u8]) -> Option<()> {
                let out = out.get_mut(..$len)?;
                let mut plain = Plain([0; $words]);
                from_montgomery(&mut plain, &self.0);
                $crate::field::words_to_be(&plain.0, out);
                $crate::platform::zeroize::overwrite(&mut plain.0, [0; $words]);
                Some(())
            }

            fn invert(&self) -> Self {
                $crate::field::montgomery!(@invert self $(, $invert)?)
            }
        }

        impl $crate::platform::ct::Select for $name {
            fn select(a: &Self, b: &Self, choice: $crate::platform::ct::Choice) -> Self {
                let mut out = [0; $words];
                selectznz(&mut out, choice.bit(), &a.0.0, &b.0.0);
                Self(Montgomery(out))
            }
        }

        impl $crate::platform::ct::Lookup for $name {
            fn lookup<T, const N: usize>(table: &[T; N], index: u8, get: impl Fn(&T) -> &Self) -> Self {
                Self(Montgomery($crate::platform::ct::lookup_words(table, index, |entry| &get(entry).0.0)))
            }
        }

        impl $crate::platform::zeroize::Zeroize for $name {
            fn zeroize(&mut self) {
                $crate::platform::zeroize::overwrite(&mut self.0.0, [0; $words]);
            }
        }

        $(
            $crate::field::montgomery!(@$scalar $name, $words);
        )?
    };
    (@scalar $name:ident, $words:literal) => {
        impl $crate::field::Scalar for $name {
            fn reduce_be(be: &[u8]) -> Self {
                let mut words = $crate::field::words_from_be::<$words>(be);
                let (mut reduced, below) = $crate::field::sub_borrow(&words, &Self::MODULUS);
                let mut out = [0; $words];
                selectznz(&mut out, $crate::platform::ct::Choice::from_bit(below).bit(), &reduced, &words);
                $crate::platform::zeroize::overwrite(&mut words, [0; $words]);
                $crate::platform::zeroize::overwrite(&mut reduced, [0; $words]);
                Self::from_words(out)
            }
        }
    };
}
pub(crate) use montgomery;

/// A [`Field`] named `$name` on fiat's unsaturated arithmetic, for `W` limbs,
/// `$len`-byte encodings and `$top`, the bits of the top byte below fiat's
/// input bound. Expects fiat's functions and types in scope under the short
/// names `use`d by its callers. Every element is tight-bounded, which fiat
/// requires of each input and guarantees of each output used here. Inverts
/// by [`invert_mod`] unless given an `invert = f`.
macro_rules! solinas {
    ($name:ident, $limbs:literal, $len:literal, $top:literal, invert = $invert:path) => {
        $crate::field::solinas!(@field $name, $limbs, $len, $top; $invert);
    };
    ($name:ident, $limbs:literal, $len:literal, $top:literal) => {
        $crate::field::solinas!(@field $name, $limbs, $len, $top; Self::invert_gcd);

        impl $name {
            /// `m`, little-endian: odd, so `(m - 1) | 1`.
            const MODULUS: [u64; $len >> 3] = {
                let mut minus_one = Loose([0; $limbs]);
                opp(&mut minus_one, &<Self as $crate::field::Field>::ONE.0);
                let le = carried(&minus_one).to_le();
                let mut words = [0; $len >> 3];
                let (mut bytes, mut out): (&[u8], &mut [u64]) = (&le, &mut words);
                let mut odd = 1;
                while let ([b0, b1, b2, b3, b4, b5, b6, b7, rest @ ..], [word, words @ ..]) = (bytes, out) {
                    *word = u64::from_le_bytes([*b0, *b1, *b2, *b3, *b4, *b5, *b6, *b7]) | odd;
                    (bytes, out, odd) = (rest, words, 0);
                }
                words
            };

            fn invert_gcd(&self) -> Self {
                use $crate::field::Field as _;
                let mut be = [0; $len];
                let _ = self.write_be(&mut be);
                let mut words = $crate::field::words_from_be(&be);
                let bits = const { $crate::field::bit_length(&Self::MODULUS) };
                let mut inverse = $crate::field::invert_mod(&words, &Self::MODULUS, bits);
                $crate::field::words_to_be(&inverse, &mut be);
                let out = Self::from_be_unchecked(&be);
                $crate::platform::zeroize::overwrite(&mut be, [0; $len]);
                $crate::platform::zeroize::overwrite(&mut words, [0; $len >> 3]);
                $crate::platform::zeroize::overwrite(&mut inverse, [0; $len >> 3]);
                out
            }
        }
    };
    (@field $name:ident, $limbs:literal, $len:literal, $top:literal; $invert:path) => {
        #[derive(Clone, Copy)]
        pub(crate) struct $name(Tight);

        const fn relaxed(tight: &Tight) -> Loose {
            let mut out = Loose([0; $limbs]);
            relax(&mut out, tight);
            out
        }

        const fn carried(loose: &Loose) -> $name {
            let mut out = Tight([0; $limbs]);
            carry(&mut out, loose);
            $name(out)
        }

        impl $name {
            /// `be` must encode a value below `m`.
            pub(crate) const fn from_be_unchecked(be: &[u8; $len]) -> Self {
                let mut out = Tight([0; $limbs]);
                from_bytes(&mut out, &$crate::field::reversed(be));
                Self(out)
            }

            /// The canonical little-endian encoding.
            const fn to_le(self) -> [u8; $len] {
                let mut out = [0; $len];
                to_bytes(&mut out, &self.0);
                out
            }
        }

        impl $crate::field::Field for $name {
            const ZERO: Self = Self(Tight([0; $limbs]));
            const ONE: Self = {
                let mut be = [0; $len];
                be[$len - 1] = 1;
                Self::from_be_unchecked(&be)
            };
            const LEN: usize = $len;

            fn add(&self, rhs: &Self) -> Self {
                let mut out = Loose([0; $limbs]);
                add(&mut out, &self.0, &rhs.0);
                carried(&out)
            }

            fn sub(&self, rhs: &Self) -> Self {
                let mut out = Loose([0; $limbs]);
                sub(&mut out, &self.0, &rhs.0);
                carried(&out)
            }

            fn mul(&self, rhs: &Self) -> Self {
                let mut out = Tight([0; $limbs]);
                carry_mul(&mut out, &relaxed(&self.0), &relaxed(&rhs.0));
                Self(out)
            }

            fn square(&self) -> Self {
                let mut out = Tight([0; $limbs]);
                carry_square(&mut out, &relaxed(&self.0));
                Self(out)
            }

            fn negate(&self) -> Self {
                let mut out = Loose([0; $limbs]);
                opp(&mut out, &self.0);
                carried(&out)
            }

            fn is_zero(&self) -> $crate::platform::ct::Choice {
                let mut le = self.to_le();
                let any = le.iter().fold(0, |acc, &b| acc | u64::from(b));
                $crate::platform::zeroize::overwrite(&mut le, [0; $len]);
                $crate::platform::ct::Choice::is_zero(any)
            }

            fn from_be_ct(be: &[u8]) -> (Self, $crate::platform::ct::Choice) {
                use $crate::platform::ct::Select as _;
                let Ok(be) = <&[u8; $len]>::try_from(be) else {
                    return (Self::ZERO, $crate::platform::ct::Choice::from_bit(0));
                };
                let mut le = $crate::field::reversed(be);
                // Anything above fiat's input bound, and `m` or more below
                // it, then fails to round-trip.
                let mut bounded = le;
                if let Some(top) = bounded.last_mut() {
                    *top &= $top;
                }
                let mut fe = Self::ZERO;
                from_bytes(&mut fe.0, &bounded);
                let canonical = $crate::platform::ct::bytes_equal(&fe.to_le(), &le);
                $crate::platform::zeroize::overwrite(&mut le, [0; $len]);
                $crate::platform::zeroize::overwrite(&mut bounded, [0; $len]);
                (Self::select(&Self::ZERO, &fe, canonical), canonical)
            }

            fn write_be(&self, out: &mut [u8]) -> Option<()> {
                let out = out.get_mut(..$len)?;
                let mut le = self.to_le();
                for (o, &b) in out.iter_mut().zip(le.iter().rev()) {
                    *o = b;
                }
                $crate::platform::zeroize::overwrite(&mut le, [0; $len]);
                Some(())
            }

            fn invert(&self) -> Self {
                $invert(self)
            }
        }

        impl $crate::platform::ct::Select for $name {
            fn select(a: &Self, b: &Self, choice: $crate::platform::ct::Choice) -> Self {
                let mut out = [0; $limbs];
                selectznz(&mut out, choice.bit(), &a.0.0, &b.0.0);
                Self(Tight(out))
            }
        }

        impl $crate::platform::ct::Lookup for $name {
            fn lookup<T, const N: usize>(table: &[T; N], index: u8, get: impl Fn(&T) -> &Self) -> Self {
                Self(Tight($crate::platform::ct::lookup_words(table, index, |entry| &get(entry).0.0)))
            }
        }

        impl $crate::platform::zeroize::Zeroize for $name {
            fn zeroize(&mut self) {
                $crate::platform::zeroize::overwrite(&mut self.0.0, [0; $limbs]);
            }
        }
    };
}
pub(crate) use solinas;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_and_byte_conversions_round_trip() {
        let be: [u8; 66] = core::array::from_fn(|_| rand::random());
        let words = words_from_be::<9>(&be);
        let mut back = [0; 66];
        words_to_be(&words, &mut back);
        assert_eq!(back, be);
        assert_eq!(words[8] >> 16, 0);
        assert_eq!(reversed(&reversed(&be)), be);
        assert_eq!(hex::<3>("00ab7f"), [0x00, 0xab, 0x7f]);
    }
}
