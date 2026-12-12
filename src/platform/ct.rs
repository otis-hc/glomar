//! Constant-time primitives.
//!
//! Secrets flow through [`Choice`] (a 0/1 byte) and masks, never through
//! `bool` or `if`. [`asm::value`] hides a value's origin from LLVM,
//! which otherwise may turn mask arithmetic back into a branch (as clang did
//! to Kyber, "Clangover").

use super::asm;

/// A secret bit, 0 or 1.
#[derive(Clone, Copy)]
pub(crate) struct Choice(u8);

impl Choice {
    /// `bit` should be 0 or 1; only its low bit is kept, so [`Self::mask`]
    /// is always `0` or `0xff`.
    #[inline]
    pub(crate) fn from_bit(bit: u8) -> Self {
        let [low, ..] = asm::value(u64::from(bit & 1)).to_le_bytes();
        Self(low)
    }

    /// 1 if `a == b`.
    #[inline]
    pub(crate) fn equal(a: u8, b: u8) -> Self {
        Self::is_zero(u64::from(a ^ b))
    }

    /// 1 if `x == 0`. `x` passes the barrier first: when it is an OR of
    /// words, LLVM otherwise fuses the test into a vector `movmskps`.
    #[inline]
    pub(crate) fn is_zero(x: u64) -> Self {
        let x = asm::value(x);
        let [low, ..] = (((x | x.wrapping_neg()) >> 63) ^ 1).to_le_bytes();
        Self::from_bit(low)
    }

    /// The bit, for mask arithmetic only: branch through [`Self::declassify`].
    pub(crate) const fn bit(self) -> u8 {
        self.0
    }

    /// `0xff` if 1, else `0`.
    pub(crate) const fn mask(self) -> u8 {
        0u8.wrapping_sub(self.0)
    }

    /// The bit as a `bool`, for a verdict the algorithm reveals anyway
    /// (see [`declassify`]).
    #[cfg_attr(all(glomar_audit, debug_assertions), track_caller)]
    #[inline]
    pub(crate) fn declassify(self) -> bool {
        let mut bit = self.0;
        declassify(&mut bit);
        asm::value(u64::from(bit)) == 1
    }
}

/// Marks a secret-derived value that the algorithm reveals (a signature
/// byte, a rejection verdict) as public for `tools/ct-audit`'s Valgrind run,
/// behind [`asm::clobber`]: `&mut`, so LLVM reloads `value` afterwards.
#[cfg(all(glomar_audit, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[cfg_attr(debug_assertions, track_caller)]
#[inline]
pub(crate) fn declassify<T: ?Sized>(value: &mut T) {
    #[cfg(all(debug_assertions, feature = "std"))]
    crate::audit::record_declassify(core::panic::Location::caller());
    super::valgrind::unpoison(value);
    asm::clobber(value);
}

/// Outside `tools/ct-audit`'s builds, the barrier alone: what ships is what
/// the audit saw, and LLVM cannot carry the masks behind `value` past it
/// into a branch.
#[cfg(not(all(glomar_audit, any(target_arch = "x86_64", target_arch = "aarch64"))))]
#[inline]
pub(crate) fn declassify<T: ?Sized>(value: &mut T) {
    asm::clobber(value);
}

/// 1 if `a == b`. The lengths are public; unequal lengths give 0.
pub(crate) fn bytes_equal(a: &[u8], b: &[u8]) -> Choice {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    let same = Choice::equal(diff, 0);
    if a.len() == b.len() {
        same
    } else {
        Choice::from_bit(0)
    }
}

/// `a == b` for public values. Not `==`, which calls `bcmp`, outside
/// asm-audit's reach; the barrier keeps the test scalar (no `vptest`).
pub(crate) fn public_equal(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && opaque(u64::from(diff)) == 0
}

/// Zeroes `bytes` unless `keep` is 1, without branching on it.
pub(crate) fn keep_or_wipe(bytes: &mut [u8], keep: Choice) {
    let mask = keep.mask();
    for b in bytes {
        *b &= mask;
    }
}

/// Constant-time selection.
pub(crate) trait Select: Copy {
    /// `b` if `choice` is 1, else `a`.
    fn select(a: &Self, b: &Self, choice: Choice) -> Self;
}

/// Constant-time table lookup.
pub(crate) trait Lookup: Copy {
    /// `get(&table[index])` for a secret `index < N`, by [`lookup_words`].
    fn lookup<T, const N: usize>(table: &[T; N], index: u8, get: impl Fn(&T) -> &Self) -> Self;
}

/// `words(&table[index])`, reading every word. They are gathered across the
/// entries, two at a time, and stored once: selecting entry by entry stores
/// the result unchanged until `index`, which deterministic memory encryption
/// shows (TEE.fail). More than two at a time spill, with the same effect.
#[inline]
pub(crate) fn lookup_words<T, const N: usize, const L: usize>(
    table: &[T; N],
    index: u8,
    words: impl Fn(&T) -> &[u64; L],
) -> [u64; L] {
    let mut out = [0; L];
    // Not `enumerate`, whose overflow check survives.
    let mut slots = out.iter_mut().zip(0..L);
    while let Some((low, j)) = slots.next() {
        let (mut a, mut b, mut left) = (0, 0, u64::from(index));
        for entry in table {
            let next = left.wrapping_sub(1);
            // The sign changes only from 0 to -1, at `index`.
            let mask = 0u64.wrapping_sub(asm::value((left ^ next) >> 63));
            left = next;
            // Opaque loads: strided across entries, LLVM gathers them
            // (VPGATHERDQ, GDS-exposed) on AVX-512.
            let entry = words(entry);
            a |= asm::value(entry.get(j).copied().unwrap_or(0)) & mask;
            b |= asm::value(entry.get(j | 1).copied().unwrap_or(0)) & mask;
        }
        *low = a;
        if let Some((high, _)) = slots.next() {
            *high = b;
        }
    }
    out
}

/// A secret bit `c` as `k = base + c` for an odd `base` that differs per
/// use: unlike `c`, or any fixed encoding of it, `k` never repeats, so its
/// stores show nothing under deterministic memory encryption (TEE.fail).
#[derive(Clone, Copy)]
pub(crate) struct Blinded {
    base: u64,
    k: u64,
}

impl Blinded {
    /// `bit`, blinded for use number `round`, which must not repeat.
    pub(crate) fn new(bit: u8, round: u64) -> Self {
        const K: u64 = 0x9e37_79b9_7f4a_7c15;
        let base = K.wrapping_add(round << 1);
        Self {
            base,
            k: asm::value(base.wrapping_add(u64::from(bit & 1))),
        }
    }
}

/// `(left, right)`, swapped if `bit` is 1, as `left + d bit` and
/// `right - d bit` for `d = right - left`.
///
/// A mask swap's `d & mask` is zero for one `bit` only; spilled, that shows
/// on the bus. Here every intermediate is `left + dk`, `right - dk` or
/// `d base`, never `d bit`, and barriers keep LLVM from reassociating back
/// to it. `imul` is data-independent (DOIT).
#[inline]
pub(crate) fn swap_word(left: u64, right: u64, bit: &Blinded) -> (u64, u64) {
    let diff = right.wrapping_sub(left);
    let (dk, d_base) = (diff.wrapping_mul(bit.k), diff.wrapping_mul(bit.base));
    (
        asm::value(left.wrapping_add(dk)).wrapping_sub(d_base),
        asm::value(right.wrapping_sub(dk)).wrapping_add(d_base),
    )
}

/// [`swap_word`] on words `$i` of the arrays `$left` and `$right`, unrolled:
/// at opt-level `s`, LLVM keeps a loop's counter branch in the kernel.
macro_rules! swap_words {
    ($left:expr, $right:expr, $bit:expr, [$($i:literal),+]) => {{
        let (mut left, mut right) = (*$left, *$right);
        $((left[$i], right[$i]) = $crate::platform::ct::swap_word(left[$i], right[$i], &$bit);)+
        (left, right)
    }};
}
pub(crate) use swap_words;

/// `x`, hidden from the optimiser so the loop around it stays scalar: LLVM
/// otherwise vectorises strided lane accesses into gathers, which are not in
/// Intel's DOIT list and leak through Gather Data Sampling.
#[inline]
pub(crate) fn opaque(x: u64) -> u64 {
    asm::value(x)
}

/// Whether every byte of `bytes` is zero, without data-dependent branches.
///
/// The result is meant to be public (e.g. "reject this key").
#[inline]
pub(crate) fn is_zero_public(bytes: &[u8]) -> bool {
    let acc = bytes.iter().fold(0u64, |acc, &b| acc | u64::from(b));
    asm::value(acc) == 0
}
