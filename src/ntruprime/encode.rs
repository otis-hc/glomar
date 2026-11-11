//! The submission's encodings: `Encode` and `Decode` of lists mod `m`,
//! and the small, `R/q`, rounded and top polynomials built on them.

use super::arith::{Modulus, low_i16};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::x86;
use super::{P_MAX, Params, Poly};
use crate::platform::cpu::NtruPrimeTier;

/// `Encode` emits a byte whenever a pair's modulus reaches this.
const LIMIT: u32 = 1 << 14;
/// Pairing levels: `p <= 2^16`.
const MAX_LEVELS: usize = 16;

/// The bytes `Encode` emits for a pair of modulus `m`, and the modulus
/// left. The moduli are public, and so is this count.
const fn shrink(mut m: u32) -> (usize, u32) {
    let mut bytes = 0usize;
    while m >= LIMIT {
        m = m.wrapping_add(255) >> 8;
        bytes = bytes.wrapping_add(1);
    }
    (bytes, m)
}

/// One level of the pairing: `len` values, each mod `m` but the last,
/// which is mod `last` (they differ once a level had an odd length).
#[derive(Clone, Copy, Default)]
struct Level {
    len: usize,
    m: u32,
    last: u32,
}

impl Level {
    /// The modulus of pair `k`'s second value.
    const fn second(self, k: usize) -> u32 {
        if k.wrapping_mul(2).wrapping_add(2) == self.len {
            self.last
        } else {
            self.m
        }
    }

    /// The level above: pairs combined, an odd value out carried over.
    const fn up(self) -> Self {
        let (_, m) = shrink(self.m.wrapping_mul(self.m));
        let last = if self.len & 1 == 1 {
            self.last
        } else {
            shrink(self.m.wrapping_mul(self.last)).1
        };
        Self {
            len: self.len.wrapping_add(1) >> 1,
            m,
            last,
        }
    }

    /// The bytes every pair but the last emits.
    const fn pair_bytes(self) -> usize {
        shrink(self.m.wrapping_mul(self.m)).0
    }

    /// The bytes the whole level emits.
    const fn bytes(self) -> usize {
        let pairs = self.len >> 1;
        if pairs == 0 {
            return 0;
        }
        let last_pair = shrink(self.m.wrapping_mul(self.second(pairs.wrapping_sub(1)))).0;
        self.pair_bytes()
            .wrapping_mul(pairs.wrapping_sub(1))
            .wrapping_add(last_pair)
    }
}

fn get(r: &[u32], i: usize) -> u32 {
    r.get(i).copied().unwrap_or(0)
}

fn set(r: &mut [u32], i: usize, x: u32) {
    if let Some(slot) = r.get_mut(i) {
        *slot = x;
    }
}

fn byte(s: &[u8], i: usize) -> u32 {
    u32::from(s.get(i).copied().unwrap_or(0))
}

/// `Encode` of `r`, each value below `m`, into `out`, overwriting `r`.
/// Pairs of values become one value mod the product of their moduli, its
/// low bytes emitted until that modulus is below `2^14`, level after level
/// down to one value. Returns the number of bytes written.
fn encode(r: &mut [u32], m: u32, out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut emit = |mut x: u32, mut m: u32, limit: u32| {
        while m >= limit {
            let [low, ..] = x.to_le_bytes();
            if let Some(b) = out.get_mut(pos) {
                *b = low;
            }
            pos = pos.wrapping_add(1);
            x >>= 8;
            m = m.wrapping_add(255) >> 8;
        }
        x
    };
    let mut level = Level {
        len: r.len(),
        m,
        last: m,
    };
    while level.len > 1 {
        let pairs = level.len >> 1;
        for k in 0..pairs {
            let (r0, r1) = (
                get(r, k.wrapping_mul(2)),
                get(r, k.wrapping_mul(2).wrapping_add(1)),
            );
            let x = r0.wrapping_add(r1.wrapping_mul(level.m));
            set(r, k, emit(x, level.m.wrapping_mul(level.second(k)), LIMIT));
        }
        if level.len & 1 == 1 {
            set(r, pairs, get(r, level.len.wrapping_sub(1)));
        }
        level = level.up();
    }
    // The last value, until its modulus is 1.
    emit(get(r, 0), level.last, 2);
    pos
}

/// `Decode`, `encode`'s inverse, of `s` into `out`, each value mod `m`.
/// Out-of-range input still gives values below their moduli.
fn decode(s: &[u8], m: u32, out: &mut [u32]) {
    decode_on(NtruPrimeTier::get(), s, m, out);
}

fn decode_on(tier: NtruPrimeTier, s: &[u8], m: u32, out: &mut [u32]) {
    let mut levels = [Level::default(); MAX_LEVELS];
    let mut level = Level {
        len: out.len(),
        m,
        last: m,
    };
    // Top-down: each level's moduli and where its bytes start.
    let (mut depth, mut pos) = (0usize, 0usize);
    let mut starts = [0usize; MAX_LEVELS];
    while level.len > 1 && depth < MAX_LEVELS {
        if let (Some(slot), Some(start)) = (levels.get_mut(depth), starts.get_mut(depth)) {
            (*slot, *start) = (level, pos);
        }
        pos = pos.wrapping_add(level.bytes());
        level = level.up();
        depth = depth.wrapping_add(1);
    }
    let last = Modulus::new(low_u16(level.last));
    let top = match level.last {
        0 | 1 => 0,
        2..=256 => byte(s, pos),
        _ => byte(s, pos) | (byte(s, pos.wrapping_add(1)) << 8),
    };
    set(out, 0, last.divmod(top).1);

    // Bottom-up, each level in place: pair k from value k, last pair first.
    for (&level, &start) in levels.iter().zip(&starts).take(depth).rev() {
        let pairs = level.len >> 1;
        if level.len & 1 == 1 {
            set(out, level.len.wrapping_sub(1), get(out, pairs));
        }
        let (m, step) = (Modulus::new(low_u16(level.m)), level.pair_bytes());
        let last = Modulus::new(low_u16(level.second(pairs.wrapping_sub(1))));
        let pair = |out: &mut [u32], k: usize, second: Modulus| {
            let at = start.wrapping_add(k.wrapping_mul(step));
            let (bytes, _) = shrink(m.get().wrapping_mul(second.get()));
            let (low, shift) = match bytes {
                0 => (0, 0),
                1 => (byte(s, at), 8),
                _ => (byte(s, at) | (byte(s, at.wrapping_add(1)) << 8), 16),
            };
            let x = low.wrapping_add(get(out, k) << shift);
            let (high, r0) = m.divmod(x);
            set(out, k.wrapping_mul(2), r0);
            set(
                out,
                k.wrapping_mul(2).wrapping_add(1),
                second.divmod(high).1,
            );
        };
        // The last pair first: its second value may have its own modulus.
        let Some(uniform) = pairs.checked_sub(1) else {
            continue;
        };
        pair(out, uniform, last);
        let left = match tier {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            NtruPrimeTier::NtruPrimeAvx2(t) => {
                x86::decode_pairs(t, s, start, step, m, out, uniform)
            }
            NtruPrimeTier::SoftNtruPrime(_) => uniform,
        };
        for k in (0..left).rev() {
            pair(out, k, m);
        }
    }
}

const fn low_u16(x: u32) -> u16 {
    let [b0, b1, ..] = x.to_le_bytes();
    u16::from_le_bytes([b0, b1])
}

impl Params {
    /// `(q + 2) / 3`, the rounded values' modulus.
    const fn rounded_m(&self) -> u32 {
        Modulus::new(3)
            .divmod_public(self.q.get().wrapping_add(2))
            .0
    }

    fn q12_u32(&self) -> u32 {
        u32::from(self.q12.cast_unsigned())
    }

    /// `Small_encode`: four coefficients a byte, each plus 1.
    pub(super) fn small_encode(&self, f: &Poly, out: &mut [u8]) {
        let (whole, rest) = f.get(..self.p).unwrap_or_default().as_chunks::<4>();
        let pack = |chunk: &[i16]| {
            chunk.iter().rev().fold(0, |acc, &x| {
                let [x, _] = x.wrapping_add(1).to_le_bytes();
                (acc << 2) | x
            })
        };
        let chunks = whole.iter().map(<[i16; 4]>::as_slice).chain(Some(rest));
        for (b, chunk) in out.iter_mut().zip(chunks) {
            *b = pack(chunk);
        }
    }

    /// `Small_decode`.
    pub(super) fn small_decode(&self, s: &[u8], f: &mut Poly) {
        let bits = s.iter().flat_map(|&b| [b, b >> 2, b >> 4, b >> 6]);
        for (x, b) in f.iter_mut().take(self.p).zip(bits) {
            *x = i16::from(b & 3).wrapping_sub(1);
        }
    }

    /// `Rq_encode`. Returns the bytes written, [`Params::rq_len`].
    pub(super) fn rq_encode(&self, f: &Poly, out: &mut [u8]) -> usize {
        let mut r = [0; P_MAX];
        let r = r.get_mut(..self.p).unwrap_or_default();
        for (r, &x) in r.iter_mut().zip(f) {
            *r = u32::from(x.cast_unsigned()).wrapping_add(self.q12_u32()) & 0xffff;
        }
        encode(r, self.q.get(), out)
    }

    /// `Rq_decode`.
    pub(super) fn rq_decode(&self, s: &[u8], f: &mut Poly) {
        let mut r = [0; P_MAX];
        let r = r.get_mut(..self.p).unwrap_or_default();
        decode(s, self.q.get(), r);
        for (x, &r) in f.iter_mut().zip(&*r) {
            *x = low_i16(r.cast_signed()).wrapping_sub(self.q12);
        }
    }

    /// `Rounded_encode`, of multiples of 3. Returns the bytes written.
    pub(super) fn rounded_encode(&self, f: &Poly, out: &mut [u8]) -> usize {
        let mut r = [0; P_MAX];
        let r = r.get_mut(..self.p).unwrap_or_default();
        for (r, &x) in r.iter_mut().zip(f) {
            // (x + q12) / 3, exact.
            let shifted = i32::from(x).wrapping_add(i32::from(self.q12));
            *r = (shifted.wrapping_mul(10923) >> 15).cast_unsigned();
        }
        encode(r, self.rounded_m(), out)
    }

    /// `Rounded_decode`.
    pub(super) fn rounded_decode(&self, s: &[u8], f: &mut Poly) {
        let mut r = [0; P_MAX];
        let r = r.get_mut(..self.p).unwrap_or_default();
        decode(s, self.rounded_m(), r);
        for (x, &r) in f.iter_mut().zip(&*r) {
            *x = low_i16(r.cast_signed())
                .wrapping_mul(3)
                .wrapping_sub(self.q12);
        }
    }
}

#[cfg(test)]
pub(super) fn encode_for_test(r: &mut [u32], m: u32, out: &mut [u8]) -> usize {
    encode(r, m, out)
}

#[cfg(test)]
pub(super) fn decode_for_test(tier: NtruPrimeTier, s: &[u8], m: u32, out: &mut [u32]) {
    decode_on(tier, s, m, out);
}
