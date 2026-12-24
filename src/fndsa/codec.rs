//! Key and signature encodings: fixed-width signed bytes for `f`, `g` and
//! `F`, 14-bit values modulo `q` for `h`, and the signature's compressed
//! (Golomb-Rice) `s2`.

use super::mq::{Q, low_u16};

/// The largest `|s2_i|` a signature may hold.
pub(super) const B_INF: u32 = 840;

/// Writes `f`, `nbits` bits per value, to `d`; returns the bytes written.
/// `f.len() * nbits` is a multiple of 8.
pub(super) fn trim_i8_encode(f: &[i8], nbits: u32, d: &mut [u8]) -> usize {
    let mask = 1u32.wrapping_shl(nbits).wrapping_sub(1);
    let (mut acc, mut acc_len, mut written) = (0u32, 0u32, 0usize);
    let mut out = d.iter_mut();
    for &x in f {
        acc |= (u32::from(x.cast_unsigned()) & mask).wrapping_shl(acc_len);
        acc_len = acc_len.wrapping_add(nbits);
        while acc_len >= 8 {
            if let Some(o) = out.next() {
                *o = acc.to_le_bytes()[0];
                written = written.wrapping_add(1);
            }
            acc >>= 8;
            acc_len = acc_len.wrapping_sub(8);
        }
    }
    written
}

/// Reads `f.len()` values of `nbits` bits from `d`; returns the bytes
/// read and a word that is nonzero if a value is `-2^(nbits - 1)`, or
/// `None` if `d` is short. Runs in constant time in the values.
pub(super) fn trim_i8_decode(d: &[u8], f: &mut [i8], nbits: u32) -> Option<(usize, u32)> {
    let needed = f.len().wrapping_mul(nbits.try_into().ok()?) >> 3;
    let d = d.get(..needed)?;
    let mask = 1u32.wrapping_shl(nbits).wrapping_sub(1);
    let sign = 1u32.wrapping_shl(nbits.wrapping_sub(1));
    let (mut acc, mut acc_len, mut bad) = (0u32, 0u32, 0u32);
    let mut out = f.iter_mut();
    for &b in d {
        acc |= u32::from(b).wrapping_shl(acc_len);
        acc_len = acc_len.wrapping_add(8);
        while acc_len >= nbits {
            let w = acc & mask;
            acc = acc.wrapping_shr(nbits);
            acc_len = acc_len.wrapping_sub(nbits);
            let w = w | (w & sign).wrapping_neg();
            let diff = w ^ sign.wrapping_neg();
            bad |= ((diff | diff.wrapping_neg()) >> 31) ^ 1;
            if let Some(o) = out.next() {
                *o = w.to_le_bytes()[0].cast_signed();
            }
        }
    }
    Some((needed, bad))
}

/// Writes `h`, in external form, as 14-bit values; `h.len()` is a
/// multiple of 4. Returns the bytes written.
pub(super) fn modq_encode(h: &[u16], d: &mut [u8]) -> usize {
    let (quads, _) = h.as_chunks::<4>();
    let (out, _) = d.as_chunks_mut::<7>();
    let mut written = 0usize;
    for (o, &[x0, x1, x2, x3]) in out.iter_mut().zip(quads) {
        let x = u64::from(x0) | u64::from(x1) << 14 | u64::from(x2) << 28 | u64::from(x3) << 42;
        let [b0, b1, b2, b3, b4, b5, b6, _] = x.to_le_bytes();
        *o = [b0, b1, b2, b3, b4, b5, b6];
        written = written.wrapping_add(7);
    }
    written
}

/// Reads `h.len()` 14-bit values from all of `d`; `None` unless `d` is
/// exactly that long and every value is below `q`.
pub(super) fn modq_decode(d: &[u8], h: &mut [u16]) -> Option<()> {
    let (quads, rest) = h.as_chunks_mut::<4>();
    let (bytes, tail) = d.as_chunks::<7>();
    if !rest.is_empty() || !tail.is_empty() || bytes.len() != quads.len() {
        return None;
    }
    let mut valid = 0xffff_u32;
    for (q, &[b0, b1, b2, b3, b4, b5, b6]) in quads.iter_mut().zip(bytes) {
        let x = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, 0]);
        for (k, h) in (0..4u32).zip(q) {
            let [v0, v1, ..] = x.wrapping_shr(k.wrapping_mul(14)).to_le_bytes();
            let v = u32::from(u16::from_le_bytes([v0, v1])) & 0x3fff;
            valid &= v.wrapping_sub(Q);
            *h = low_u16(v);
        }
    }
    (valid & 0x8000 != 0).then_some(())
}

/// Compresses `s` into all of `d`, zero-padded; `false` if a value passes
/// [`B_INF`] or `d` is too short.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn comp_encode(s: &[i16], d: &mut [u8]) -> bool {
    let (mut acc, mut acc_len) = (0u32, 0u32);
    let mut out = d.iter_mut();
    for &x in s {
        let x = i32::from(x);
        let sw = (x >> 16).cast_unsigned();
        let w = (x.cast_unsigned() ^ sw).wrapping_sub(sw);
        if w > B_INF {
            return false;
        }
        // The sign, the low 7 bits, then the high bits in unary.
        acc |= ((sw & 1) | (w & 0x7f) << 1).wrapping_shl(acc_len);
        acc_len = acc_len.wrapping_add(8);
        let high = w >> 7;
        acc |= 1u32.wrapping_shl(acc_len.wrapping_add(high));
        acc_len = acc_len.wrapping_add(high).wrapping_add(1);
        while acc_len >= 8 {
            let Some(o) = out.next() else {
                return false;
            };
            *o = acc.to_le_bytes()[0];
            acc >>= 8;
            acc_len = acc_len.wrapping_sub(8);
        }
    }
    if acc_len > 0 {
        let Some(o) = out.next() else {
            return false;
        };
        *o = acc.to_le_bytes()[0];
    }
    out.for_each(|o| *o = 0);
    true
}

/// Decompresses all of `v` from `d`; `false` unless every value is
/// canonically encoded and at most [`B_INF`], and every unused bit of `d`
/// is zero, so each `v` has one encoding.
#[expect(
    clippy::many_single_char_names,
    reason = "the reference's names, for review side by side"
)]
pub(super) fn comp_decode(d: &[u8], v: &mut [i16]) -> bool {
    let (mut acc, mut acc_len) = (0u32, 0u32);
    let mut input = d.iter();
    for v in v {
        let Some(&b) = input.next() else {
            return false;
        };
        acc |= u32::from(b).wrapping_shl(acc_len);
        let (s, low) = (acc & 1, (acc >> 1) & 0x7f);
        acc >>= 8;
        // At most 6 zero bits come before the stop bit: one more byte.
        if acc == 0 {
            let Some(&b) = input.next() else {
                return false;
            };
            acc |= u32::from(b).wrapping_shl(acc_len);
            acc_len = acc_len.wrapping_add(8);
            if acc == 0 {
                return false;
            }
        }
        let tz = acc.trailing_zeros();
        let m = low.wrapping_add(tz << 7);
        if m > B_INF || (s == 1 && m == 0) {
            return false;
        }
        acc = acc.wrapping_shr(tz.wrapping_add(1));
        acc_len = acc_len.wrapping_sub(tz.wrapping_add(1));
        let sw = s.wrapping_neg();
        let [b0, b1, ..] = ((m ^ sw).wrapping_sub(sw)).to_le_bytes();
        *v = i16::from_le_bytes([b0, b1]);
    }
    acc == 0 && input.all(|&b| b == 0)
}
