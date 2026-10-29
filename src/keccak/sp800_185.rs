//! SP 800-185 §2.3's encodings, absorbed straight into a sponge, and
//! cSHAKE's prefix (§3.3).

use super::sponge::{RATE_128, Sponge};

/// cSHAKE's domain separation and first padding bit: `00`, then pad10*1
/// (§3.3), where SHAKE has `1111`.
pub(crate) const CSHAKE_SUFFIX: u8 = 0x04;

const ZEROS: [u8; RATE_128] = [0; RATE_128];

/// `x` big-endian in its fewest bytes (at least one), and that count.
fn minimal_be(x: u128) -> ([u8; 16], usize) {
    let bytes = x.to_be_bytes();
    let n = bytes.iter().skip_while(|&&b| b == 0).count().max(1);
    (bytes, n)
}

/// `left_encode(x)`: the byte count, then `x` (§2.3.1).
fn left_encode<const R: usize>(sponge: &mut Sponge<R>, x: u128) {
    let (bytes, n) = minimal_be(x);
    let tail = bytes.get(16usize.wrapping_sub(n)..).unwrap_or_default();
    sponge.update(&[u8::try_from(n).unwrap_or(16)]);
    sponge.update(tail);
}

/// `right_encode(x)`: `x`, then the byte count (§2.3.1).
pub(crate) fn right_encode<const R: usize>(sponge: &mut Sponge<R>, x: u128) {
    let (bytes, n) = minimal_be(x);
    sponge.update(bytes.get(16usize.wrapping_sub(n)..).unwrap_or_default());
    sponge.update(&[u8::try_from(n).unwrap_or(16)]);
}

/// `bytepad(encode_string(s_1) || ... || encode_string(s_k), R)` (§2.3.2,
/// §2.3.3), with `R` the rate in bytes.
pub(crate) fn bytepad_strings<const R: usize>(sponge: &mut Sponge<R>, strings: &[&[u8]]) {
    // A fresh sponge or one at a block boundary: its buffer then counts the
    // bytes past the last whole block, with no division by `R`.
    left_encode(sponge, u128::try_from(R).unwrap_or(0));
    for s in strings {
        let bits = u128::try_from(s.len()).unwrap_or(u128::MAX).wrapping_mul(8);
        left_encode(sponge, bits);
        sponge.update(s);
    }
    let partial = sponge.buffered();
    let pad = if partial == 0 {
        0
    } else {
        R.wrapping_sub(partial)
    };
    sponge.update(ZEROS.get(..pad).unwrap_or_default());
}

/// A sponge after cSHAKE's prefix for function name `n` and customization
/// `s` (§3.3); `None` when both are empty, where cSHAKE is plain SHAKE.
pub(crate) fn cshake<const R: usize>(n: &[u8], s: &[u8]) -> Option<Sponge<R>> {
    if n.is_empty() && s.is_empty() {
        return None;
    }
    let mut sponge = Sponge::new();
    bytepad_strings(&mut sponge, &[n, s]);
    Some(sponge)
}
