//! X25519 (RFC 7748) and edwards25519 (RFC 8032) scalar multiplication.

use super::link_asm;
use crate::platform::zeroize::overwrite;

// Only the byte forms of X25519 are proven memory safe on AArch64; x86-64 has
// only the word forms.
link_asm! {
    #[cfg(target_arch = "x86_64")]
    alt fn curve25519_x25519(scalar: &[u64; 4], point: &[u64; 4]) -> [u64; 4];
    #[cfg(target_arch = "x86_64")]
    alt fn curve25519_x25519base(scalar: &[u64; 4]) -> [u64; 4];
    #[cfg(target_arch = "aarch64")]
    fn curve25519_x25519_byte(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32];
    #[cfg(target_arch = "aarch64")]
    fn curve25519_x25519base_byte(scalar: &[u8; 32]) -> [u8; 32];
    alt fn edwards25519_scalarmulbase(scalar: &[u64; 4]) -> [[u64; 4]; 2];
    alt fn edwards25519_scalarmuldouble(
        scalar: &[u64; 4],
        point: &[[u64; 4]; 2],
        bscalar: &[u64; 4],
    ) -> [[u64; 4]; 2];
}

/// RFC 7748 §5 X25519, without the all-zero output check.
pub(crate) fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    let shared = curve25519_x25519_byte(scalar, point);
    #[cfg(target_arch = "x86_64")]
    let shared = {
        let mut n = words(scalar);
        let shared = curve25519_x25519(&n, &words(point));
        overwrite(&mut n, [0; 4]);
        bytes(&shared)
    };
    shared
}

/// RFC 7748 §5 X25519 with the base point `u = 9`.
pub(crate) fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    let public = curve25519_x25519base_byte(scalar);
    #[cfg(target_arch = "x86_64")]
    let public = {
        let mut n = words(scalar);
        let public = curve25519_x25519base(&n);
        overwrite(&mut n, [0; 4]);
        bytes(&public)
    };
    public
}

/// `[n]B` on edwards25519, encoded. Constant time.
pub(crate) fn edwards25519_mul_base(n: &[u8; 32]) -> [u8; 32] {
    let mut n = words(n);
    let point = edwards25519_scalarmulbase(&n);
    overwrite(&mut n, [0; 4]);
    encode(&point)
}

/// `[a]B + [b]Q` on edwards25519, encoded, for `Q = (x, y)` with coordinates
/// below p. Constant time.
pub(crate) fn edwards25519_mul_double_base(
    a: &[u8; 32],
    b: &[u8; 32],
    q: &[[u8; 32]; 2],
) -> [u8; 32] {
    let q = q.each_ref().map(words);
    encode(&edwards25519_scalarmuldouble(&words(b), &q, &words(a)))
}

/// RFC 8032 §5.1.2 for affine coordinates below p, as s2n-bignum returns them.
fn encode([x, y]: &[[u64; 4]; 2]) -> [u8; 32] {
    let mut out = bytes(y);
    out[31] |= u8::from(x[0] & 1 == 1) << 7;
    out
}

fn words(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0; 4];
    for (word, chunk) in out.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*chunk);
    }
    out
}

fn bytes(words: &[u64; 4]) -> [u8; 32] {
    let mut out = [0; 32];
    for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    out
}
