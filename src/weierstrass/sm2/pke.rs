//! SM2 public-key encryption (GB/T 32918.4-2016 §6.1 and §7.1), with
//! ciphertexts `C1 || C3 || C2`: the uncompressed point `[k]G`, the SM3 check
//! value, then the masked message.

use super::Sm2;
use crate::digest;
use crate::error::Unspecified;
use crate::field::Field;
use crate::platform::array::copy;
use crate::platform::ct::{self, Choice};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use crate::weierstrass::{self, Affine};

/// `C1` (an uncompressed point) and `C3` (an SM3 digest), in bytes.
pub(crate) const OVERHEAD: usize = 65 + 32;

/// Encrypts `plaintext` to `q` into the first `OVERHEAD + plaintext.len()`
/// bytes of `out`, returning that length. The plaintext must not be empty:
/// its key stream `t` would be empty, which §6.1 A5 calls all zero.
pub(crate) fn encrypt(
    q: &Affine<Sm2>,
    rng: &dyn SecureRandom,
    plaintext: &[u8],
    out: &mut [u8],
    dit: &Guard,
) -> Result<usize, Unspecified> {
    if plaintext.is_empty() {
        return Err(Unspecified);
    }
    let len = plaintext.len().checked_add(OVERHEAD).ok_or(Unspecified)?;
    let out = out.get_mut(..len).ok_or(Unspecified)?;
    // A5 draws `k` again for an all-zero `t`, with probability `2^-8klen`.
    for _ in 0..16 {
        let mut k = [0; 32];
        weierstrass::generate_scalar::<Sm2>(rng, &mut k, dit)?;
        let zero = encrypt_with(&k, q, plaintext, out, dit);
        k.zeroize();
        if !zero?.declassify() {
            return Ok(len);
        }
    }
    out.fill(0);
    Err(Unspecified)
}

/// §6.1 A2 to A8 with the scalar `k`, into `out`, exactly `OVERHEAD +
/// plaintext.len()` bytes; and whether the key stream was all zero, which
/// makes `out` unusable.
pub(crate) fn encrypt_with(
    k: &[u8],
    q: &Affine<Sm2>,
    plaintext: &[u8],
    out: &mut [u8],
    dit: &Guard,
) -> Result<Choice, Unspecified> {
    let (c1, rest) = out.split_at_mut_checked(65).ok_or(Unspecified)?;
    let (c3, c2) = rest.split_at_mut_checked(32).ok_or(Unspecified)?;
    if c2.len() != plaintext.len() || !within_kdf_limit(c2.len()) {
        return Err(Unspecified);
    }
    weierstrass::public_key::<Sm2>(k, c1, dit)?;
    let (mut x2, mut y2) = shared(k, q, dit);
    copy(c2, plaintext);
    let zero = kdf_xor(&x2, &y2, c2);
    copy(c3, check_value(&x2, plaintext, &y2).as_ref());
    x2.zeroize();
    y2.zeroize();
    Ok(zero)
}

/// Decrypts `ciphertext` with private key `d` into the first
/// `ciphertext.len() - OVERHEAD` bytes of `out`, returning that length. On
/// any failure `out` is zeroed: nothing unauthenticated is released.
pub(crate) fn decrypt(
    d: &[u8],
    ciphertext: &[u8],
    out: &mut [u8],
    dit: &Guard,
) -> Result<usize, Unspecified> {
    let (c1, rest) = ciphertext.split_at_checked(65).ok_or(Unspecified)?;
    let (c3, c2) = rest.split_at_checked(32).ok_or(Unspecified)?;
    // B1 and B2: `C1` on the curve; the cofactor is 1, so `[h]C1` is not
    // the identity.
    let c1 = Affine::<Sm2>::decode(c1).ok_or(Unspecified)?;
    decrypt_with(d, &c1, c3, c2, out, dit)
}

/// [`decrypt`] from B3 on, with `C1` decoded.
pub(crate) fn decrypt_with(
    d: &[u8],
    c1: &Affine<Sm2>,
    c3: &[u8],
    c2: &[u8],
    out: &mut [u8],
    dit: &Guard,
) -> Result<usize, Unspecified> {
    if c2.is_empty() || !within_kdf_limit(c2.len()) {
        return Err(Unspecified);
    }
    let out = out.get_mut(..c2.len()).ok_or(Unspecified)?;
    let (mut x2, mut y2) = shared(d, c1, dit);
    copy(out, c2);
    let zero = kdf_xor(&x2, &y2, out);
    let matches = ct::bytes_equal(check_value(&x2, out, &y2).as_ref(), c3);
    x2.zeroize();
    y2.zeroize();
    let ok = Choice::from_bit(matches.bit() & (zero.bit() ^ 1));
    ct::keep_or_wipe(out, ok);
    if ok.declassify() {
        Ok(out.len())
    } else {
        Err(Unspecified)
    }
}

/// The coordinates of `[k]P`, big-endian. `P` has prime order and `k` is in
/// `[1, n - 1]`, so it is never the identity.
fn shared(k: &[u8], p: &Affine<Sm2>, dit: &Guard) -> ([u8; 32], [u8; 32]) {
    let (mut point, _) = weierstrass::shared_point::<Sm2>(k, p, dit);
    let (mut x, mut y) = ([0; 32], [0; 32]);
    let _ = point.x.write_be(&mut x);
    let _ = point.y.write_be(&mut y);
    point.x.zeroize();
    point.y.zeroize();
    (x, y)
}

/// §5.4.3 caps `klen` at `(2^32 - 1) * 256` bits: the counter is 32 bits.
fn within_kdf_limit(len: usize) -> bool {
    u32::try_from(len.div_ceil(32)).is_ok()
}

/// XORs `KDF(x2 || y2, 8 len)` (§5.4.3: SM3 over `Z` and a 32-bit counter
/// from 1) into `data`, and whether that key stream was all zero.
fn kdf_xor(x2: &[u8; 32], y2: &[u8; 32], data: &mut [u8]) -> Choice {
    let mut any = 0u8;
    let (blocks, last) = data.as_chunks_mut::<32>();
    let chunks = blocks
        .iter_mut()
        .map(<[u8; 32]>::as_mut_slice)
        .chain((!last.is_empty()).then_some(last));
    for (counter, chunk) in (1..=u32::MAX).zip(chunks) {
        let mut ctx = digest::Context::new(&digest::SM3);
        ctx.update(x2);
        ctx.update(y2);
        ctx.update(&counter.to_be_bytes());
        let mut t = ctx.finish();
        for (byte, key) in chunk.iter_mut().zip(t.as_ref()) {
            any |= key;
            *byte ^= key;
        }
        t.zeroize();
    }
    Choice::is_zero(u64::from(any))
}

/// `C3 = SM3(x2 || M || y2)`.
fn check_value(x2: &[u8; 32], msg: &[u8], y2: &[u8; 32]) -> digest::Digest {
    let mut ctx = digest::Context::new(&digest::SM3);
    ctx.update(x2);
    ctx.update(msg);
    ctx.update(y2);
    ctx.finish()
}
