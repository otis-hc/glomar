//! EME-OAEP (RFC 8017 §7.1) with MGF1 over the same hash, and
//! EME-PKCS1-v1_5 (§7.2).
//!
//! Decoding is constant time up to one verdict: every way a decoded block
//! can be malformed (the leading byte, the label hash, the separator, the
//! padding length) gives the same failure, so it does not reveal which, as
//! Manger's attack on OAEP needs. Only once the block is valid does the
//! message's position, which its returned length reveals anyway, steer the
//! code.

use super::padding::mgf1;
use crate::digest::{self, Algorithm};
use crate::error::Unspecified;
use crate::hmac;
use crate::platform::array::copy;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;

/// EME-OAEP encoding of `msg` into `em`, as long as the modulus.
pub(super) fn oaep_encode(
    algorithm: &'static Algorithm,
    label: &[u8],
    msg: &[u8],
    em: &mut [u8],
    rng: &dyn SecureRandom,
) -> Result<(), Unspecified> {
    let h_len = algorithm.output_len();
    // Step 1.b: `mLen <= k - 2hLen - 2`.
    let max = em
        .len()
        .saturating_sub(h_len.saturating_mul(2))
        .checked_sub(2);
    if max.is_none_or(|max| msg.len() > max) {
        return Err(Unspecified);
    }
    let (zero, rest) = em.split_first_mut().ok_or(Unspecified)?;
    *zero = 0;
    let (seed, db) = rest.split_at_mut_checked(h_len).ok_or(Unspecified)?;
    // DB = lHash || PS || 0x01 || M.
    let (l_hash, rest) = db.split_at_mut_checked(h_len).ok_or(Unspecified)?;
    copy(l_hash, digest::digest(algorithm, label).as_ref());
    let ps_len = rest.len().saturating_sub(msg.len()).saturating_sub(1);
    let (ps, rest) = rest.split_at_mut_checked(ps_len).ok_or(Unspecified)?;
    ps.fill(0);
    let (one, m) = rest.split_first_mut().ok_or(Unspecified)?;
    *one = 1;
    copy(m, msg);
    rng.fill(seed)?;
    mgf1(algorithm, seed, db);
    mgf1(algorithm, db, seed);
    Ok(())
}

/// EME-OAEP decoding of `em` in place: whether it is valid, and if so where
/// the message starts.
pub(crate) fn oaep_decode(
    algorithm: &'static Algorithm,
    label: &[u8],
    em: &mut [u8],
) -> (Choice, usize) {
    let h_len = algorithm.output_len();
    let Some((y, rest)) = em.split_first_mut() else {
        return (Choice::from_bit(0), 0);
    };
    let Some((seed, db)) = rest.split_at_mut_checked(h_len) else {
        return (Choice::from_bit(0), 0);
    };
    mgf1(algorithm, db, seed);
    mgf1(algorithm, seed, db);
    let Some((l_hash, rest)) = db.split_at_checked(h_len) else {
        return (Choice::from_bit(0), 0);
    };
    let expected = digest::digest(algorithm, label);
    // The first nonzero byte after `lHash` must be 0x01.
    let (mut looking, mut bad, mut index) = (1u8, 0u8, 0usize);
    for (i, &b) in (0..rest.len()).zip(rest) {
        let (zero, one) = (Choice::equal(b, 0).bit(), Choice::equal(b, 1).bit());
        index |= i & usize_mask(looking & one);
        bad |= looking & ((zero | one) ^ 1);
        looking &= zero;
    }
    let valid = Choice::equal(*y, 0).bit()
        & ct::bytes_equal(l_hash, expected.as_ref()).bit()
        & (looking ^ 1)
        & (bad ^ 1);
    let start = index.wrapping_add(h_len.wrapping_mul(2)).wrapping_add(2);
    (Choice::from_bit(valid), start)
}

/// EME-PKCS1-v1_5 encoding of `msg` into `em`: `00 02 PS 00 M` with at
/// least 8 random nonzero bytes of `PS`.
pub(crate) fn pkcs1_encode(
    msg: &[u8],
    em: &mut [u8],
    rng: &dyn SecureRandom,
) -> Result<(), Unspecified> {
    let ps_len = em.len().saturating_sub(msg.len()).checked_sub(3);
    let Some(ps_len) = ps_len.filter(|&len| len >= 8) else {
        return Err(Unspecified);
    };
    let (head, rest) = em.split_at_mut_checked(2).ok_or(Unspecified)?;
    copy(head, &[0, 2]);
    let (ps, rest) = rest.split_at_mut_checked(ps_len).ok_or(Unspecified)?;
    rng.fill(ps)?;
    for b in ps.iter_mut() {
        while *b == 0 {
            rng.fill(core::slice::from_mut(b))?;
        }
    }
    let (zero, m) = rest.split_first_mut().ok_or(Unspecified)?;
    *zero = 0;
    copy(m, msg);
    Ok(())
}

/// EME-PKCS1-v1_5 decoding of `em`: whether it is valid, and if so where the
/// message starts.
pub(crate) fn pkcs1_decode(em: &[u8]) -> (Choice, usize) {
    let (mut looking, mut index) = (1u8, 0usize);
    for (i, &b) in (0..em.len()).zip(em).skip(2) {
        let zero = Choice::equal(b, 0).bit();
        index |= i & usize_mask(looking & zero);
        looking &= zero ^ 1;
    }
    let head = match em {
        [first, second, ..] => Choice::equal(*first, 0).bit() & Choice::equal(*second, 2).bit(),
        _ => 0,
    };
    // At least 8 bytes of padding: the separator is at index 10 or later,
    // so `index - 10` does not wrap.
    let [short, ..] = (index.wrapping_sub(10) >> usize::BITS.wrapping_sub(1)).to_le_bytes();
    let valid = head & (looking ^ 1) & (Choice::from_bit(short).bit() ^ 1);
    (Choice::from_bit(valid), index.wrapping_add(1))
}

/// EME-PKCS1-v1_5 decoding with implicit rejection, as OpenSSL 3.2+ does
/// it by default (draft-irtf-cfrg-rsa-guidance-08 §7.2 steps 3 to 5): an
/// invalid `em` decodes to a pseudo-random message drawn from `kdk`, so no
/// verdict exists to leak. Overwrites `em` with the chosen block and returns
/// where its message starts; the offset, which the message's length reveals
/// anyway, is the only output that depends on `em`'s validity, and it is
/// pseudo-random for invalid blocks.
pub(crate) fn pkcs1_decode_implicit(em: &mut [u8], kdk: &[u8; KDK_LEN]) -> usize {
    let k = em.len();
    let mut synthetic = [0; super::MAX_LEN];
    let synthetic = synthetic.get_mut(..k).unwrap_or_default();
    irprf(kdk, b"message", synthetic);
    let mut lengths = [0; 256];
    irprf(kdk, b"length", &mut lengths);

    // The last of 128 candidates below `k - 10`, masked to its bit length
    // (OpenSSL's `ossl_rsa_padding_check_PKCS1_type_2`); 0 if none is.
    let max = k.saturating_sub(10);
    let mut mask = max;
    for shift in [1, 2, 4, 8] {
        mask |= mask.wrapping_shr(shift);
    }
    let mut synthetic_len = 0;
    for pair in lengths.as_chunks::<2>().0 {
        let candidate = usize::from(u16::from_be_bytes(*pair)) & mask;
        // Both are below 2^16, so the difference wraps only if `candidate < max`.
        let [below, ..] =
            (candidate.wrapping_sub(max) >> usize::BITS.wrapping_sub(1)).to_le_bytes();
        let take = usize_mask(below);
        synthetic_len = (candidate & take) | (synthetic_len & !take);
    }

    let (valid, start) = pkcs1_decode(em);
    let take = usize_mask(valid.bit());
    let start = (start & take) | (k.wrapping_sub(synthetic_len) & !take);
    let keep = valid.mask();
    for (e, &s) in em.iter_mut().zip(synthetic.iter()) {
        *e = (*e & keep) | (s & !keep);
    }
    synthetic.zeroize();
    start
}

/// Moves `block[by..]` to the start of `block` and zeroes the rest, in time
/// independent of `by`: a barrel shifter on masks, one pass over the block
/// per bit of the length.
pub(crate) fn shift_out(block: &mut [u8], by: usize) {
    let len = block.len();
    for bit in 0..usize::BITS {
        let step = 1usize.wrapping_shl(bit);
        // `by` is at most `len`, which shifts out every byte.
        if step > len {
            break;
        }
        let [b, ..] = by.wrapping_shr(bit).to_le_bytes();
        let shift = Choice::from_bit(b & 1).mask();
        for i in 0..len {
            let next = block.get(i.wrapping_add(step)).copied().unwrap_or(0);
            if let Some(byte) = block.get_mut(i) {
                *byte = (next & shift) | (*byte & !shift);
            }
        }
    }
}

/// The length of an implicit-rejection key, a SHA-256 HMAC output.
pub(crate) const KDK_LEN: usize = 32;

/// IRPRF (draft-irtf-cfrg-rsa-guidance-08 §7.1): `out` from SHA-256 HMACs
/// under `kdk` of `I || label || bitLength`, `I` counting from 0, both as
/// 16-bit big-endian integers. `out` is at most 8192 bits.
fn irprf(kdk: &[u8; KDK_LEN], label: &[u8], out: &mut [u8]) {
    let key = hmac::Key::unscrubbed(hmac::HMAC_SHA256, kdk);
    let bits = u16::try_from(out.len().saturating_mul(8)).unwrap_or(u16::MAX);
    for (i, chunk) in (0..=u16::MAX).zip(out.chunks_mut(KDK_LEN)) {
        let mut ctx = hmac::Context::start(&key);
        ctx.absorb(&i.to_be_bytes());
        ctx.absorb(label);
        ctx.absorb(&bits.to_be_bytes());
        copy(chunk, ctx.finish().as_ref());
    }
}

/// EME-PKCS1-v1_5 decoding of `em` into `key` (RFC 5246 §7.4.7.1): `key`
/// takes the message only if `em` is valid and the message is exactly as
/// long as `key`, and is otherwise left as it was, with no branch on which.
pub(crate) fn pkcs1_decode_session_key(em: &[u8], key: &mut [u8]) {
    let (valid, start) = pkcs1_decode(em);
    let offset = em.len().saturating_sub(key.len());
    let diff = start ^ offset;
    let [same, ..] =
        (((diff | diff.wrapping_neg()) >> usize::BITS.wrapping_sub(1)) ^ 1).to_le_bytes();
    let mask = Choice::from_bit(valid.bit() & Choice::from_bit(same).bit()).mask();
    let msg = em.get(offset..).unwrap_or_default();
    for (k, &m) in key.iter_mut().zip(msg) {
        *k ^= (*k ^ m) & mask;
    }
}

/// All ones if `bit` is 1.
fn usize_mask(bit: u8) -> usize {
    0usize.wrapping_sub(usize::from(Choice::from_bit(bit).bit()))
}
