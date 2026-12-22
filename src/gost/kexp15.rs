//! `KExp15` and `KImp15` (RFC 9189 §8.2.1): a key under CTR, with its CMAC.

use super::{BlockCipher, KEY_LEN, Kuznyechik, Magma};
use crate::block::{BlockCipher as _, BlockCipher64 as _};
use crate::error::Unspecified;
use crate::modes::cmac::{Cmac, CmacCipher, CmacKey};
use crate::modes::sp800_38a::Blocks;
use crate::platform::array::copy;
use crate::platform::ct;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, overwrite};

/// `KExp15`: writes `secret`, encrypted with its MAC, to the start of
/// `out`, and returns it: one block longer than `secret`.
///
/// `keys` is the MAC key and then the encryption key, as
/// [`keg`](super::keg) gives them. `iv`, half a block, must be unique for
/// those keys.
///
/// ```
/// use glomar::gost::{BlockCipher, kexp15, kimp15};
///
/// let (keys, iv, secret) = ([7; 64], [1; 8], [0x42; 32]);
/// let (mut wrapped, mut unwrapped) = ([0; 48], [0; 32]);
/// let wrapped = kexp15(BlockCipher::Kuznyechik, &keys, &iv, &secret, &mut wrapped)?;
/// let unwrapped = kimp15(BlockCipher::Kuznyechik, &keys, &iv, wrapped, &mut unwrapped)?;
/// assert_eq!(unwrapped, &secret);
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
///
/// # Errors
///
/// [`Unspecified`] if `iv` is not half a block, `secret` is empty, or `out`
/// is too short.
pub fn kexp15<'out>(
    cipher: BlockCipher,
    keys: &[u8; 2 * KEY_LEN],
    iv: &[u8],
    secret: &[u8],
    out: &'out mut [u8],
) -> Result<&'out mut [u8], Unspecified> {
    let len = secret
        .len()
        .checked_add(cipher.block_len())
        .ok_or(Unspecified)?;
    let out = out.get_mut(..len).ok_or(Unspecified)?;
    if iv.len() != cipher.block_len() >> 1 || secret.is_empty() {
        return Err(Unspecified);
    }
    scrubbed::<{ stack::KEY }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let (body, tag) = out.split_at_mut_checked(secret.len()).ok_or(Unspecified)?;
        copy(body, secret);
        let (mac, encrypt) = split(keys)?;
        match cipher {
            BlockCipher::Kuznyechik => {
                copy(
                    tag,
                    &omac(Kuznyechik::new(mac).ok_or(Unspecified)?, iv, secret),
                );
                ctr(&Kuznyechik::new(encrypt).ok_or(Unspecified)?, iv, out);
            }
            BlockCipher::Magma => {
                copy(tag, &omac(Magma::new(mac).ok_or(Unspecified)?, iv, secret));
                ctr(&Magma::new(encrypt).ok_or(Unspecified)?, iv, out);
            }
        }
        Ok::<(), Unspecified>(())
    })?;
    Ok(out)
}

/// `KImp15`: the secret in `wrapped`, which [`kexp15`] made of the same
/// `keys` and `iv`, into the start of `out`.
///
/// # Errors
///
/// [`Unspecified`] if `wrapped` does not authenticate, `iv` is not half a
/// block, or `out` is too short. `out` is then zeroed as far as the secret
/// would have gone.
pub fn kimp15<'out>(
    cipher: BlockCipher,
    keys: &[u8; 2 * KEY_LEN],
    iv: &[u8],
    wrapped: &[u8],
    out: &'out mut [u8],
) -> Result<&'out mut [u8], Unspecified> {
    let len = wrapped
        .len()
        .checked_sub(cipher.block_len())
        .filter(|&len| len != 0)
        .ok_or(Unspecified)?;
    let out = out.get_mut(..len).ok_or(Unspecified)?;
    if iv.len() != cipher.block_len() >> 1 {
        return Err(Unspecified);
    }
    let valid = scrubbed::<{ stack::KEY }, _>(|| {
        let _dit = crate::platform::dit::enable();
        let (body, tag) = wrapped.split_at_checked(len).ok_or(Unspecified)?;
        copy(out, body);
        let (mac, encrypt) = split(keys)?;
        let valid = match cipher {
            BlockCipher::Kuznyechik => {
                let encrypt = Kuznyechik::new(encrypt).ok_or(Unspecified)?;
                decrypt_and_check(
                    Kuznyechik::new(mac).ok_or(Unspecified)?,
                    &encrypt,
                    iv,
                    out,
                    tag,
                )
            }
            BlockCipher::Magma => {
                let encrypt = Magma::new(encrypt).ok_or(Unspecified)?;
                decrypt_and_check(Magma::new(mac).ok_or(Unspecified)?, &encrypt, iv, out, tag)
            }
        };
        Ok::<bool, Unspecified>(valid.declassify())
    })?;
    if valid {
        Ok(out)
    } else {
        out.zeroize();
        Err(Unspecified)
    }
}

/// The MAC key and the encryption key.
fn split(keys: &[u8; 2 * KEY_LEN]) -> Result<(&[u8], &[u8]), Unspecified> {
    keys.split_at_checked(KEY_LEN).ok_or(Unspecified)
}

/// `OMAC(K, IV | S)`.
fn omac<C: CmacCipher<N>, const N: usize>(cipher: C, iv: &[u8], secret: &[u8]) -> [u8; N] {
    let key = CmacKey::new(cipher);
    let mut cmac = Cmac::new(&key);
    cmac.update(iv);
    cmac.update(secret);
    cmac.finish()
}

/// CTR from `IV | 0`.
fn ctr<C: Blocks<N>, const N: usize>(cipher: &C, iv: &[u8], data: &mut [u8]) {
    let mut counter = [0; N];
    copy(&mut counter, iv);
    cipher.ctr(&mut counter, data);
}

/// Decrypts `body`, in place, and checks `tag`, which followed it.
fn decrypt_and_check<C: Blocks<N> + CmacCipher<N>, const N: usize>(
    mac: C,
    cipher: &C,
    iv: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> ct::Choice {
    let mut counter = [0; N];
    copy(&mut counter, iv);
    let (blocks, tail) = body.as_chunks_mut::<N>();
    cipher.ctr(&mut counter, blocks.as_flattened_mut());
    // The tag starts mid-block unless the secret is of whole ones.
    let tail_len = tail.len();
    let mut last = [[0; N]; 2];
    let bytes = last.as_flattened_mut();
    copy(bytes, tail);
    copy(bytes.get_mut(tail_len..).unwrap_or_default(), tag);
    cipher.ctr(&mut counter, bytes);
    copy(tail, bytes);
    let mut expected = omac(mac, iv, body);
    let received = bytes.iter().skip(tail_len).take(N);
    let difference = received
        .zip(&expected)
        .fold(0, |acc, (&a, b)| acc | u64::from(a ^ b));
    overwrite(&mut last, [[0; N]; 2]);
    overwrite(&mut expected, [0; N]);
    ct::Choice::is_zero(difference)
}
