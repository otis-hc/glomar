//! `NaCl`'s `crypto_box` and libsodium's sealed boxes: public-key
//! encryption from X25519, `HSalsa20` and [`aead::XSALSA20_POLY1305`].
//! Neither `ring` nor `aws-lc-rs` has it.
//!
//! [`precompute`] is `crypto_box_beforenm`: an [`aead::LessSafeKey`] for one
//! pair of keys, which seals and opens under explicit 24-byte nonces, safe
//! to draw at random. Its separate tag is `crypto_box_detached`'s;
//! `crypto_box_easy` puts the tag before the ciphertext, where
//! [`aead::LessSafeKey::seal_in_place_append_tag`] puts it after.
//!
//! [`seal_in_place`] and [`open_in_place`] are `crypto_box_seal` and
//! `crypto_box_seal_open`: encryption to a public key under a fresh
//! ephemeral key, in libsodium's layout `ephemeral public key || tag ||
//! ciphertext`. The sender is anonymous, so the recipient cannot tell who
//! sealed the box.
//!
//! # Example
//!
//! ```
//! use glomar::agreement::{PrivateKey, X25519};
//! use glomar::crypto_box;
//!
//! let recipient = PrivateKey::generate(&X25519)?;
//! let public_key = recipient.compute_public_key()?;
//!
//! let mut in_out = b"hello, world".to_vec();
//! crypto_box::seal_in_place(public_key.as_ref(), &mut in_out)?;
//! assert_eq!(in_out.len(), 12 + crypto_box::SEAL_OVERHEAD);
//! assert_eq!(crypto_box::open_in_place(&recipient, &mut in_out)?, b"hello, world");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::aead::{self, Aad, LessSafeKey, Nonce, Tag, UnboundKey};
use crate::agreement::{PrivateKey, X25519};
use crate::blake2;
use crate::error::Unspecified;
use crate::hazmat::salsa;
use crate::platform::array;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;

/// The length of a tag in bytes.
pub const TAG_LEN: usize = 16;

/// The length of an X25519 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;

/// How much longer a sealed box is than its message: the ephemeral public
/// key and the tag.
pub const SEAL_OVERHEAD: usize = PUBLIC_KEY_LEN + TAG_LEN;

/// The [`aead::XSALSA20_POLY1305`] key shared by `my_private_key` and the
/// holder of `peer_public_key`: `HSalsa20` of their X25519 secret and zero.
///
/// # Errors
///
/// [`Unspecified`] if `my_private_key` is not an X25519 key, or
/// `peer_public_key` is not 32 bytes or gives an all-zero secret.
pub fn precompute(
    my_private_key: &PrivateKey,
    peer_public_key: &[u8],
) -> Result<LessSafeKey, Unspecified> {
    // The secret and the key's derivation stay in `x25519_with`'s wipe.
    my_private_key.x25519_with(peer_public_key, |shared| {
        let shared = <&[u8; 32]>::try_from(shared).map_err(|_| Unspecified)?;
        // Wiped on its own: `UnboundKey::new` copies the whole key enum,
        // stale bytes and all, out of frames where HSalsa20's stood.
        let mut key = salsa::hsalsa20(shared, &[0; 16]);
        let unbound = UnboundKey::new(&aead::XSALSA20_POLY1305, &key);
        overwrite(&mut key, [0; 32]);
        unbound.map(LessSafeKey::new)
    })
}

/// Seals `in_out` to `recipient_public_key` under a fresh ephemeral key, in
/// place: it moves up [`SEAL_OVERHEAD`] bytes for the ephemeral public key
/// and the tag.
///
/// # Errors
///
/// [`Unspecified`] if the random number generator fails, or
/// `recipient_public_key` is not 32 bytes or gives an all-zero secret;
/// `in_out` is then left as it was.
pub fn seal_in_place<InOut>(
    recipient_public_key: &[u8],
    in_out: &mut InOut,
) -> Result<(), Unspecified>
where
    InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
{
    scrubbed::<{ stack::KEY }, _>(|| {
        seal_in_place_with(PrivateKey::generate(&X25519)?, recipient_public_key, in_out)
    })
}

/// [`seal_in_place`] under `ephemeral`, for ct-audit.
pub(crate) fn seal_in_place_with<InOut>(
    ephemeral: PrivateKey,
    recipient_public_key: &[u8],
    in_out: &mut InOut,
) -> Result<(), Unspecified>
where
    InOut: AsMut<[u8]> + for<'in_out> Extend<&'in_out u8>,
{
    let ephemeral_public_key = ephemeral.compute_public_key()?;
    let key = precompute(&ephemeral, recipient_public_key)?;
    drop(ephemeral);
    let nonce = nonce(ephemeral_public_key.as_ref(), recipient_public_key)?;
    let len = in_out.as_mut().len();
    let tag = key.seal_in_place_separate_tag(nonce, Aad::empty(), in_out.as_mut())?;
    in_out.extend(&[0; SEAL_OVERHEAD]);
    // Exactly `len + SEAL_OVERHEAD` long, which proves `copy_within` in
    // bounds.
    let sealed = in_out
        .as_mut()
        .get_mut(..len.checked_add(SEAL_OVERHEAD).ok_or(Unspecified)?)
        .ok_or(Unspecified)?;
    sealed.copy_within(..len, SEAL_OVERHEAD);
    let (public_key_out, tag_out) = sealed.split_at_mut(PUBLIC_KEY_LEN);
    array::copy(public_key_out, ephemeral_public_key.as_ref());
    array::copy(tag_out, tag.as_ref());
    Ok(())
}

/// Opens the sealed box `in_out` with the recipient's key, in place,
/// returning the message within it.
///
/// # Errors
///
/// [`Unspecified`] if `my_private_key` is not an X25519 key, or the box is
/// shorter than [`SEAL_OVERHEAD`], carries an ephemeral key that gives an
/// all-zero secret, or is not authentic; the message area is zeroed in the
/// last case.
pub fn open_in_place<'in_out>(
    my_private_key: &PrivateKey,
    in_out: &'in_out mut [u8],
) -> Result<&'in_out mut [u8], Unspecified> {
    scrubbed::<{ stack::KEY }, _>(|| {
        let (public_key, rest) = in_out.split_at_checked(PUBLIC_KEY_LEN).ok_or(Unspecified)?;
        let tag = Tag::try_from(rest.get(..TAG_LEN).ok_or(Unspecified)?)?;
        let my_public_key = my_private_key.compute_public_key()?;
        let nonce = nonce(public_key, my_public_key.as_ref())?;
        let key = precompute(my_private_key, public_key)?;
        let message = in_out.get_mut(PUBLIC_KEY_LEN..).ok_or(Unspecified)?;
        key.open_in_place_separate_tag(nonce, Aad::empty(), tag, message, TAG_LEN..)
    })
}

/// `BLAKE2b-192(ephemeral public key || recipient public key)`.
fn nonce(ephemeral_public_key: &[u8], recipient_public_key: &[u8]) -> Result<Nonce, Unspecified> {
    let mut hash = blake2::Context::new(&blake2::BLAKE2B, 24)?;
    hash.update(ephemeral_public_key);
    hash.update(recipient_public_key);
    Nonce::try_assume_unique_for_key(hash.finish().as_ref())
}

#[cfg(test)]
mod tests;
