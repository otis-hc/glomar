//! The `ChaCha20` and `XChaCha20` stream ciphers, unauthenticated.
//!
//! `ChaCha20` is RFC 8439 §2.4's, `XChaCha20` draft-irtf-cfrg-xchacha-03
//! §2.3's. Neither `ring` nor `aws-lc-rs` exposes them; to encrypt, prefer
//! [`aead::CHACHA20_POLY1305`] or [`aead::XCHACHA20_POLY1305`].
//!
//! A key and nonce must never encrypt two different messages: the
//! keystream repeats, and the XOR of the two ciphertexts cancels it. `XChaCha20`'s
//! 24-byte nonces are long enough to pick at random.
//!
//! The block counter is 32 bits, so one nonce covers 256 GiB. A call that
//! would run past block `2^32 - 1` fails instead of wrapping around.
//!
//! Only additions, XORs and fixed rotations: constant time by construction.
//!
//! # Example
//!
//! ```
//! use glomar::chacha;
//!
//! let (key, nonce) = ([0x42; 32], [0x24; 12]);
//! let mut data = *b"attack at dawn";
//! chacha::chacha20(&key, &nonce, 1, &mut data)?;
//! assert_ne!(&data, b"attack at dawn");
//! chacha::chacha20(&key, &nonce, 1, &mut data)?;
//! assert_eq!(&data, b"attack at dawn");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```
//!
//! [`aead::CHACHA20_POLY1305`]: crate::aead::CHACHA20_POLY1305
//! [`aead::XCHACHA20_POLY1305`]: crate::aead::XCHACHA20_POLY1305

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(test)]
mod tests;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::error::Unspecified;
use crate::platform::cpu::ChaChaTier;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;

/// One quarter round (RFC 8439 §2.1) on words `a`, `b`, `c` and `d` of
/// `$x`, from the lane operations `$add`, `$xor` and `$rotl!(v, n)`.
macro_rules! quarter_round {
    ($x:ident, $a:literal, $b:literal, $c:literal, $d:literal, $add:path, $xor:path, $rotl:ident) => {
        $x[$a] = $add($x[$a], $x[$b]);
        $x[$d] = $rotl!($xor($x[$d], $x[$a]), 16);
        $x[$c] = $add($x[$c], $x[$d]);
        $x[$b] = $rotl!($xor($x[$b], $x[$c]), 12);
        $x[$a] = $add($x[$a], $x[$b]);
        $x[$d] = $rotl!($xor($x[$d], $x[$a]), 8);
        $x[$c] = $add($x[$c], $x[$d]);
        $x[$b] = $rotl!($xor($x[$b], $x[$c]), 7);
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
use quarter_round;

/// The 20 rounds (RFC 8439 §2.3) on `$x`, 16 words of any lane width:
/// alternating column and diagonal rounds.
macro_rules! chacha_rounds {
    ($x:ident, $add:path, $xor:path, $rotl:ident) => {
        for _ in 0..10 {
            quarter_round!($x, 0, 4, 8, 12, $add, $xor, $rotl);
            quarter_round!($x, 1, 5, 9, 13, $add, $xor, $rotl);
            quarter_round!($x, 2, 6, 10, 14, $add, $xor, $rotl);
            quarter_round!($x, 3, 7, 11, 15, $add, $xor, $rotl);
            quarter_round!($x, 0, 5, 10, 15, $add, $xor, $rotl);
            quarter_round!($x, 1, 6, 11, 12, $add, $xor, $rotl);
            quarter_round!($x, 2, 7, 8, 13, $add, $xor, $rotl);
            quarter_round!($x, 3, 4, 9, 14, $add, $xor, $rotl);
        }
    };
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
use chacha_rounds;

/// `4 * $lanes` keystream blocks from `$state`, the block counter (word 12)
/// stepping by `$offsets` across 32-bit lanes.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! blocks {
    ($state:expr, $lanes:literal, $splat:path, $offsets:expr, $add:path, $xor:path, $rotl:ident, $transpose:path, $store:path) => {{
        let mut input = (*$state).map(|w| $splat(w.cast_signed()));
        input[12] = $add(input[12], $offsets);
        let mut x = input;
        chacha_rounds!(x, $add, $xor, $rotl);
        let mut out = [[0; BLOCK_LEN]; 4 * $lanes];
        let (x_rows, input_rows) = (x.as_chunks::<4>().0, input.as_chunks::<4>().0);
        for (g, ([a, b, c, d], [ia, ib, ic, id])) in
            (0..x_rows.len()).zip(x_rows.iter().zip(input_rows))
        {
            let words = [$add(*a, *ia), $add(*b, *ib), $add(*c, *ic), $add(*d, *id)];
            let rows = $transpose(words).map(|row| $store(row));
            for (lane, quad) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                for (block, row) in quad.iter_mut().zip(&rows) {
                    if let (Some(dst), Some(src)) =
                        (block.as_chunks_mut::<16>().0.get_mut(g), row.get(lane))
                    {
                        *dst = *src;
                    }
                }
            }
        }
        overwrite(&mut x, [$splat(0); 16]);
        overwrite(&mut input, [$splat(0); 16]);
        out
    }};
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
use blocks;

const fn add(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}

const fn xor(a: u32, b: u32) -> u32 {
    a ^ b
}

macro_rules! rotl {
    ($x:expr, $n:literal) => {
        $x.rotate_left($n)
    };
}

/// The key length in bytes.
pub const KEY_LEN: usize = 32;

/// `ChaCha20`'s nonce length in bytes.
pub const NONCE_LEN: usize = 12;

/// `XChaCha20`'s nonce length in bytes.
pub const XNONCE_LEN: usize = 24;

/// One keystream block, in bytes.
pub(crate) const BLOCK_LEN: usize = 64;

/// "expand 32-byte k" (RFC 8439 §2.3).
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// XORs `in_out` with the `ChaCha20` keystream of `key` and `nonce`, from
/// block `counter` on. Encryption and decryption are the same operation.
///
/// RFC 8439's AEAD keeps block 0 for the Poly1305 key, so it encrypts from
/// block 1; protocols built on raw `ChaCha20` say which block they start at.
///
/// # Errors
///
/// [`Unspecified`] if `in_out` would run past block `2^32 - 1`; it is then
/// left unchanged.
pub fn chacha20(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    counter: u32,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        checked_apply(state(key, counter, nonce), in_out)
    })
}

/// XORs `in_out` with the `XChaCha20` keystream of `key` and `nonce`, from
/// block `counter` on (draft-irtf-cfrg-xchacha-03 §2.3).
///
/// # Errors
///
/// [`Unspecified`] if `in_out` would run past block `2^32 - 1`; it is then
/// left unchanged.
pub fn xchacha20(
    key: &[u8; KEY_LEN],
    nonce: &[u8; XNONCE_LEN],
    counter: u32,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| {
        let _dit = crate::platform::dit::enable();
        checked_apply(xstate(key, counter, nonce), in_out)
    })
}

/// [`chacha20`] from `state`, for callers already in [`scrubbed`].
pub(crate) fn checked_apply(mut state: [u32; 16], in_out: &mut [u8]) -> Result<(), Unspecified> {
    let result = if fits(state[12], in_out.len()) {
        apply_keystream(&mut state, in_out);
        Ok(())
    } else {
        Err(Unspecified)
    };
    overwrite(&mut state, [0; 16]);
    result
}

/// Whether `len` bytes from block `counter` stay within the 32-bit counter.
fn fits(counter: u32, len: usize) -> bool {
    u64::try_from(len)
        .ok()
        .and_then(|len| len.checked_add(63))
        .and_then(|len| (len >> 6).checked_add(u64::from(counter)))
        .is_some_and(|end| end <= 1 << 32)
}

/// The initial state (RFC 8439 §2.3): constants, key, block counter, nonce.
pub(crate) fn state(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u32; 16] {
    let mut state = [0; 16];
    let words = CONSTANTS
        .into_iter()
        .chain(le_words(key))
        .chain([counter])
        .chain(le_words(nonce));
    for (s, w) in state.iter_mut().zip(words) {
        *s = w;
    }
    state
}

/// `XChaCha20`'s state: `ChaCha20` under the `HChaCha20` subkey of the nonce's
/// first 16 bytes, with the nonce `0^32 || nonce[16..24]`.
pub(crate) fn xstate(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; XNONCE_LEN]) -> [u32; 16] {
    let mut subkey = hchacha20(key, nonce.first_chunk().unwrap_or(&[0; 16]));
    let mut short = [0; NONCE_LEN];
    short[4..].copy_from_slice(nonce.last_chunk::<8>().unwrap_or(&[0; 8]));
    let state = state(&subkey, counter, &short);
    overwrite(&mut subkey, [0; KEY_LEN]);
    state
}

/// `HChaCha20` (draft-irtf-cfrg-xchacha-03 §2.2): the rounds on the key and a
/// 16-byte nonce, with no final addition; words 0-3 and 12-15 out.
fn hchacha20(key: &[u8; KEY_LEN], nonce: &[u8; 16]) -> [u8; KEY_LEN] {
    let mut x = [0; 16];
    let words = CONSTANTS
        .into_iter()
        .chain(le_words(key))
        .chain(le_words(nonce));
    for (x, w) in x.iter_mut().zip(words) {
        *x = w;
    }
    chacha_rounds!(x, add, xor, rotl);
    let mut out = [0; KEY_LEN];
    let words = x.iter().take(4).chain(x.iter().skip(12));
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *o = w.to_le_bytes();
    }
    overwrite(&mut x, [0; 16]);
    out
}

fn le_words(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
}

/// The block function (RFC 8439 §2.3): 20 rounds, then the input added.
pub(crate) fn block(state: &[u32; 16]) -> [u8; BLOCK_LEN] {
    let mut x = *state;
    chacha_rounds!(x, add, xor, rotl);
    let mut out = [0; BLOCK_LEN];
    for ((o, x), s) in out.as_chunks_mut::<4>().0.iter_mut().zip(x).zip(state) {
        *o = x.wrapping_add(*s).to_le_bytes();
    }
    overwrite(&mut x, [0; 16]);
    out
}

/// XORs `in_out` with the keystream from `state`, whose counter advances
/// past it. The caller checks the counter does not wrap.
pub(crate) fn apply_keystream(state: &mut [u32; 16], in_out: &mut [u8]) {
    apply_keystream_with(ChaChaTier::get(), state, in_out);
}

fn apply_keystream_with(tier: ChaChaTier, state: &mut [u32; 16], in_out: &mut [u8]) {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ChaChaTier::ChaChaAvx512(t) => x86::apply_avx512(t, state, in_out),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ChaChaTier::ChaChaAvx2(t) => x86::apply_avx2(t, state, in_out),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ChaChaTier::ChaChaSsse3(t) => x86::apply_ssse3(t, state, in_out),
        #[cfg(target_arch = "aarch64")]
        ChaChaTier::ChaChaNeon(t) => aarch64::apply_neon(t, state, in_out),
        ChaChaTier::SoftChaCha(_) => {
            xor_blocks(state, in_out, 0, |s| [block(s)]);
        }
    }
}

/// XORs `N` keystream blocks at a time from `blocks` into `in_out` while
/// more than `min` bytes remain, and returns the rest. The last group may be
/// partial; the counter advances by the blocks it used.
fn xor_blocks<'a, const N: usize>(
    state: &mut [u32; 16],
    mut in_out: &'a mut [u8],
    min: usize,
    blocks: impl Fn(&[u32; 16]) -> [[u8; BLOCK_LEN]; N],
) -> &'a mut [u8] {
    while in_out.len() > min {
        let mut keystream = blocks(state);
        let len = in_out.len().min(size_of::<[[u8; BLOCK_LEN]; N]>());
        let (chunk, rest) = core::mem::take(&mut in_out).split_at_mut(len);
        for (b, k) in chunk.iter_mut().zip(keystream.as_flattened()) {
            *b ^= k;
        }
        overwrite(&mut keystream, [[0; BLOCK_LEN]; N]);
        // The blocks used, not `N`: a later call continues the keystream.
        let used = u32::try_from(len.div_ceil(BLOCK_LEN)).unwrap_or_default();
        state[12] = state[12].wrapping_add(used);
        in_out = rest;
    }
    in_out
}
