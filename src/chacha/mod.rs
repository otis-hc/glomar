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
//! use glomar::hazmat::chacha;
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

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
pub(crate) mod aarch64;
#[cfg(test)]
mod tests;
#[cfg(all(
    target_arch = "wasm32",
    any(target_feature = "simd128", feature = "wasm-simd")
))]
pub(crate) mod wasm;
#[cfg(target_feature = "sse2")]
pub(crate) mod x86;

use crate::error::Unspecified;
use crate::platform::cpu::ChaChaTier;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, overwrite};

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
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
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
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
use chacha_rounds;

/// XORs `$in_out` with the keystream of `$state`, `4 * $lanes` blocks at a
/// time (a block per 32-bit lane) while more than `$min` bytes remain, and
/// returns the rest. With nothing to do, the registers are not set up (or
/// wiped).
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
macro_rules! xor_lanes {
    ($state:expr, $in_out:expr, $min:expr, $lanes:literal, $splat:path, $offsets:expr,
     $add:path, $xor:path, $rotl:ident, $transpose:path, $load:path, $store:path) => {{
        let state: &mut [u32; 16] = $state;
        let in_out: &mut [u8] = $in_out;
        if in_out.len() <= $min {
            in_out
        } else {
            let mut input = state.map(|w| $splat(w.cast_signed()));
            input[12] = $add(input[12], $offsets);
            let step = $splat(4 * $lanes);
            let rest =
                xor_chunks::<{ 4 * BLOCK_LEN * $lanes }>(state, in_out, $min, advance, |chunk| {
                    let mut x = input;
                    chacha_rounds!(x, $add, $xor, $rotl);
                    xor_keystream!(
                        chunk, x, input, $lanes, $add, $xor, $transpose, $load, $store
                    );
                    // `x`, like the rounds' spills, is left to the scrub that
                    // ends every public call: a wipe per chunk kept it on the
                    // stack.
                    input[12] = $add(input[12], step);
                });
            overwrite(&mut input, [$splat(0); 16]);
            rest
        }
    }};
}
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
use xor_lanes;

/// XORs `$chunk`, `4 * $lanes` blocks, with the keystream `$x + $input` of
/// 16 words, a block per 32-bit lane. The keystream goes from registers
/// straight into `$chunk`; `$load` and `$store` move one 16-byte piece per
/// 128-bit lane. `XSalsa20` shares it: its blocks are words in the same order.
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
macro_rules! xor_keystream {
    ($chunk:expr, $x:expr, $input:expr, $lanes:literal, $add:path, $xor:path,
     $transpose:path, $load:path, $store:path) => {{
        use $crate::hazmat::chacha::{BLOCK_LEN, piece, piece_mut};
        // Lane `l` of row `r` of word group `g` is bytes `16g..16g + 16`
        // of block `4l + r`.
        let lanes = $chunk.as_chunks_mut::<{ 4 * BLOCK_LEN }>().0;
        let (x_rows, input_rows) = ($x.as_chunks::<4>().0, $input.as_chunks::<4>().0);
        for (g, ([a, b, c, d], [ia, ib, ic, id])) in
            (0..x_rows.len()).zip(x_rows.iter().zip(input_rows))
        {
            let rows = $transpose([$add(*a, *ia), $add(*b, *ib), $add(*c, *ic), $add(*d, *id)]);
            for (r, row) in (0..rows.len()).zip(rows) {
                let mut data = [[0; 16]; $lanes];
                for (d, lane) in data.iter_mut().zip(lanes.iter()) {
                    if let Some(piece) = piece(lane, r, g) {
                        *d = *piece;
                    }
                }
                let out = $store($xor($load(&data), row));
                for (o, lane) in out.iter().zip(lanes.iter_mut()) {
                    if let Some(piece) = piece_mut(lane, r, g) {
                        *piece = *o;
                    }
                }
            }
        }
    }};
}
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
pub(crate) use xor_keystream;

/// Bytes `16g..16g + 16` of block `r` of `blocks`.
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
pub(crate) fn piece(blocks: &[u8; 4 * BLOCK_LEN], r: usize, g: usize) -> Option<&[u8; 16]> {
    blocks
        .as_chunks::<BLOCK_LEN>()
        .0
        .get(r)?
        .as_chunks()
        .0
        .get(g)
}

#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ),
    all(
        target_arch = "wasm32",
        any(target_feature = "simd128", feature = "wasm-simd")
    )
))]
pub(crate) fn piece_mut(
    blocks: &mut [u8; 4 * BLOCK_LEN],
    r: usize,
    g: usize,
) -> Option<&mut [u8; 16]> {
    blocks
        .as_chunks_mut::<BLOCK_LEN>()
        .0
        .get_mut(r)?
        .as_chunks_mut()
        .0
        .get_mut(g)
}

pub(crate) const fn add(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}

pub(crate) const fn xor(a: u32, b: u32) -> u32 {
    a ^ b
}

macro_rules! rotl {
    ($x:expr, $n:literal) => {
        $x.rotate_left($n)
    };
}
pub(crate) use rotl;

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
    scrubbed::<{ stack::OP }, _>(|| checked_apply(state(key, counter, nonce), in_out))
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
    scrubbed::<{ stack::OP }, _>(|| checked_apply(xstate(key, counter, nonce), in_out))
}

/// `HChaCha20` (draft-irtf-cfrg-xchacha-03 §2.2): derives `XChaCha20`'s
/// subkey from `key` and the nonce's first 16 bytes.
///
/// Protocols that build `NaCl`'s `crypto_box` on `XChaCha20`, such as
/// `DNSCrypt`, also apply it to an X25519 shared secret and zero input.
///
/// The result is secret: the caller wipes it.
#[must_use]
pub fn hchacha20(key: &[u8; KEY_LEN], nonce: &[u8; 16]) -> [u8; KEY_LEN] {
    scrubbed::<{ stack::OP }, _>(|| hchacha(key, nonce))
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
    let [k, n] = [key.as_chunks::<4>().0, nonce.as_chunks::<4>().0];
    let word = |words: &[[u8; 4]], i: usize| words.get(i).map_or(0, |w| u32::from_le_bytes(*w));
    let [c0, c1, c2, c3] = CONSTANTS;
    [
        c0,
        c1,
        c2,
        c3,
        word(k, 0),
        word(k, 1),
        word(k, 2),
        word(k, 3),
        word(k, 4),
        word(k, 5),
        word(k, 6),
        word(k, 7),
        counter,
        word(n, 0),
        word(n, 1),
        word(n, 2),
    ]
}

/// `XChaCha20`'s state: `ChaCha20` under the `HChaCha20` subkey of the nonce's
/// first 16 bytes, with the nonce `0^32 || nonce[16..24]`.
pub(crate) fn xstate(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; XNONCE_LEN]) -> [u32; 16] {
    let mut subkey = hchacha(key, nonce.first_chunk().unwrap_or(&[0; 16]));
    let mut short = [0; NONCE_LEN];
    short[4..].copy_from_slice(nonce.last_chunk::<8>().unwrap_or(&[0; 8]));
    let state = state(&subkey, counter, &short);
    overwrite(&mut subkey, [0; KEY_LEN]);
    state
}

/// [`hchacha20`]: the rounds on the key and a 16-byte nonce, with no final
/// addition; words 0-3 and 12-15 out.
pub(crate) fn hchacha(key: &[u8; KEY_LEN], nonce: &[u8; 16]) -> [u8; KEY_LEN] {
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
        #[cfg(target_feature = "sse2")]
        ChaChaTier::ChaChaAvx512(t) => x86::apply_avx512(t, state, in_out),
        #[cfg(target_feature = "sse2")]
        ChaChaTier::ChaChaAvx2(t) => x86::apply_avx2(t, state, in_out),
        #[cfg(target_feature = "sse2")]
        ChaChaTier::ChaChaSsse3(t) => x86::apply_ssse3(t, state, in_out),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        ChaChaTier::ChaChaNeon(t) => aarch64::apply_neon(t, state, in_out),
        #[cfg(all(
            target_arch = "wasm32",
            any(target_feature = "simd128", feature = "wasm-simd")
        ))]
        ChaChaTier::ChaChaSimd128(t) => wasm::apply_simd128(t, state, in_out),
        ChaChaTier::SoftChaCha(_) => apply_scalar(state, in_out),
    }
}

/// [`apply_keystream`] a block at a time.
fn apply_scalar(state: &mut [u32; 16], in_out: &mut [u8]) {
    let mut s = *state;
    xor_chunks::<BLOCK_LEN>(state, in_out, 0, advance, |chunk| {
        let mut keystream = block(&s);
        for (b, k) in chunk.iter_mut().zip(&keystream) {
            *b ^= k;
        }
        overwrite(&mut keystream, [0; BLOCK_LEN]);
        advance(&mut s, 1);
    });
    overwrite(&mut s, [0; 16]);
}

/// Moves `state`'s block counter on by `blocks`.
const fn advance(state: &mut [u32; 16], blocks: u32) {
    state[12] = state[12].wrapping_add(blocks);
}

/// Runs `xor`, which XORs `N` bytes with the keystream and moves its own
/// counter on by `N / 64` blocks, over `in_out` while more than `min` bytes
/// remain, and returns the rest. A short last chunk goes through a buffer,
/// wiped after. `advance` moves `state`'s counter on by the blocks used.
pub(crate) fn xor_chunks<'a, const N: usize>(
    state: &mut [u32; 16],
    mut in_out: &'a mut [u8],
    min: usize,
    advance: impl Fn(&mut [u32; 16], u32),
    mut xor: impl FnMut(&mut [u8; N]),
) -> &'a mut [u8] {
    while in_out.len() > min {
        let len = in_out.len().min(N);
        let (chunk, rest) = core::mem::take(&mut in_out).split_at_mut(len);
        if let Ok(chunk) = <&mut [u8; N]>::try_from(&mut *chunk) {
            xor(chunk);
        } else {
            let mut buffer = [0; N];
            for (b, c) in buffer.iter_mut().zip(chunk.iter()) {
                *b = *c;
            }
            xor(&mut buffer);
            for (c, b) in chunk.iter_mut().zip(buffer.iter()) {
                *c = *b;
            }
            buffer.zeroize();
        }
        // The blocks used, not `N / 64`: a later call continues the keystream.
        let used = u32::try_from(len.div_ceil(BLOCK_LEN)).unwrap_or_default();
        advance(state, used);
        in_out = rest;
    }
    in_out
}
