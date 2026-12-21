//! The `Salsa20` and `XSalsa20` stream ciphers and `HSalsa20`, unauthenticated.
//!
//! `Salsa20` is Bernstein's [Salsa20 specification]; `XSalsa20` and `HSalsa20`
//! are from [Extending the Salsa20 nonce]. `NaCl`'s `crypto_secretbox` and
//! `crypto_box` are built on them, and protocols such as `DNSCrypt` still use
//! those. Neither `ring` nor `aws-lc-rs` exposes them. `crypto_secretbox` is
//! [`aead::XSALSA20_POLY1305`]; for new protocols, prefer
//! [`aead::XCHACHA20_POLY1305`].
//!
//! A key and nonce must never encrypt two different messages: the keystream
//! repeats, and the XOR of the two ciphertexts cancels it. `XSalsa20`'s 24-byte
//! nonces are long enough to pick at random; `Salsa20`'s 8-byte ones are not.
//!
//! The block counter is 64 bits. A call that would run past block
//! `2^64 - 1` fails instead of wrapping around.
//!
//! Only additions, XORs and fixed rotations: constant time by construction.
//! It runs on `ChaCha20`'s tiers ([`cpu::chacha20`]): four, eight or sixteen
//! blocks at once in SIMD registers.
//!
//! # Example
//!
//! ```
//! use glomar::hazmat::salsa;
//!
//! let (key, nonce) = ([0x42; 32], [0x24; 24]);
//! let mut buffer = *b"attack at dawn";
//! salsa::xsalsa20(&key, &nonce, 0, &mut buffer)?;
//! salsa::xsalsa20(&key, &nonce, 0, &mut buffer)?;
//! assert_eq!(&buffer, b"attack at dawn");
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```
//!
//! [Salsa20 specification]: https://cr.yp.to/snuffle/spec.pdf
//! [Extending the Salsa20 nonce]: https://cr.yp.to/snuffle/xsalsa-20110204.pdf
//! [`aead::XCHACHA20_POLY1305`]: crate::aead::XCHACHA20_POLY1305
//! [`aead::XSALSA20_POLY1305`]: crate::aead::XSALSA20_POLY1305
//! [`cpu::chacha20`]: crate::cpu::chacha20

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(test)]
mod tests;
#[cfg(all(
    target_arch = "wasm32",
    any(target_feature = "simd128", feature = "wasm-simd")
))]
mod wasm;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::error::Unspecified;
use crate::hazmat::chacha::{BLOCK_LEN, add, rotl, xor, xor_chunks};
use crate::platform::cpu::ChaChaTier;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::overwrite;

/// The key length in bytes.
pub const KEY_LEN: usize = 32;

/// `Salsa20`'s nonce length in bytes.
pub const NONCE_LEN: usize = 8;

/// `XSalsa20`'s nonce length in bytes.
pub const XNONCE_LEN: usize = 24;

/// "expand 32-byte k", as for `ChaCha20`.
const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// XORs `in_out` with the `Salsa20` keystream of `key` and `nonce`, from
/// block `counter` on. Encryption and decryption are the same operation.
///
/// The 8-byte nonce is too short to pick at random: use a counter, or
/// [`xsalsa20`].
///
/// # Errors
///
/// [`Unspecified`] if `in_out` would run past block `2^64 - 1`; it is then
/// left unchanged.
pub fn salsa20(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    counter: u64,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    apply_checked(|| salsa20_state(key, *nonce, counter), counter, in_out)
}

/// XORs `in_out` with the `XSalsa20` keystream of `key` and `nonce`, from
/// block `counter` on. Encryption and decryption are the same operation.
///
/// # Errors
///
/// [`Unspecified`] if `in_out` would run past block `2^64 - 1`; it is then
/// left unchanged.
pub fn xsalsa20(
    key: &[u8; KEY_LEN],
    nonce: &[u8; XNONCE_LEN],
    counter: u64,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    apply_checked(|| xsalsa20_state(key, nonce, counter), counter, in_out)
}

fn apply_checked(
    state: impl FnOnce() -> [u32; 16],
    counter: u64,
    in_out: &mut [u8],
) -> Result<(), Unspecified> {
    scrubbed::<{ stack::OP }, _>(|| {
        if !fits(counter, in_out.len()) {
            return Err(Unspecified);
        }
        let mut state = state();
        apply_keystream(&mut state, in_out);
        overwrite(&mut state, [0; 16]);
        Ok(())
    })
}

/// The `Salsa20` state at block `counter`.
pub(crate) fn salsa20_state(
    key: &[u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    counter: u64,
) -> [u32; 16] {
    let mut input = [0; 16];
    input[..8].copy_from_slice(&nonce);
    input[8..].copy_from_slice(&counter.to_le_bytes());
    state(key, &input)
}

/// The `XSalsa20` state at block `counter`: `Salsa20` under the `HSalsa20`
/// subkey of the nonce's first 16 bytes, with its last 8 as the nonce.
pub(crate) fn xsalsa20_state(
    key: &[u8; KEY_LEN],
    nonce: &[u8; XNONCE_LEN],
    counter: u64,
) -> [u32; 16] {
    let mut subkey = hsalsa(key, nonce.first_chunk().unwrap_or(&[0; 16]));
    let tail = nonce.last_chunk().copied().unwrap_or([0; NONCE_LEN]);
    let state = salsa20_state(&subkey, tail, counter);
    overwrite(&mut subkey, [0; KEY_LEN]);
    state
}

/// XORs `in_out` with the keystream from `state`, whose counter advances
/// past it. The caller checks the counter does not wrap.
pub(crate) fn apply_keystream(state: &mut [u32; 16], in_out: &mut [u8]) {
    apply_keystream_with(ChaChaTier::get(), state, in_out);
}

/// `HSalsa20`: derives `XSalsa20`'s subkey from `key` and a 16-byte `input`.
///
/// The `Salsa20` rounds with no final addition; words 0, 5, 10, 15 and 6-9
/// out. `NaCl`'s `crypto_box` derives its key as `HSalsa20` of the X25519
/// shared secret and zero input.
///
/// The result is secret: the caller wipes it.
#[must_use]
pub fn hsalsa20(key: &[u8; KEY_LEN], input: &[u8; 16]) -> [u8; KEY_LEN] {
    scrubbed::<{ stack::OP }, _>(|| hsalsa(key, input))
}

/// One quarter round on words `a`, `b`, `c` and `d` of `$x`, from the lane
/// operations `$add`, `$xor` and `$rotl!(v, n)`.
macro_rules! quarter_round {
    ($x:ident, $a:literal, $b:literal, $c:literal, $d:literal, $add:path, $xor:path, $rotl:ident) => {
        $x[$b] = $xor($x[$b], $rotl!($add($x[$a], $x[$d]), 7));
        $x[$c] = $xor($x[$c], $rotl!($add($x[$b], $x[$a]), 9));
        $x[$d] = $xor($x[$d], $rotl!($add($x[$c], $x[$b]), 13));
        $x[$a] = $xor($x[$a], $rotl!($add($x[$d], $x[$c]), 18));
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

/// The 20 rounds on `$x`, 16 words of any lane width: alternating column
/// and row rounds.
macro_rules! salsa_rounds {
    ($x:ident, $add:path, $xor:path, $rotl:ident) => {
        for _ in 0..10 {
            quarter_round!($x, 0, 4, 8, 12, $add, $xor, $rotl);
            quarter_round!($x, 5, 9, 13, 1, $add, $xor, $rotl);
            quarter_round!($x, 10, 14, 2, 6, $add, $xor, $rotl);
            quarter_round!($x, 15, 3, 7, 11, $add, $xor, $rotl);
            quarter_round!($x, 0, 1, 2, 3, $add, $xor, $rotl);
            quarter_round!($x, 5, 6, 7, 4, $add, $xor, $rotl);
            quarter_round!($x, 10, 11, 8, 9, $add, $xor, $rotl);
            quarter_round!($x, 15, 12, 13, 14, $add, $xor, $rotl);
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
use salsa_rounds;

/// `ChaCha20`'s `xor_lanes` for `Salsa20`: its 64-bit block counter, in words
/// 8 and 9, is set per chunk from `counter_words` (loaded by `$words`), as a
/// lane's low word may carry into its high one.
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
    ($state:expr, $in_out:expr, $min:expr, $lanes:literal, $splat:path, $words:path,
     $add:path, $xor:path, $rotl:ident, $transpose:path, $load:path, $store:path) => {{
        let state: &mut [u32; 16] = $state;
        let in_out: &mut [u8] = $in_out;
        if in_out.len() <= $min {
            in_out
        } else {
            let mut input = state.map(|w| $splat(w.cast_signed()));
            let mut counter = counter(state);
            let rest =
                xor_chunks::<{ 4 * BLOCK_LEN * $lanes }>(state, in_out, $min, advance, |chunk| {
                    let [low, high] = counter_words::<{ 4 * $lanes }>(counter);
                    [input[8], input[9]] = [$words(&low), $words(&high)];
                    let mut x = input;
                    salsa_rounds!(x, $add, $xor, $rotl);
                    xor_keystream!(
                        chunk, x, input, $lanes, $add, $xor, $transpose, $load, $store
                    );
                    counter = counter.wrapping_add(4 * $lanes);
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

/// The low and the high words of the block counters `counter`,
/// `counter + 1`, ..., `counter + N - 1`.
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
fn counter_words<const N: usize>(counter: u64) -> [[u32; N]; 2] {
    let mut words = [[0; N]; 2];
    let [low, high] = &mut words;
    let mut counter = counter;
    for (l, h) in low.iter_mut().zip(high) {
        [*l, *h] = le_words(&counter.to_le_bytes());
        counter = counter.wrapping_add(1);
    }
    words
}

/// `state`'s 64-bit block counter.
fn counter(state: &[u32; 16]) -> u64 {
    let [low, high] = [state[8], state[9]].map(u32::to_le_bytes);
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&low);
    bytes[4..].copy_from_slice(&high);
    u64::from_le_bytes(bytes)
}

/// Moves `state`'s block counter on by `blocks`.
fn advance(state: &mut [u32; 16], blocks: u32) {
    let counter = counter(state).wrapping_add(u64::from(blocks));
    [state[8], state[9]] = le_words(&counter.to_le_bytes());
}

/// The initial state: constants on the diagonal, the key around them and
/// the 16-byte input (nonce then block counter, for `Salsa20`) in words 6-9.
fn state(key: &[u8; KEY_LEN], input: &[u8; 16]) -> [u32; 16] {
    let [k0, k1, k2, k3, k4, k5, k6, k7] = le_words(key);
    let [i0, i1, i2, i3] = le_words(input);
    let [c0, c1, c2, c3] = CONSTANTS;
    [
        c0, k0, k1, k2, k3, c1, i0, i1, i2, i3, c2, k4, k5, k6, k7, c3,
    ]
}

pub(crate) fn hsalsa(key: &[u8; KEY_LEN], input: &[u8; 16]) -> [u8; KEY_LEN] {
    let mut x = state(key, input);
    salsa_rounds!(x, add, xor, rotl);
    let [x0, _, _, _, _, x5, x6, x7, x8, x9, x10, _, _, _, _, x15] = x;
    let mut out = [0; KEY_LEN];
    for (o, w) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([x0, x5, x10, x15, x6, x7, x8, x9])
    {
        *o = w.to_le_bytes();
    }
    overwrite(&mut x, [0; 16]);
    out
}

/// The `Salsa20` block function: the rounds, then the input added.
fn block(state: &[u32; 16]) -> [u8; BLOCK_LEN] {
    let mut x = *state;
    salsa_rounds!(x, add, xor, rotl);
    let mut out = [0; BLOCK_LEN];
    for ((o, x), s) in out.as_chunks_mut::<4>().0.iter_mut().zip(x).zip(state) {
        *o = x.wrapping_add(*s).to_le_bytes();
    }
    overwrite(&mut x, [0; 16]);
    out
}

/// XORs `in_out` with the keystream from `state`, whose counter advances
/// past it. The caller checks the counter does not wrap.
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

/// [`apply_keystream_with`] a block at a time: what the SIMD kernels leave
/// when one block remains, as a pass over a whole group costs more.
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

/// Whether `len` bytes from block `counter` stay within the 64-bit counter.
fn fits(counter: u64, len: usize) -> bool {
    u128::try_from(len.div_ceil(BLOCK_LEN))
        .ok()
        .and_then(|blocks| blocks.checked_add(u128::from(counter)))
        .is_some_and(|end| end <= 1 << 64)
}

fn le_words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut words = [0; N];
    for (w, b) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*b);
    }
    words
}
