//! Magma (GOST R 34.12-2015, now GOST 34.12-2018; RFC 8891), the Russian
//! national block cipher with 64-bit blocks and 256-bit keys: GOST 28147-89
//! with fixed S-boxes and big-endian words.
//!
//! A 32-round Feistel network. The round function adds the round key mod
//! `2^32`, looks each nibble up in its own 4-bit S-box and rotates left by
//! 11. No tier reads memory at a secret index.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
#[cfg(target_feature = "sse2")]
mod avx512;
mod soft;
#[cfg(any(
    target_feature = "sse2",
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    )
))]
mod vector;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::block::{BlockCipher64, Direction};
use crate::platform::cpu::MagmaTier;
use crate::platform::zeroize::overwrite;

const BLOCK_LEN: usize = 8;
type Block = [u8; BLOCK_LEN];

/// `Pi'_0`, of the lowest nibble, to `Pi'_7` (§4.1): the parameter set
/// `id-tc26-gost-28147-param-Z`.
const SBOXES: [[u8; 16]; 8] = [
    [12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1],
    [6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15],
    [11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0],
    [12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11],
    [7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12],
    [5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0],
    [8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7],
    [1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2],
];

/// `K_1` to `K_8`: the rounds take them in order three times and then
/// backwards (§4.3), and to decrypt, the other way around.
type RoundKeys = [u32; 8];

/// Whether each pass of eight rounds takes the keys backwards.
const fn passes(direction: Direction) -> [bool; 4] {
    match direction {
        Direction::Encrypt => [false, false, false, true],
        Direction::Decrypt => [false, true, true, true],
    }
}

/// `keys` for one pass.
fn pass<T>(keys: &[T; 8], backwards: bool) -> impl Iterator<Item = &T> {
    let mut keys = keys.iter();
    core::iter::from_fn(move || {
        if backwards {
            keys.next_back()
        } else {
            keys.next()
        }
    })
}

/// A key. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Magma(RoundKeys);

impl BlockCipher64 for Magma {
    fn new(key: &[u8]) -> Option<Self> {
        let key: &[u8; 32] = key.try_into().ok()?;
        let mut keys = [0; 8];
        for (k, bytes) in keys.iter_mut().zip(key.as_chunks::<4>().0) {
            *k = u32::from_be_bytes(*bytes);
        }
        Some(Self(keys))
    }

    fn encrypt_block(&self, block: Block) -> Block {
        let mut blocks = [block];
        self.encrypt_blocks(&mut blocks);
        let [out] = blocks;
        out
    }

    fn decrypt_block(&self, block: Block) -> Block {
        let mut blocks = [block];
        self.decrypt_blocks(&mut blocks);
        let [out] = blocks;
        out
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(MagmaTier::get(), Direction::Encrypt, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(MagmaTier::get(), Direction::Decrypt, blocks);
    }
}

impl Magma {
    fn crypt(&self, tier: MagmaTier, direction: Direction, blocks: &mut [Block]) {
        let keys = &self.0;
        match tier {
            MagmaTier::SoftMagma(_) => soft::crypt(keys, direction, blocks),
            #[cfg(target_feature = "sse2")]
            MagmaTier::MagmaAvx512(t) => avx512::crypt(t, keys, direction, blocks),
            #[cfg(target_feature = "sse2")]
            MagmaTier::MagmaAvx2(t) => x86::crypt_avx2(t, keys, direction, blocks),
            #[cfg(target_feature = "sse2")]
            MagmaTier::MagmaSsse3(t) => x86::crypt_ssse3(t, keys, direction, blocks),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            MagmaTier::MagmaNeon(t) => aarch64::crypt(t, keys, direction, blocks),
        }
    }
}

impl Drop for Magma {
    fn drop(&mut self) {
        overwrite(&mut self.0, [0; 8]);
    }
}

#[cfg(test)]
mod tests;
