//! AES with the Armv8 Cryptographic Extension: AESE, AESD, AESMC and AESIMC
//! (Arm ARM, A64). AESE is `SubBytes(ShiftRows(state ^ key))`, so a round
//! is AESE then AESMC, with the last round key added after; AESD likewise
//! runs the Equivalent Inverse Cipher (FIPS 197 §5.3.5), whose round keys
//! AESIMC derives per call (a dozen instructions, so only the cipher's keys
//! are stored). Eight blocks are in flight at a time.

#[cfg(miri)]
use super::aarch64_miri::{vaesdq_u8, vaeseq_u8, vaesimcq_u8, vaesmcq_u8};
use super::{Block, MAX_ROUNDS};
use crate::platform::cpu;
use crate::platform::neon::{load_u8, store_u8};
use crate::platform::zeroize::overwrite;
use core::arch::aarch64::{uint8x16_t, vdupq_n_u8, veorq_u8};
#[cfg(not(miri))]
use core::arch::aarch64::{vaesdq_u8, vaeseq_u8, vaesimcq_u8, vaesmcq_u8};

/// The cipher's round keys.
#[derive(Clone)]
pub(super) struct RoundKeys([Block; MAX_ROUNDS + 1]);

impl RoundKeys {
    pub(super) const ZERO: Self = Self([[0; 16]; MAX_ROUNDS + 1]);

    pub(super) fn new(token: cpu::ArmAes, key: &[u8]) -> Self {
        Self(super::expand(key, |word| sub_word(token, word)))
    }
}

/// Proof that the AES extension is usable.
#[derive(Clone, Copy)]
pub(super) struct ArmAes(());

impl From<&cpu::ArmAes> for ArmAes {
    fn from(_: &cpu::ArmAes) -> Self {
        Self(())
    }
}

impl Drop for RoundKeys {
    fn drop(&mut self) {
        overwrite(&mut self.0, [[0; 16]; MAX_ROUNDS + 1]);
    }
}

pub(super) fn encrypt(_: ArmAes, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-extension function")]
    // SAFETY: the token proves the AES extension is available.
    unsafe {
        crypt(&keys.0, rounds, blocks, true);
    }
}

pub(super) fn decrypt(_: ArmAes, keys: &RoundKeys, rounds: usize, blocks: &mut [Block]) {
    #[allow(unsafe_code, reason = "calls an AES-extension function")]
    // SAFETY: the token proves the AES extension is available.
    unsafe {
        decrypt_inverse(&keys.0, rounds, blocks);
    }
}

#[target_feature(enable = "aes")]
fn decrypt_inverse(enc: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block]) {
    let mut dec = inverse_keys(enc, rounds);
    crypt(&dec, rounds, blocks, false);
    overwrite(&mut dec, [[0; 16]; MAX_ROUNDS + 1]);
}

fn sub_word(_: cpu::ArmAes, word: u32) -> u32 {
    #[allow(unsafe_code, reason = "calls an AES-extension function")]
    // SAFETY: the token proves the AES extension is available.
    unsafe {
        sub_word_aese(word)
    }
}

/// `SubWord`: AESE with a zero key on four copies of `word`, which
/// `ShiftRows` leaves in place, then any one column.
#[target_feature(enable = "aes")]
fn sub_word_aese(word: u32) -> u32 {
    let mut copies = [0; 16];
    for chunk in copies.as_chunks_mut::<4>().0 {
        *chunk = word.to_le_bytes();
    }
    let [a, b, c, d, ..] = store_u8(vaeseq_u8(load_u8(&copies), vdupq_n_u8(0)));
    u32::from_le_bytes([a, b, c, d])
}

/// `dw[0] = w[Nr]`, `dw[i] = InvMixColumns(w[Nr - i])`, `dw[Nr] = w[0]`.
#[target_feature(enable = "aes")]
fn inverse_keys(enc: &[Block; MAX_ROUNDS + 1], rounds: usize) -> [Block; MAX_ROUNDS + 1] {
    let mut dec = [[0; 16]; MAX_ROUNDS + 1];
    let used = enc.get(..=rounds).unwrap_or_default();
    for (i, (d, e)) in dec.iter_mut().zip(used.iter().rev()).enumerate() {
        *d = if i == 0 || i == rounds {
            *e
        } else {
            store_u8(vaesimcq_u8(load_u8(e)))
        };
    }
    dec
}

/// Encrypts with `keys`, or decrypts with the inverse cipher's.
#[target_feature(enable = "aes")]
fn crypt(keys: &[Block; MAX_ROUNDS + 1], rounds: usize, blocks: &mut [Block], encrypt: bool) {
    let mut keys = keys.map(|key| load_u8(&key));
    let middle = keys.get(..rounds.wrapping_sub(1)).unwrap_or_default();
    let (last, add) = match keys.get(rounds.wrapping_sub(1)..=rounds) {
        Some(&[last, add]) => (last, add),
        _ => (vdupq_n_u8(0), vdupq_n_u8(0)),
    };
    let cipher = |state: &mut [uint8x16_t]| {
        for &key in middle {
            for s in state.iter_mut() {
                *s = if encrypt {
                    vaesmcq_u8(vaeseq_u8(*s, key))
                } else {
                    vaesimcq_u8(vaesdq_u8(*s, key))
                };
            }
        }
        for s in state.iter_mut() {
            let last_round = if encrypt {
                vaeseq_u8(*s, last)
            } else {
                vaesdq_u8(*s, last)
            };
            *s = veorq_u8(last_round, add);
        }
    };

    let (eights, rest) = blocks.as_chunks_mut::<8>();
    for eight in eights {
        let mut state = eight.map(|block| load_u8(&block));
        cipher(&mut state);
        for (block, s) in eight.iter_mut().zip(state) {
            *block = store_u8(s);
        }
    }
    for block in rest {
        let mut state = [load_u8(block)];
        cipher(&mut state);
        let [s] = state;
        *block = store_u8(s);
    }
    overwrite(&mut keys, [vdupq_n_u8(0); MAX_ROUNDS + 1]);
}
