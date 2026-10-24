//! The AES block cipher (FIPS 197) for AES-128, AES-192 and AES-256.
//!
//! [`Aes`] picks the best implementation for the CPU once per key (see
//! [`crate::cpu`]): VAES on 512- or 256-bit registers, AES-NI, or bitsliced
//! software. Modes only see [`Aes::encrypt_blocks`] and
//! [`Aes::decrypt_blocks`], so they are the same code for every one.

mod soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::cpu::{self, AesTier};
use crate::zeroize::overwrite;

pub(crate) const BLOCK_LEN: usize = 16;
pub(crate) type Block = [u8; BLOCK_LEN];

const MAX_ROUNDS: usize = 14;

/// An expanded AES key. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Aes {
    rounds: usize,
    keys: Keys,
}

#[derive(Clone)]
enum Keys {
    Soft(soft::RoundKeys, cpu::SoftAes),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Ni(x86::RoundKeys, cpu::AesNi),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vaes256(x86::RoundKeys, cpu::Vaes256),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vaes512(x86::RoundKeys, cpu::Vaes512),
}

impl Aes {
    /// Expands a 16-, 24- or 32-byte key; `None` for other lengths.
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        let rounds = rounds(key.len())?;
        Some(Self::with_tier(key, rounds, AesTier::get()))
    }

    /// Expands a key whose length is checked at compile time.
    pub(crate) fn from_key<const N: usize>(key: &[u8; N]) -> Self {
        const { assert!(N == 16 || N == 24 || N == 32) };
        Self::with_tier(key, N.wrapping_add(24) >> 2, AesTier::get())
    }

    fn with_tier(key: &[u8], rounds: usize, tier: AesTier) -> Self {
        let keys = match tier {
            AesTier::SoftAes(t) => {
                let mut round_keys = expand(key, soft::sub_word);
                let keys = Keys::Soft(soft::RoundKeys::new(&round_keys), t);
                overwrite(&mut round_keys, [[0; 16]; MAX_ROUNDS + 1]);
                keys
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::AesNi(t) => Keys::Ni(hardware_keys((&t).into(), key, rounds), t),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::Vaes256(t) => Keys::Vaes256(hardware_keys((&t).into(), key, rounds), t),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::Vaes512(t) => Keys::Vaes512(hardware_keys((&t).into(), key, rounds), t),
        };
        Self { rounds, keys }
    }

    /// Encrypts each block in place (ECB on whole blocks).
    pub(crate) fn encrypt_blocks(&self, blocks: &mut [Block]) {
        let rounds = self.rounds;
        match &self.keys {
            Keys::Soft(k, _) => soft::encrypt_blocks(k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Ni(k, t) => x86::encrypt(t.into(), k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes256(k, t) => x86::encrypt_vaes256(t.into(), k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes512(k, t) => x86::encrypt_vaes512(t.into(), k, rounds, blocks),
        }
    }

    /// Decrypts each block in place.
    pub(crate) fn decrypt_blocks(&self, blocks: &mut [Block]) {
        let rounds = self.rounds;
        match &self.keys {
            Keys::Soft(k, _) => soft::decrypt_blocks(k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Ni(k, t) => x86::decrypt(t.into(), k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes256(k, t) => x86::decrypt_vaes256(t.into(), k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes512(k, t) => x86::decrypt_vaes512(t.into(), k, rounds, blocks),
        }
    }

    pub(crate) fn encrypt_block(&self, block: Block) -> Block {
        let mut blocks = [block];
        self.encrypt_blocks(&mut blocks);
        let [out] = blocks;
        out
    }

    pub(crate) fn decrypt_block(&self, block: Block) -> Block {
        let mut blocks = [block];
        self.decrypt_blocks(&mut blocks);
        let [out] = blocks;
        out
    }

    /// XORs `data` with the keystream `E(counter), E(step(counter)), ...`
    /// and leaves `counter` at the block after the last one used.
    pub(crate) fn ctr(&self, counter: &mut Block, step: fn(&mut Block), data: &mut [u8]) {
        // As many blocks as VAES-512 runs at once.
        const BATCH: usize = 32;
        let mut keystream = [[0; BLOCK_LEN]; BATCH];
        for chunk in data.chunks_mut(BATCH * BLOCK_LEN) {
            let blocks = chunk.len().div_ceil(BLOCK_LEN);
            let used = keystream.get_mut(..blocks).unwrap_or_default();
            for block in used.iter_mut() {
                *block = *counter;
                step(counter);
            }
            self.encrypt_blocks(used);
            for (byte, key) in chunk.iter_mut().zip(used.as_flattened()) {
                *byte ^= key;
            }
        }
        overwrite(&mut keystream, [[0; BLOCK_LEN]; BATCH]);
    }
}

#[cfg(tachyon_audit)]
impl Aes {
    /// The bitsliced implementation, if this build has it.
    pub(crate) fn soft(key: &[u8]) -> Option<Self> {
        let rounds = rounds(key.len())?;
        cpu::SoftAes::get().map(|t| Self::with_tier(key, rounds, AesTier::SoftAes(t)))
    }
}

/// The bitsliced S-box, for `tools/ct-audit`.
#[cfg(tachyon_audit)]
pub(crate) const fn sbox(mut planes: [u64; 8]) -> [u64; 8] {
    soft::sub_bytes(&mut planes);
    planes
}

/// `Nr` for a key of `len` bytes.
const fn rounds(len: usize) -> Option<usize> {
    match len {
        16 => Some(10),
        24 => Some(12),
        32 => Some(14),
        _ => None,
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn hardware_keys(aesni: x86::Aesni, key: &[u8], rounds: usize) -> x86::RoundKeys {
    let mut enc = expand(key, |word| x86::sub_word(aesni, word));
    let keys = x86::RoundKeys::new(aesni, enc, rounds);
    overwrite(&mut enc, [[0; 16]; MAX_ROUNDS + 1]);
    keys
}

/// `KeyExpansion` (FIPS 197 §5.2). The key is `Nk` words; each further
/// group of `Nk` words is the previous group with the running word XOR-ed in,
/// which starts as `SubWord(RotWord(last)) ^ Rcon` and, for AES-256, passes
/// through `SubWord` once more halfway. Unused trailing round keys stay zero.
fn expand(key: &[u8], sub_word: impl Fn(u32) -> u32) -> [Block; MAX_ROUNDS + 1] {
    let mut words = [0u32; 4 * (MAX_ROUNDS + 1)];
    let mut buffer = [0u32; 8];
    let nk = key.len() >> 2;
    let total = nk.wrapping_add(7) << 2; // 4 (Nr + 1), as Nr = Nk + 6

    let group = buffer.get_mut(..nk).unwrap_or_default();
    for (word, bytes) in group.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut out = words.get_mut(..total).unwrap_or_default().iter_mut();
    out.by_ref().zip(group.iter()).for_each(|(o, w)| *o = *w);

    let mut rcon = 1u8;
    while out.len() > 0 {
        let last = group.last().copied().unwrap_or(0);
        // A word's first byte is its low byte, so RotWord rotates right.
        let mut running = sub_word(last.rotate_right(8)) ^ u32::from(rcon);
        rcon = (rcon << 1) ^ (0x1b & 0u8.wrapping_sub(rcon >> 7));
        for (i, word) in group.iter_mut().enumerate() {
            if i == 4 && nk == 8 {
                running = sub_word(running);
            }
            *word ^= running;
            running = *word;
        }
        out.by_ref().zip(group.iter()).for_each(|(o, w)| *o = *w);
    }

    let mut round_keys = [[0; BLOCK_LEN]; MAX_ROUNDS + 1];
    for (round_key, four) in round_keys.iter_mut().zip(words.as_chunks::<4>().0) {
        for (bytes, word) in round_key.as_chunks_mut::<4>().0.iter_mut().zip(four) {
            *bytes = word.to_le_bytes();
        }
    }
    overwrite(&mut words, [0; 4 * (MAX_ROUNDS + 1)]);
    overwrite(&mut buffer, [0; 8]);
    round_keys
}

/// Increments the whole block as a 128-bit big-endian integer.
pub(crate) const fn increment_be128(block: &mut Block) {
    *block = u128::from_be_bytes(*block).wrapping_add(1).to_be_bytes();
}

/// Increments the last four bytes as a 32-bit big-endian integer (`inc32`,
/// SP 800-38D §6.2).
pub(crate) const fn increment_be32(block: &mut Block) {
    if let Some((_, tail)) = block.split_last_chunk_mut::<4>() {
        *tail = u32::from_be_bytes(*tail).wrapping_add(1).to_be_bytes();
    }
}

#[cfg(test)]
mod tests;
