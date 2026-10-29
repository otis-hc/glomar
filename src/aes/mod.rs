//! The AES block cipher (FIPS 197) for AES-128, AES-192 and AES-256.
//!
//! [`Aes`] picks the best implementation for the CPU once per key (see
//! [`crate::platform::cpu`]): VAES on 512- or 256-bit registers, AES-NI (with
//! AVX's encoding where available), the
//! Armv8 AES instructions, or bitsliced software, behind [`BlockCipher`], so every mode is the same code
//! for each.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(all(target_arch = "aarch64", miri))]
mod aarch64_miri;
mod soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::block::{
    BLOCK_LEN, Block, BlockCipher, Counter, Direction, portable_ctr, portable_gctr_ghash,
    portable_xex,
};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use crate::platform::cpu::Proof;
use crate::platform::cpu::{self, AesTier};
use crate::platform::zeroize::{Zeroize, overwrite};
use crate::polyval::Hash;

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
    NiAvx(x86::RoundKeys, cpu::AesNiAvx),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vaes256(x86::RoundKeys, cpu::Vaes256),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vaes512(x86::RoundKeys, cpu::Vaes512),
    #[cfg(target_arch = "aarch64")]
    Arm(aarch64::RoundKeys, cpu::ArmAes),
}

impl Aes {
    fn with_tier(key: &[u8], rounds: usize, tier: AesTier) -> Self {
        let mut aes = Self::zeroed(rounds, tier);
        aes.expand(key, true);
        aes
    }

    /// Zero keys for [`Self::expand`] to fill in place, each arm built
    /// whole: LLVM keeps the copy of keys expanded (or a `Keys` built)
    /// first and then moved.
    #[inline]
    const fn zeroed(rounds: usize, tier: AesTier) -> Self {
        match tier {
            AesTier::SoftAes(t) => Self {
                rounds,
                keys: Keys::Soft(soft::RoundKeys::ZERO, t),
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::AesNi(t) => Self {
                rounds,
                keys: Keys::Ni(x86::RoundKeys::ZERO, t),
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::AesNiAvx(t) => Self {
                rounds,
                keys: Keys::NiAvx(x86::RoundKeys::ZERO, t),
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::Vaes256(t) => Self {
                rounds,
                keys: Keys::Vaes256(x86::RoundKeys::ZERO, t),
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            AesTier::Vaes512(t) => Self {
                rounds,
                keys: Keys::Vaes512(x86::RoundKeys::ZERO, t),
            },
            #[cfg(target_arch = "aarch64")]
            AesTier::ArmAes(t) => Self {
                rounds,
                keys: Keys::Arm(aarch64::RoundKeys::ZERO, t),
            },
        }
    }

    /// Expands `key` into [`Self::zeroed`] keys. The x86 hardware tiers
    /// derive the decryption round keys only if `decrypts` (see
    /// [`EncryptOnly`]); the others need none stored.
    #[inline]
    fn expand(&mut self, key: &[u8], decrypts: bool) {
        match self.keys {
            Keys::Soft(ref mut k, _) => {
                let mut round_keys = expand(key, soft::sub_word);
                *k = soft::RoundKeys::new(&round_keys);
                round_keys.as_flattened_mut().zeroize();
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Ni(ref mut k, t) => k.expand(t, key, self.rounds, decrypts),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::NiAvx(ref mut k, t) => k.expand(t, key, self.rounds, decrypts),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes256(ref mut k, t) => k.expand(t, key, self.rounds, decrypts),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes512(ref mut k, t) => k.expand(t, key, self.rounds, decrypts),
            #[cfg(target_arch = "aarch64")]
            Keys::Arm(ref mut k, t) => *k = aarch64::RoundKeys::new(t, key),
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let _ = decrypts;
    }
}

impl BlockCipher for Aes {
    fn new(key: &[u8]) -> Option<Self> {
        let rounds = rounds(key.len())?;
        Some(Self::with_tier(key, rounds, AesTier::get()))
    }

    fn encrypt_block(&self, block: Block) -> Block {
        self.crypt_block(Direction::Encrypt, block)
    }

    fn decrypt_block(&self, block: Block) -> Block {
        self.crypt_block(Direction::Decrypt, block)
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        let rounds = self.rounds;
        match &self.keys {
            Keys::Soft(k, _) => soft::encrypt_blocks(k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Ni(k, t) => x86::encrypt(t, k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::NiAvx(k, t) => x86::encrypt_avx(t, k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes256(k, t) => x86::encrypt_vaes256(t, k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes512(k, t) => x86::encrypt_vaes512(t, k, rounds, blocks),
            #[cfg(target_arch = "aarch64")]
            Keys::Arm(k, t) => aarch64::encrypt(t, k, rounds, blocks),
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        let rounds = self.rounds;
        match &self.keys {
            Keys::Soft(k, _) => soft::decrypt_blocks(k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Ni(k, t) => x86::decrypt(t, k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::NiAvx(k, t) => x86::decrypt_avx(t, k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes256(k, t) => x86::decrypt_vaes256(t, k, rounds, blocks),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Keys::Vaes512(k, t) => x86::decrypt_vaes512(t, k, rounds, blocks),
            #[cfg(target_arch = "aarch64")]
            Keys::Arm(k, t) => aarch64::decrypt(t, k, rounds, blocks),
        }
    }

    /// The fused kernel on whole registers, then the portable loop.
    fn ctr(&self, counter: &mut Block, kind: Counter, data: &mut [u8]) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let done = self.hardware().map_or(0, |(keys, width)| {
            let (blocks, _) = data.as_chunks_mut::<BLOCK_LEN>();
            let done = x86::ctr(width, keys, self.rounds, counter, kind, blocks);
            kind.advance(counter, u64::try_from(done).unwrap_or(0));
            done
        });
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let done = 0usize;
        let rest = data.get_mut(done.wrapping_mul(BLOCK_LEN)..);
        portable_ctr(self, counter, kind, rest.unwrap_or_default());
    }

    /// The fused kernel on whole registers, then the portable loop.
    fn xex(&self, direction: Direction, tweak: u128, blocks: &mut [Block]) -> u128 {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let (done, tweak) = self.hardware().map_or((0, tweak), |(keys, width)| {
            x86::xex(width, keys, self.rounds, direction, tweak, blocks)
        });
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let done = 0usize;
        portable_xex(
            self,
            direction,
            tweak,
            blocks.get_mut(done..).unwrap_or_default(),
        )
    }

    /// The stitched kernel on whole groups, then the portable loop.
    fn gctr_ghash(
        &self,
        counter: &mut Block,
        data: &mut [u8],
        ghash: &mut Hash<'_>,
        direction: Direction,
    ) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let done = match (self.hardware(), ghash.wide()) {
            (Some((keys, width)), Some(hash)) => {
                let (blocks, _) = data.as_chunks_mut::<BLOCK_LEN>();
                let (done, acc) =
                    x86::gctr_ghash(width, keys, self.rounds, hash, counter, blocks, direction);
                ghash.set_acc(acc);
                Counter::Be32.advance(counter, u64::try_from(done).unwrap_or(0));
                done
            }
            _ => 0,
        };
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let done = 0usize;
        let rest = data
            .get_mut(done.wrapping_mul(BLOCK_LEN)..)
            .unwrap_or_default();
        portable_gctr_ghash(self, counter, rest, ghash, direction);
    }
}

/// An AES key that only encrypts, so it derives no decryption round keys:
/// for keys used once, such as GCM-SIV's per-nonce ones.
#[derive(Clone, Copy)]
pub(crate) struct EncryptOnly<'a>(&'a Aes);

impl EncryptOnly<'_> {
    /// `f` under `key`, whose length is checked at compile time. The key
    /// is lent, not returned: moving ~500 bytes costs about as much as
    /// expanding them.
    pub(crate) fn with<const N: usize, R>(
        key: &[u8; N],
        f: impl FnOnce(EncryptOnly<'_>) -> R,
    ) -> R {
        const { assert!(N == 16 || N == 24 || N == 32) };
        let mut aes = Aes::zeroed(N.wrapping_add(24) >> 2, AesTier::get());
        aes.expand(key, false);
        f(EncryptOnly(&aes))
    }

    pub(crate) fn encrypt_block(self, block: Block) -> Block {
        self.0.encrypt_block(block)
    }

    pub(crate) fn ctr(self, counter: &mut Block, kind: Counter, data: &mut [u8]) {
        self.0.ctr(counter, kind, data);
    }
}

impl Aes {
    /// One block, in registers on the x86 hardware tiers (see
    /// [`x86::block`]): CBC-MAC, CMAC and the tag steps chain single blocks.
    fn crypt_block(&self, direction: Direction, block: Block) -> Block {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if let Some((keys, width)) = self.hardware() {
            return x86::block(width, keys, self.rounds, direction, block);
        }
        let mut blocks = [block];
        match direction {
            Direction::Encrypt => self.encrypt_blocks(&mut blocks),
            Direction::Decrypt => self.decrypt_blocks(&mut blocks),
        }
        let [out] = blocks;
        out
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl Aes {
    /// The hardware round keys and register width, unless bitsliced.
    const fn hardware(&self) -> Option<(&x86::RoundKeys, x86::Width)> {
        match &self.keys {
            Keys::Soft(..) => None,
            Keys::Ni(k, t) => Some((k, x86::Width::W128(Proof::new(t)))),
            Keys::NiAvx(k, t) => Some((k, x86::Width::W128Avx(Proof::new(t)))),
            Keys::Vaes256(k, t) => Some((k, x86::Width::W256(Proof::new(t)))),
            Keys::Vaes512(k, t) => Some((k, x86::Width::W512(Proof::new(t)))),
        }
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

#[cfg(test)]
mod tests;
