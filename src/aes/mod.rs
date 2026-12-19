//! The AES block cipher (FIPS 197) for AES-128, AES-192 and AES-256.
//!
//! [`Aes`] picks the best implementation for the CPU once per key (see
//! [`crate::platform::cpu`]): VAES on 512- or 256-bit registers, AES-NI
//! (with AVX's encoding where available), the Armv8 AES instructions, or
//! bitsliced software, behind [`BlockCipher`], so every mode is the same
//! code for each.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
pub(crate) mod soft;
#[cfg(target_feature = "sse2")]
mod x86;

use crate::block::{
    BLOCK_LEN, Block, BlockCipher, Counter, Direction, portable_ctr, portable_gctr_ghash,
    portable_xex,
};
use crate::modes::sp800_38a::cbc_decrypt_blocks;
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
#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: the round keys live inline"
)]
enum Keys {
    Soft(soft::RoundKeys, cpu::SoftAes),
    #[cfg(target_feature = "sse2")]
    X86(x86::RoundKeys, x86::Width),
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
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
            #[cfg(target_feature = "sse2")]
            AesTier::AesNi(t) => Self::x86(rounds, x86::Width::W128(t.narrow())),
            #[cfg(target_feature = "sse2")]
            AesTier::AesNiAvx(t) => Self::x86(rounds, x86::Width::W128Avx(t.narrow())),
            #[cfg(target_feature = "sse2")]
            AesTier::Vaes256(t) => Self::x86(rounds, x86::Width::W256(t.narrow())),
            #[cfg(target_feature = "sse2")]
            AesTier::Vaes512(t) => Self::x86(rounds, x86::Width::W512(t.narrow())),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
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
            #[cfg(target_feature = "sse2")]
            Keys::X86(ref mut k, width) => k.expand(width, key, self.rounds, decrypts),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            Keys::Arm(ref mut k, t) => *k = aarch64::RoundKeys::new(t, key),
        }
        #[cfg(not(target_feature = "sse2"))]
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
            #[cfg(target_feature = "sse2")]
            Keys::X86(k, width) => x86::encrypt(*width, k, rounds, blocks),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            Keys::Arm(k, t) => aarch64::encrypt(*t, k, rounds, blocks),
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        let rounds = self.rounds;
        match &self.keys {
            Keys::Soft(k, _) => soft::decrypt_blocks(k, rounds, blocks),
            #[cfg(target_feature = "sse2")]
            Keys::X86(k, width) => x86::decrypt(*width, k, rounds, blocks),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            Keys::Arm(k, t) => aarch64::decrypt(*t, k, rounds, blocks),
        }
    }

    /// The fused kernel on whole registers, then the portable loop.
    fn ctr(&self, counter: &mut Block, kind: Counter, data: &mut [u8]) {
        #[cfg(target_feature = "sse2")]
        let done = self.hardware().map_or(0, |(keys, width)| {
            let (blocks, _) = data.as_chunks_mut::<BLOCK_LEN>();
            let done = x86::ctr(width, keys, self.rounds, counter, kind, blocks);
            kind.advance(counter, u64::try_from(done).unwrap_or(0));
            done
        });
        #[cfg(not(target_feature = "sse2"))]
        let done = 0usize;
        let rest = data.get_mut(done.wrapping_mul(BLOCK_LEN)..);
        portable_ctr(self, counter, kind, rest.unwrap_or_default());
    }

    /// The fused kernel on whole registers, then the portable loop.
    fn xex(&self, direction: Direction, tweak: u128, blocks: &mut [Block]) -> u128 {
        #[cfg(target_feature = "sse2")]
        let (done, tweak) = self.hardware().map_or((0, tweak), |(keys, width)| {
            x86::xex(width, keys, self.rounds, direction, tweak, blocks)
        });
        #[cfg(not(target_feature = "sse2"))]
        let done = 0usize;
        portable_xex(
            self,
            direction,
            tweak,
            blocks.get_mut(done..).unwrap_or_default(),
        )
    }

    /// The fused kernel on the whole registers at the end, then the portable
    /// loop on the blocks before them, still ciphertext.
    fn cbc_decrypt(&self, iv: Block, blocks: &mut [Block]) {
        #[cfg(target_feature = "sse2")]
        let done = self.hardware().map_or(0, |(keys, width)| {
            x86::cbc_decrypt(width, keys, self.rounds, &iv, blocks)
        });
        #[cfg(not(target_feature = "sse2"))]
        let done = 0usize;
        let rest = blocks.len().wrapping_sub(done);
        cbc_decrypt_blocks(self, iv, blocks.get_mut(..rest).unwrap_or_default());
    }

    /// The stitched kernel on whole groups, then the portable loop.
    fn gctr_ghash(
        &self,
        counter: &mut Block,
        data: &mut [u8],
        ghash: &mut Hash<'_>,
        direction: Direction,
    ) {
        #[cfg(target_feature = "sse2")]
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
        #[cfg(not(target_feature = "sse2"))]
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
        #[cfg(target_feature = "sse2")]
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

#[cfg(target_feature = "sse2")]
impl Aes {
    /// Zero hardware keys for [`Self::expand`], built whole as in
    /// [`Self::zeroed`].
    #[inline]
    const fn x86(rounds: usize, width: x86::Width) -> Self {
        Self {
            rounds,
            keys: Keys::X86(x86::RoundKeys::ZERO, width),
        }
    }

    /// The hardware round keys and register width, unless bitsliced.
    const fn hardware(&self) -> Option<(&x86::RoundKeys, x86::Width)> {
        match &self.keys {
            Keys::Soft(..) => None,
            Keys::X86(k, width) => Some((k, *width)),
        }
    }
}

#[cfg(glomar_audit)]
impl Aes {
    /// The bitsliced implementation.
    pub(crate) fn soft(key: &[u8]) -> Option<Self> {
        let rounds = rounds(key.len())?;
        Some(Self::with_tier(key, rounds, AesTier::SoftAes(cpu::SoftAes)))
    }
}

/// The bitsliced S-box, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) const fn sbox(mut planes: [u64; 8]) -> [u64; 8] {
    soft::sub_bytes(&mut planes);
    planes
}

/// `AESRound(blocks[i], keys[i])` for each `i`, bitsliced four at a
/// time: AEGIS's round function without AES instructions.
pub(crate) fn soft_rounds<const N: usize>(blocks: &mut [Block; N], keys: &[Block; N]) {
    let (fours, rest) = blocks.as_chunks_mut::<4>();
    let (key_fours, key_rest) = keys.as_chunks::<4>();
    for (four, keys) in fours.iter_mut().zip(key_fours) {
        soft::round4(four, keys);
    }
    if !rest.is_empty() {
        let (mut four, mut four_keys) = ([[0; 16]; 4], [[0; 16]; 4]);
        four.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
        four_keys
            .iter_mut()
            .zip(key_rest)
            .for_each(|(d, s)| *d = *s);
        soft::round4(&mut four, &four_keys);
        rest.iter_mut().zip(four).for_each(|(d, s)| *d = s);
        overwrite(&mut four, [[0; 16]; 4]);
        overwrite(&mut four_keys, [[0; 16]; 4]);
    }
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
    out.by_ref()
        .take(nk)
        .zip(group.iter())
        .for_each(|(o, w)| *o = *w);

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
        out.by_ref()
            .take(nk)
            .zip(group.iter())
            .for_each(|(o, w)| *o = *w);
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
