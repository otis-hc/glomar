//! POLYVAL (RFC 8452 §3) and GHASH (SP 800-38D §6.4) over one field core.
//!
//! Field elements are `u128`s whose bit `i` is the coefficient of `x^i`, in
//! GF(2^128) mod `x^128 + x^127 + x^126 + x^121 + 1`. POLYVAL reads blocks
//! little-endian. GHASH is POLYVAL on byte-reversed blocks with the key
//! `mulX(ByteReverse(H))` (RFC 8452, Appendix A), so its blocks are read
//! big-endian.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
pub(crate) mod soft;
#[cfg(target_feature = "sse2")]
pub(crate) mod x86;

use crate::block::{BLOCK_LEN, Block};
use crate::platform::cpu::{self, ClmulTier};
use crate::platform::ct::Choice;

/// Byte order of input blocks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    Polyval,
    Ghash,
}

/// Each hardware tier keeps `H^1..=H^n` under the POLYVAL product
/// `dot(a, b) = a b x^-128`, for `n` = eight registers of its width: bulk
/// code multiplies `n` blocks by them and reduces once. PCLMULQDQ keeps
/// fewer for a short input.
#[derive(Clone, Copy)]
enum Tier {
    Soft(cpu::SoftClmul),
    #[cfg(target_feature = "sse2")]
    Clmul(cpu::Clmul),
    #[cfg(target_feature = "sse2")]
    Vpclmul256(cpu::Vpclmul256),
    #[cfg(target_feature = "sse2")]
    Vpclmul512(cpu::Vpclmul512),
    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    Pmull(cpu::Pmull),
}

#[cfg(target_feature = "sse2")]
const POWERS: usize = 32;
#[cfg(not(target_feature = "sse2"))]
const POWERS: usize = 1;

/// A POLYVAL or GHASH key with its powers, computed once. Wiped on drop.
pub(crate) struct HashKey {
    /// `H^1..=H^n`, then zeros: every byte initialised, so a move carries
    /// no stale stack into it and the wipe reaches all of it.
    powers: [u128; POWERS],
    #[cfg(target_feature = "sse2")]
    n: usize,
    tier: Tier,
    order: Order,
}

/// A running POLYVAL or GHASH under a [`HashKey`]. Wiped on drop.
pub(crate) struct Hash<'a> {
    key: &'a HashKey,
    acc: u128,
}

/// `[h, 0, ...]`.
const fn only(h: u128) -> [u128; POWERS] {
    let mut powers = [0; POWERS];
    if let Some(first) = powers.first_mut() {
        *first = h;
    }
    powers
}

impl HashKey {
    /// POLYVAL with the 16-byte key `h`, for about `blocks` blocks of input:
    /// a key used once computes only the powers that input can use.
    #[cfg(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    ))]
    #[allow(
        clippy::missing_const_for_fn,
        reason = "const only where detection is compiled out; callers must not depend on it"
    )]
    pub(crate) fn polyval(h: &Block, blocks: usize) -> Self {
        Self::new(
            u128::from_le_bytes(*h),
            Order::Polyval,
            ClmulTier::get(),
            blocks,
        )
    }

    /// POLYVAL with the 16-byte key `h`.
    #[cfg(not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )))]
    pub(crate) const fn polyval(h: &Block, blocks: usize) -> Self {
        Self::new(
            u128::from_le_bytes(*h),
            Order::Polyval,
            ClmulTier::get(),
            blocks,
        )
    }

    /// GHASH with the hash subkey `h = E_K(0^128)`.
    pub(crate) fn ghash(h: &Block) -> Self {
        Self::new(
            mul_x(u128::from_be_bytes(*h)),
            Order::Ghash,
            ClmulTier::get(),
            usize::MAX,
        )
    }

    /// GHASH on a given tier, for tests.
    #[cfg(test)]
    pub(crate) fn ghash_with(h: &Block, tier: ClmulTier) -> Self {
        Self::new(
            mul_x(u128::from_be_bytes(*h)),
            Order::Ghash,
            tier,
            usize::MAX,
        )
    }

    #[cfg(not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )))]
    const fn new(h: u128, order: Order, tier: ClmulTier, _blocks: usize) -> Self {
        let ClmulTier::SoftClmul(t) = tier;
        Self {
            powers: only(h),
            tier: Tier::Soft(t),
            order,
        }
    }

    #[cfg(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon"
    ))]
    const fn new(h: u128, order: Order, tier: ClmulTier, _blocks: usize) -> Self {
        let tier = match tier {
            ClmulTier::SoftClmul(t) => Tier::Soft(t),
            ClmulTier::Pmull(t) => Tier::Pmull(t),
        };
        Self {
            powers: only(h),
            tier,
            order,
        }
    }

    /// The widest tier `blocks` fills: 32 for VPCLMULQDQ-512, 16 for -256,
    /// else PCLMULQDQ on up to eight.
    #[cfg(target_feature = "sse2")]
    fn new(h: u128, order: Order, tier: ClmulTier, blocks: usize) -> Self {
        let few = blocks.clamp(1, 8);
        let (tier, clmul, n): (_, cpu::Clmul, _) = match tier {
            ClmulTier::SoftClmul(t) => {
                return Self {
                    powers: only(h),
                    n: 1,
                    tier: Tier::Soft(t),
                    order,
                };
            }
            ClmulTier::Vpclmul512(t) if blocks >= 32 => (Tier::Vpclmul512(t), t.narrow(), 32),
            ClmulTier::Vpclmul512(t) if blocks >= 16 => {
                (Tier::Vpclmul256(t.narrow()), t.narrow(), 16)
            }
            ClmulTier::Vpclmul256(t) if blocks >= 16 => {
                (Tier::Vpclmul256(t.narrow()), t.narrow(), 16)
            }
            ClmulTier::Vpclmul512(t) => (Tier::Clmul(t.narrow()), t.narrow(), few),
            ClmulTier::Vpclmul256(t) => (Tier::Clmul(t.narrow()), t.narrow(), few),
            ClmulTier::Clmul(t) => (Tier::Clmul(t.narrow()), t.narrow(), few),
        };
        Self {
            powers: x86::powers(clmul, h, n),
            n,
            tier,
            order,
        }
    }

    /// The first 16 powers.
    #[cfg(target_feature = "sse2")]
    fn sixteen(&self) -> &[u128; 16] {
        self.powers.first_chunk().unwrap_or(&[0; 16])
    }

    /// Starts a hash under this key.
    pub(crate) const fn start(&self) -> Hash<'_> {
        Hash { key: self, acc: 0 }
    }
}

/// A GHASH's powers and the proof that its multiplier width is usable, for
/// kernels that fuse GHASH with a cipher.
#[cfg(target_feature = "sse2")]
#[derive(Clone, Copy)]
pub(crate) enum Wide<'a> {
    W128(&'a [u128; 8], cpu::Clmul),
    W256(&'a [u128; 16], cpu::Vpclmul256),
    W512(&'a [u128; 32], cpu::Vpclmul512),
}

impl Hash<'_> {
    /// Absorbs whole blocks.
    pub(crate) fn update(&mut self, blocks: &[Block]) {
        if blocks.is_empty() {
            return;
        }
        let (acc, order) = (self.acc, self.key.order);
        let key = self.key;
        let [h, ..] = key.powers;
        self.acc = match key.tier {
            Tier::Soft(_) => soft::update(h, acc, blocks, order),
            #[cfg(target_feature = "sse2")]
            Tier::Clmul(t) => {
                let powers = key.powers.get(..key.n).unwrap_or(&key.powers);
                x86::update128(t, powers, acc, blocks, order)
            }
            #[cfg(target_feature = "sse2")]
            Tier::Vpclmul256(t) => x86::update256(t, key.sixteen(), acc, blocks, order),
            #[cfg(target_feature = "sse2")]
            Tier::Vpclmul512(t) => x86::update512(t, &key.powers, acc, blocks, order),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            Tier::Pmull(t) => aarch64::update(t, h, acc, blocks, order),
        };
    }

    /// Absorbs `data`, zero-padding its last block.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        self.update(blocks);
        if !rest.is_empty() {
            self.update_le(crate::block::padded_le(rest));
        }
    }

    /// Absorbs the block `block.to_le_bytes()`, which stays in registers.
    pub(crate) fn update_le(&mut self, block: u128) {
        let key = self.key;
        let [h, ..] = key.powers;
        let x = match key.order {
            Order::Polyval => block,
            Order::Ghash => block.swap_bytes(),
        };
        let acc = self.acc ^ x;
        self.acc = match key.tier {
            Tier::Soft(_) => soft::dot(acc, h),
            #[cfg(target_feature = "sse2")]
            Tier::Clmul(t) => x86::dot128(t, acc, h),
            #[cfg(target_feature = "sse2")]
            Tier::Vpclmul256(t) => {
                let t: cpu::Clmul = t.narrow();
                x86::dot128(t, acc, h)
            }
            #[cfg(target_feature = "sse2")]
            Tier::Vpclmul512(t) => {
                let t: cpu::Clmul = t.narrow();
                x86::dot128(t, acc, h)
            }
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            Tier::Pmull(t) => aarch64::update(t, h, self.acc, &[block.to_le_bytes()], key.order),
        };
    }

    /// The hash so far, in the input's byte order.
    pub(crate) const fn finish(&self) -> Block {
        match self.key.order {
            Order::Polyval => self.acc.to_le_bytes(),
            Order::Ghash => self.acc.to_be_bytes(),
        }
    }
}

#[cfg(target_feature = "sse2")]
impl<'a> Hash<'a> {
    /// The GHASH key's powers for a fused kernel, with the running value to
    /// continue from and store back with [`Self::set_acc`].
    pub(crate) fn wide(&self) -> Option<(Wide<'a>, u128)> {
        if self.key.order != Order::Ghash {
            return None;
        }
        let key = self.key;
        let wide = match key.tier {
            Tier::Clmul(t) if key.n == 8 => Wide::W128(key.powers.first_chunk()?, t),
            Tier::Soft(_) | Tier::Clmul(_) => return None,
            Tier::Vpclmul256(t) => Wide::W256(key.sixteen(), t),
            Tier::Vpclmul512(t) => Wide::W512(&key.powers, t.narrow()),
        };
        Some((wide, self.acc))
    }

    pub(crate) const fn set_acc(&mut self, acc: u128) {
        self.acc = acc;
    }
}

impl Drop for HashKey {
    fn drop(&mut self) {
        crate::platform::zeroize::overwrite(&mut self.powers, [0; POWERS]);
    }
}

impl Drop for Hash<'_> {
    fn drop(&mut self) {
        crate::platform::zeroize::overwrite(&mut self.acc, 0);
    }
}

/// The software POLYVAL product, for `tools/ct-audit`.
#[cfg(glomar_audit)]
pub(crate) fn soft_dot(a: u128, b: u128) -> u128 {
    soft::dot(a, b)
}

/// Reads a block in `order`.
const fn element(block: &Block, order: Order) -> u128 {
    match order {
        Order::Polyval => u128::from_le_bytes(*block),
        Order::Ghash => u128::from_be_bytes(*block),
    }
}

/// `v x` (RFC 8452, Appendix A, `mulX_POLYVAL`).
fn mul_x(v: u128) -> u128 {
    let [top, ..] = v.to_be_bytes();
    let carry = 0u128.wrapping_sub(u128::from(Choice::from_bit(top >> 7).bit()));
    (v << 1) ^ (carry & (1 << 127 | 1 << 126 | 1 << 121 | 1))
}

#[cfg(test)]
pub(crate) mod tests;
