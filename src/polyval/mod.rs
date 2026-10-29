//! POLYVAL (RFC 8452 §3) and GHASH (SP 800-38D §6.4) over one field core.
//!
//! Field elements are `u128`s whose bit `i` is the coefficient of `x^i`, in
//! GF(2^128) mod `x^128 + x^127 + x^126 + x^121 + 1`. POLYVAL reads blocks
//! little-endian. GHASH is POLYVAL on byte-reversed blocks with the key
//! `mulX(ByteReverse(H))` (RFC 8452, Appendix A), so its blocks are read
//! big-endian.

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod x86;

use crate::block::{BLOCK_LEN, Block};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use crate::platform::cpu::Proof;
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
/// fewer (the count beside them) for a short input.
#[allow(
    clippy::large_enum_variant,
    reason = "no_std without alloc: the powers live inline"
)]
enum Key {
    Soft(u128, cpu::SoftClmul),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Clmul([u128; 8], usize, Proof<cpu::Clmul>),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vpclmul256([u128; 16], Proof<cpu::Vpclmul256>),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vpclmul512([u128; 32], cpu::Vpclmul512),
    #[cfg(target_arch = "aarch64")]
    Pmull(u128, cpu::Pmull),
}

/// A POLYVAL or GHASH key with its powers, computed once. Wiped on drop
/// (best effort).
pub(crate) struct HashKey {
    key: Key,
    order: Order,
}

/// A running POLYVAL or GHASH under a [`HashKey`]. Wiped on drop (best effort).
pub(crate) struct Hash<'a> {
    key: &'a HashKey,
    acc: u128,
}

impl HashKey {
    /// POLYVAL with the 16-byte key `h`, for about `blocks` blocks of input:
    /// a key used once computes only the powers that input can use.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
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
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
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

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    const fn new(h: u128, order: Order, tier: ClmulTier, _blocks: usize) -> Self {
        let ClmulTier::SoftClmul(t) = tier;
        Self {
            key: Key::Soft(h, t),
            order,
        }
    }

    #[cfg(target_arch = "aarch64")]
    const fn new(h: u128, order: Order, tier: ClmulTier, _blocks: usize) -> Self {
        let key = match tier {
            ClmulTier::SoftClmul(t) => Key::Soft(h, t),
            ClmulTier::Pmull(t) => Key::Pmull(h, t),
        };
        Self { key, order }
    }

    /// Each arm builds `Self` in place: a `Key` built first and then moved
    /// is a copy of the widest variant.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn new(h: u128, order: Order, tier: ClmulTier, blocks: usize) -> Self {
        let clmul = |p: Proof<cpu::Clmul>| {
            let n = blocks.clamp(1, 8);
            Self {
                key: Key::Clmul(x86::powers(p, h, n), n, p),
                order,
            }
        };
        let wide = |p: Proof<cpu::Vpclmul256>| {
            if blocks >= 16 {
                Self {
                    key: Key::Vpclmul256(x86::powers(p, h, 16), p),
                    order,
                }
            } else {
                clmul(Proof::new(p))
            }
        };
        match tier {
            ClmulTier::SoftClmul(t) => Self {
                key: Key::Soft(h, t),
                order,
            },
            ClmulTier::Clmul(t) => clmul(Proof::new(t)),
            ClmulTier::Vpclmul256(t) => wide(Proof::new(t)),
            ClmulTier::Vpclmul512(t) if blocks >= 32 => Self {
                key: Key::Vpclmul512(x86::powers(t, h, 32), t),
                order,
            },
            ClmulTier::Vpclmul512(t) => wide(Proof::new(t)),
        }
    }

    /// Starts a hash under this key.
    pub(crate) const fn start(&self) -> Hash<'_> {
        Hash { key: self, acc: 0 }
    }
}

/// A GHASH's powers and the proof that its multiplier width is usable, for
/// kernels that fuse GHASH with a cipher.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub(crate) enum Wide<'a> {
    W128(&'a [u128; 8], Proof<cpu::Clmul>),
    W256(&'a [u128; 16], Proof<cpu::Vpclmul256>),
    W512(&'a [u128; 32], Proof<cpu::Vpclmul512>),
}

impl Hash<'_> {
    /// Absorbs whole blocks.
    pub(crate) fn update(&mut self, blocks: &[Block]) {
        if blocks.is_empty() {
            return;
        }
        let (acc, order) = (self.acc, self.key.order);
        self.acc = match &self.key.key {
            Key::Soft(h, _) => soft::update(*h, acc, blocks, order),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Clmul(p, n, t) => x86::update128(t, p.get(..*n).unwrap_or(p), acc, blocks, order),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Vpclmul256(p, t) => x86::update256(t, p, acc, blocks, order),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Vpclmul512(p, t) => x86::update512(t, p, acc, blocks, order),
            #[cfg(target_arch = "aarch64")]
            Key::Pmull(h, t) => aarch64::update(t, *h, acc, blocks, order),
        };
    }

    /// Absorbs `data`, zero-padding its last block.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        self.update(blocks);
        if !rest.is_empty() {
            let mut last = [0; BLOCK_LEN];
            last.iter_mut().zip(rest).for_each(|(d, s)| *d = *s);
            self.update(&[last]);
        }
    }

    /// The hash so far, in the input's byte order.
    pub(crate) const fn finish(&self) -> Block {
        match self.key.order {
            Order::Polyval => self.acc.to_le_bytes(),
            Order::Ghash => self.acc.to_be_bytes(),
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl<'a> Hash<'a> {
    /// The GHASH key's powers for a fused kernel, with the running value to
    /// continue from and store back with [`Self::set_acc`].
    pub(crate) fn wide(&self) -> Option<(Wide<'a>, u128)> {
        if self.key.order != Order::Ghash {
            return None;
        }
        let wide = match &self.key.key {
            Key::Clmul(p, 8, t) => Wide::W128(p, *t),
            Key::Soft(..) | Key::Clmul(..) => return None,
            Key::Vpclmul256(p, t) => Wide::W256(p, *t),
            Key::Vpclmul512(p, t) => Wide::W512(p, Proof::new(t)),
        };
        Some((wide, self.acc))
    }

    pub(crate) const fn set_acc(&mut self, acc: u128) {
        self.acc = acc;
    }
}

impl Drop for HashKey {
    fn drop(&mut self) {
        let wiped = match &mut self.key {
            Key::Soft(h, _) => core::slice::from_mut(h),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Clmul(p, ..) => p.as_mut_slice(),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Vpclmul256(p, _) => p.as_mut_slice(),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Vpclmul512(p, _) => p.as_mut_slice(),
            #[cfg(target_arch = "aarch64")]
            Key::Pmull(h, _) => core::slice::from_mut(h),
        };
        for w in wiped {
            crate::platform::zeroize::overwrite(w, 0);
        }
    }
}

impl Drop for Hash<'_> {
    fn drop(&mut self) {
        crate::platform::zeroize::overwrite(&mut self.acc, 0);
    }
}

/// The software POLYVAL product, for `tools/ct-audit`.
#[cfg(tachyon_audit)]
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
