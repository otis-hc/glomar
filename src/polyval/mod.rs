//! POLYVAL (RFC 8452 §3) and GHASH (SP 800-38D §6.4) over one field core.
//!
//! Field elements are `u128`s whose bit `i` is the coefficient of `x^i`, in
//! GF(2^128) mod `x^128 + x^127 + x^126 + x^121 + 1`. POLYVAL reads blocks
//! little-endian. GHASH is POLYVAL on byte-reversed blocks with the key
//! `mulX(ByteReverse(H))` (RFC 8452, Appendix A), so its blocks are read
//! big-endian.

mod soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use crate::aes::{BLOCK_LEN, Block};
use crate::cpu::{self, ClmulTier};

/// Byte order of input blocks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    Polyval,
    Ghash,
}

/// `H^1..=H^8` under the POLYVAL product `dot(a, b) = a b x^-128`; bulk
/// code multiplies eight blocks by them and reduces once.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type Powers = [u128; 8];

enum Key {
    Soft(u128, cpu::SoftClmul),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Clmul(Powers, cpu::Clmul),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vpclmul256(Powers, cpu::Vpclmul256),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Vpclmul512(Powers, cpu::Vpclmul512),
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
    /// POLYVAL with the 16-byte key `h`.
    pub(crate) fn polyval(h: &Block) -> Self {
        Self::new(u128::from_le_bytes(*h), Order::Polyval, ClmulTier::get())
    }

    /// GHASH with the hash subkey `h = E_K(0^128)`.
    pub(crate) fn ghash(h: &Block) -> Self {
        Self::new(
            mul_x(u128::from_be_bytes(*h)),
            Order::Ghash,
            ClmulTier::get(),
        )
    }

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    const fn new(h: u128, order: Order, tier: ClmulTier) -> Self {
        let ClmulTier::SoftClmul(t) = tier;
        Self {
            key: Key::Soft(h, t),
            order,
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn new(h: u128, order: Order, tier: ClmulTier) -> Self {
        let key = match tier {
            ClmulTier::SoftClmul(t) => Key::Soft(h, t),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            ClmulTier::Clmul(t) => Key::Clmul(x86::powers((&t).into(), h), t),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            ClmulTier::Vpclmul256(t) => Key::Vpclmul256(x86::powers((&t).into(), h), t),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            ClmulTier::Vpclmul512(t) => Key::Vpclmul512(x86::powers((&t).into(), h), t),
        };
        Self { key, order }
    }

    /// Starts a hash under this key.
    pub(crate) const fn start(&self) -> Hash<'_> {
        Hash { key: self, acc: 0 }
    }
}

impl Hash<'_> {
    /// Absorbs whole blocks.
    pub(crate) fn update(&mut self, blocks: &[Block]) {
        let (acc, order) = (self.acc, self.key.order);
        self.acc = match &self.key.key {
            Key::Soft(h, _) => soft::update(*h, acc, blocks, order),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Clmul(p, t) => x86::update128(t.into(), p, acc, blocks, order),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Vpclmul256(p, t) => x86::update256(t.into(), p, acc, blocks, order),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Vpclmul512(p, t) => x86::update512(t.into(), p, acc, blocks, order),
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

impl Drop for HashKey {
    fn drop(&mut self) {
        let wiped = match &mut self.key {
            Key::Soft(h, _) => core::slice::from_mut(h),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Key::Clmul(p, _) | Key::Vpclmul256(p, _) | Key::Vpclmul512(p, _) => p.as_mut_slice(),
        };
        for w in wiped {
            crate::zeroize::overwrite(w, 0);
        }
    }
}

impl Drop for Hash<'_> {
    fn drop(&mut self) {
        crate::zeroize::overwrite(&mut self.acc, 0);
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
const fn mul_x(v: u128) -> u128 {
    let carry = 0u128.wrapping_sub(v >> 127);
    (v << 1) ^ (carry & (1 << 127 | 1 << 126 | 1 << 121 | 1))
}

#[cfg(test)]
mod tests;
