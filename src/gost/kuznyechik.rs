//! Kuznyechik (GOST R 34.12-2015, now GOST 34.12-2018; RFC 7801), the
//! Russian national block cipher with 128-bit blocks and 256-bit keys.
//!
//! Nine rounds of a key XOR, the S-box `π` on each byte and `L`, 16 steps of
//! a linear feedback shift register over GF(2^8), whose polynomial is
//! `x^8 + x^7 + x^6 + x + 1`. The coefficients read the same both ways, so `L^-1`
//! is `L` on the bytes in reverse order, and decryption runs on blocks and
//! keys reversed. No tier reads a table by a secret index.

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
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

use crate::block::{Block, BlockCipher, Direction};
use crate::platform::cpu::KuznyechikTier;
use crate::platform::zeroize::overwrite;

/// `l`'s coefficients (§4.2), of `a_15` first.
const COEFFICIENTS: [u8; 16] = [
    148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1,
];

/// `a · b` (§3.2).
const fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    while a != 0 {
        if a & 1 == 1 {
            out ^= b;
        }
        a >>= 1;
        b = b << 1 ^ if b & 0x80 == 0 { 0 } else { 0xc3 };
    }
    out
}

/// `L` (§4.3) on public values.
const fn linear(mut a: u128) -> u128 {
    let mut step = 0u8;
    while step < 16 {
        let (mut bytes, mut new): (&[u8], u8) = (&a.to_be_bytes(), 0);
        let mut coefficients: &[u8] = &COEFFICIENTS;
        while let ([b, bytes_rest @ ..], [c, c_rest @ ..]) = (bytes, coefficients) {
            new ^= mul(*c, *b);
            (bytes, coefficients) = (bytes_rest, c_rest);
        }
        a = u128::from_be_bytes([new, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) | a >> 8;
        step = step.wrapping_add(1);
    }
    a
}

/// By `i`: `L` of a block whose byte `i` is 1 and the others 0.
const BASIS: [Block; 16] = {
    let mut out = [[0; 16]; 16];
    let (mut rest, mut one): (&mut [Block], u128) = (&mut out, 1 << 120);
    while let [image, tail @ ..] = rest {
        *image = linear(one).to_be_bytes();
        (rest, one) = (tail, one >> 8);
    }
    out
};

/// What byte `i` of a block, if 1, adds to byte `j` of its `L`.
#[cfg_attr(
    not(any(
        target_feature = "sse2",
        all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        )
    )),
    allow(dead_code, reason = "vector tiers only")
)]
const fn matrix(j: u32, i: u32) -> u8 {
    let (mut bytes, mut skip): (&[u8], u32) = (BASIS.as_flattened(), i << 4 | j);
    while let ([_, rest @ ..], 1..) = (bytes, skip) {
        (bytes, skip) = (rest, skip.wrapping_sub(1));
    }
    match bytes {
        [byte, ..] => *byte,
        [] => 0,
    }
}

/// `C_1` to `C_32` (§4.4): `L` of the number, as it is linear over the
/// field, times the number.
const C: [Block; 32] = {
    let mut out = [[0; 16]; 32];
    let (mut rest, mut i): (&mut [Block], u8) = (&mut out, 1);
    let [.., last] = &BASIS;
    while let [c, tail @ ..] = rest {
        let (mut bytes, mut images): (&mut [u8], &[u8]) = (c, last);
        while let ([byte, bytes_tail @ ..], [image, images_tail @ ..]) = (bytes, images) {
            *byte = mul(i, *image);
            (bytes, images) = (bytes_tail, images_tail);
        }
        (rest, i) = (tail, i.wrapping_add(1));
    }
    out
};

/// `K_1` to `K_10`.
type RoundKeys = [Block; 10];

/// An expanded key. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Kuznyechik {
    encrypt: RoundKeys,
    /// `K_10` to `K_1`, each reversed.
    decrypt: RoundKeys,
}

impl BlockCipher for Kuznyechik {
    fn new(key: &[u8]) -> Option<Self> {
        Some(Self::with_tier(KuznyechikTier::get(), key.try_into().ok()?))
    }

    fn encrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(KuznyechikTier::get(), Direction::Encrypt, blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [Block]) {
        self.crypt(KuznyechikTier::get(), Direction::Decrypt, blocks);
    }
}

impl Kuznyechik {
    fn with_tier(tier: KuznyechikTier, key: &[u8; 32]) -> Self {
        let encrypt = match tier {
            KuznyechikTier::SoftKuznyechik(_) => soft::expand(key),
            #[cfg(target_feature = "sse2")]
            KuznyechikTier::KuznyechikGfni512(t) => x86::expand_gfni512(t, key),
            #[cfg(target_feature = "sse2")]
            KuznyechikTier::KuznyechikAvx2(t) => x86::expand_avx2(t, key),
            #[cfg(target_feature = "sse2")]
            KuznyechikTier::KuznyechikSsse3(t) => x86::expand_ssse3(t, key),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            KuznyechikTier::KuznyechikNeon(t) => aarch64::expand(t, key),
        };
        let mut decrypt = encrypt;
        decrypt.reverse();
        for key in &mut decrypt {
            key.reverse();
        }
        Self { encrypt, decrypt }
    }

    fn crypt(&self, tier: KuznyechikTier, direction: Direction, blocks: &mut [Block]) {
        let keys = match direction {
            Direction::Encrypt => &self.encrypt,
            Direction::Decrypt => &self.decrypt,
        };
        match tier {
            KuznyechikTier::SoftKuznyechik(_) => soft::crypt(keys, direction, blocks),
            #[cfg(target_feature = "sse2")]
            KuznyechikTier::KuznyechikGfni512(t) => x86::crypt_gfni512(t, keys, direction, blocks),
            #[cfg(target_feature = "sse2")]
            KuznyechikTier::KuznyechikAvx2(t) => x86::crypt_avx2(t, keys, direction, blocks),
            #[cfg(target_feature = "sse2")]
            KuznyechikTier::KuznyechikSsse3(t) => x86::crypt_ssse3(t, keys, direction, blocks),
            #[cfg(all(
                target_arch = "aarch64",
                target_endian = "little",
                target_feature = "neon"
            ))]
            KuznyechikTier::KuznyechikNeon(t) => aarch64::crypt(t, keys, direction, blocks),
        }
    }
}

impl Drop for Kuznyechik {
    fn drop(&mut self) {
        overwrite(&mut self.encrypt, [[0; 16]; 10]);
        overwrite(&mut self.decrypt, [[0; 16]; 10]);
    }
}

/// The key schedule (§4.4): eight Feistel rounds between each pair of round
/// keys, with `ls` computing `LS`.
#[inline]
fn expand(key: &[u8; 32], ls: impl Fn(Block) -> Block) -> RoundKeys {
    let mut keys = [[0; 16]; 10];
    let ([a, b], _) = key.as_chunks::<16>() else {
        return keys;
    };
    let mut state = [u128::from_ne_bytes(*a), u128::from_ne_bytes(*b)];
    let mut constants = C.as_chunks::<8>().0.iter();
    for pair in keys.as_chunks_mut::<2>().0 {
        *pair = state.map(u128::to_ne_bytes);
        for c in constants.next().into_iter().flatten() {
            let [a1, a0] = state;
            let mixed = ls((a1 ^ u128::from_ne_bytes(*c)).to_ne_bytes());
            state = [u128::from_ne_bytes(mixed) ^ a0, a1];
        }
    }
    overwrite(&mut state, [0; 2]);
    keys
}

/// Runs `$step!(a_0, ..., a_15)` 16 times, on the 16 places of a circular
/// shift register from the oldest: each step replaces `a_0`.
macro_rules! shift_register {
    ($step:ident: $($place:ident)+) => {
        shift_register!(@ [$($place)+] $step $($place)+);
    };
    (@ [$tick:ident $($ticks:ident)*] $step:ident $oldest:ident $($place:ident)+) => {
        $step!($oldest, $($place),+);
        shift_register!(@ [$($ticks)*] $step $($place)+ $oldest);
    };
    (@ [] $($done:tt)+) => {};
}

use shift_register;

#[cfg(test)]
mod tests;
