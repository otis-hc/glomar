//! AEGIS-128L and AEGIS-256 (draft-irtf-cfrg-aegis-aead-18 §3, §4) with
//! 128-bit tags.
//!
//! `aegis!` writes the algorithm once over a backend's 128-bit lane and
//! `AESRound`; each AES tier instantiates it with its target features, so
//! the state stays in registers. Without AES instructions the rounds are
//! bitsliced, four blocks of the state at a time.

/// The algorithm over a backend: `$v` holds a block, `$load` and `$store`
/// move one, `$xor` and `$and` combine two, and `$rounds` takes `[$v; N]`
/// states and round keys to `AESRound` of each. Defines `run`, AEGIS-128L
/// for 16-byte keys and nonces and AEGIS-256 for 32-byte ones, which
/// encrypts or decrypts `data` in place and returns the tag (expected, when
/// decrypting). Whole blocks go between `data` and registers with no copy
/// on the stack.
macro_rules! aegis {
    (
        $(#[$attr:meta])*
        lane: $v:ty, load: $load:path, store: $store:path, xor: $xor:path, and: $and:path,
        rounds: $rounds:path $(,)?
    ) => {
        use crate::block::{Block, Direction};
        use crate::modes::aegis::{C0, C1, lengths, padded, pairs, pairs_mut};
        use crate::platform::array::copy;
        use crate::platform::zeroize::overwrite;

        $(#[$attr])*
        pub(super) fn run<const K: usize>(
            key: &[u8; K],
            nonce: &[u8; K],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            let (key, nonce) = (key.as_slice(), nonce.as_slice());
            if let (Ok(key), Ok(nonce)) = (key.try_into(), nonce.try_into()) {
                aegis128l(key, nonce, aad, data, direction)
            } else if let (Ok(key), Ok(nonce)) = (key.try_into(), nonce.try_into()) {
                aegis256(key, nonce, aad, data, direction)
            } else {
                [0; 16]
            }
        }

        /// §3.3: `S'i = AESRound(S{i-1}, Si)`, `M0` into `S0` and `M1`
        /// into `S4`.
        $(#[$attr])*
        fn update128l(s: &mut [$v; 8], m0: $v, m1: $v) {
            let [s0, s1, s2, s3, s4, s5, s6, s7] = *s;
            *s = $rounds(
                [s7, s0, s1, s2, s3, s4, s5, s6],
                [$xor(s0, m0), s1, s2, s3, $xor(s4, m1), s5, s6, s7],
            );
        }

        /// §3.6 and §3.7: Enc or Dec of a 256-bit block.
        $(#[$attr])*
        fn crypt128l(s: &mut [$v; 8], [x0, x1]: [$v; 2], direction: Direction) -> [$v; 2] {
            let [_, s1, s2, s3, _, s5, s6, s7] = *s;
            let z0 = $xor($xor(s1, s6), $and(s2, s3));
            let z1 = $xor($xor(s2, s5), $and(s6, s7));
            let out = [$xor(x0, z0), $xor(x1, z1)];
            let [m0, m1] = if direction == Direction::Encrypt { [x0, x1] } else { out };
            update128l(s, m0, m1);
            out
        }

        /// §3.1 and §3.2, without the tag check.
        $(#[$attr])*
        fn aegis128l(
            key: &[u8; 16],
            nonce: &[u8; 16],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            // §3.4.
            let (k, n, c0, c1) = ($load(key), $load(nonce), $load(&C0), $load(&C1));
            let mut s = [$xor(k, n), c1, c0, c1, $xor(k, n), $xor(k, c0), $xor(k, c1), $xor(k, c0)];
            for _ in 0..10 {
                update128l(&mut s, n, k);
            }
            let (blocks, tail) = pairs(aad);
            for [a0, a1] in blocks {
                update128l(&mut s, $load(a0), $load(a1));
            }
            if !tail.is_empty() {
                let [a0, a1] = padded(tail);
                update128l(&mut s, $load(&a0), $load(&a1));
            }
            let (blocks, tail) = pairs_mut(data);
            for [b0, b1] in blocks {
                let [y0, y1] = crypt128l(&mut s, [$load(b0), $load(b1)], direction);
                (*b0, *b1) = ($store(y0), $store(y1));
            }
            if !tail.is_empty() {
                let before = s;
                let mut block = padded::<2>(tail);
                let [b0, b1] = &block;
                let [y0, y1] = crypt128l(&mut s, [$load(b0), $load(b1)], direction);
                let mut out = [$store(y0), $store(y1)];
                copy(tail, out.as_flattened());
                // §3.8: the plaintext absorbed is zero past the tail.
                if direction == Direction::Decrypt {
                    s = before;
                    block = padded(tail);
                    let [b0, b1] = &block;
                    crypt128l(&mut s, [$load(b0), $load(b1)], Direction::Encrypt);
                }
                overwrite(&mut block, [[0; 16]; 2]);
                overwrite(&mut out, [[0; 16]; 2]);
            }
            // §3.9.
            let [_, _, s2, ..] = s;
            let t = $xor(s2, $load(&lengths(aad, data)));
            for _ in 0..7 {
                update128l(&mut s, t, t);
            }
            let [s0, s1, s2, s3, s4, s5, s6, _] = s;
            let tag = $store($xor($xor($xor(s0, s1), $xor(s2, s3)), $xor($xor(s4, s5), s6)));
            overwrite(&mut s, [$load(&[0; 16]); 8]);
            tag
        }

        /// §4.3: `S'i = AESRound(S{i-1}, Si)`, `M` into `S0`.
        $(#[$attr])*
        fn update256(s: &mut [$v; 6], m: $v) {
            let [s0, s1, s2, s3, s4, s5] = *s;
            *s = $rounds([s5, s0, s1, s2, s3, s4], [$xor(s0, m), s1, s2, s3, s4, s5]);
        }

        /// §4.6 and §4.7: Enc or Dec of a 128-bit block.
        $(#[$attr])*
        fn crypt256(s: &mut [$v; 6], x: $v, direction: Direction) -> $v {
            let [_, s1, s2, s3, s4, s5] = *s;
            let out = $xor(x, $xor($xor($xor(s1, s4), s5), $and(s2, s3)));
            update256(s, if direction == Direction::Encrypt { x } else { out });
            out
        }

        /// §4.1 and §4.2, without the tag check.
        $(#[$attr])*
        fn aegis256(
            key: &[u8; 32],
            nonce: &[u8; 32],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            // §4.4.
            let ([[k0, k1]], [[n0, n1]]) = (pairs(key).0, pairs(nonce).0) else {
                return [0; 16];
            };
            let (k0, k1, n0, n1) = ($load(k0), $load(k1), $load(n0), $load(n1));
            let (c0, c1) = ($load(&C0), $load(&C1));
            let mut s = [$xor(k0, n0), $xor(k1, n1), c1, c0, $xor(k0, c0), $xor(k1, c1)];
            for _ in 0..4 {
                for m in [k0, k1, $xor(k0, n0), $xor(k1, n1)] {
                    update256(&mut s, m);
                }
            }
            let (blocks, tail) = aad.as_chunks::<16>();
            for block in blocks {
                update256(&mut s, $load(block));
            }
            if !tail.is_empty() {
                update256(&mut s, $load(&padded::<1>(tail)[0]));
            }
            let (blocks, tail) = data.as_chunks_mut::<16>();
            for block in blocks {
                *block = $store(crypt256(&mut s, $load(block), direction));
            }
            if !tail.is_empty() {
                let before = s;
                let [mut block] = padded(tail);
                let mut out = $store(crypt256(&mut s, $load(&block), direction));
                copy(tail, &out);
                // §4.8, as §3.8.
                if direction == Direction::Decrypt {
                    s = before;
                    [block] = padded(tail);
                    crypt256(&mut s, $load(&block), Direction::Encrypt);
                }
                overwrite(&mut block, [0; 16]);
                overwrite(&mut out, [0; 16]);
            }
            // §4.9.
            let [_, _, _, s3, ..] = s;
            let t = $xor(s3, $load(&lengths(aad, data)));
            for _ in 0..7 {
                update256(&mut s, t);
            }
            let [s0, s1, s2, s3, s4, s5] = s;
            let tag = $store($xor($xor($xor(s0, s1), $xor(s2, s3)), $xor(s4, s5)));
            overwrite(&mut s, [$load(&[0; 16]); 6]);
            tag
        }
    };
}

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod soft;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

use super::{Aead, bits, tag_matches};
use crate::block::{Block, Direction};
use crate::platform::array::copy;
use crate::platform::cpu::AesTier;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;

/// §2's `C0` and `C1`.
const C0: Block = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
];
const C1: Block = [
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

/// An AEGIS key: AEGIS-128L for `K = 16`, AEGIS-256 for `K = 32`. Wiped on
/// drop (best effort).
pub(crate) struct Key<const K: usize> {
    key: [u8; K],
}

impl<const K: usize> Aead for Key<K> {
    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        const { assert!(K == 16 || K == 32) };
        let key = key.try_into().ok().filter(|_| tag_len == 16)?;
        Some(Self { key })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        let nonce = nonce.try_into().ok()?;
        Some(crypt(&self.key, nonce, aad, in_out, Direction::Encrypt))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Ok(nonce) = nonce.try_into() else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let expected = crypt(&self.key, nonce, aad, in_out, Direction::Decrypt);
        let valid = tag_matches(expected, tag);
        ct::keep_or_wipe(in_out, valid);
        valid
    }
}

impl<const K: usize> Drop for Key<K> {
    fn drop(&mut self) {
        overwrite(&mut self.key, [0; K]);
    }
}

/// The algorithm on the best AES tier.
fn crypt<const K: usize>(
    key: &[u8; K],
    nonce: &[u8; K],
    aad: &[u8],
    data: &mut [u8],
    direction: Direction,
) -> Block {
    crypt_on(AesTier::get(), key, nonce, aad, data, direction)
}

fn crypt_on<const K: usize>(
    tier: AesTier,
    key: &[u8; K],
    nonce: &[u8; K],
    aad: &[u8],
    data: &mut [u8],
    direction: Direction,
) -> Block {
    match tier {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        AesTier::AesNi(t) => x86::run_ni(t, key, nonce, aad, data, direction),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        AesTier::AesNiAvx(t) => x86::run_avx(t, key, nonce, aad, data, direction),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        AesTier::Vaes256(t) => x86::run_avx(t, key, nonce, aad, data, direction),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        AesTier::Vaes512(t) => x86::run_avx(t, key, nonce, aad, data, direction),
        #[cfg(target_arch = "aarch64")]
        AesTier::ArmAes(t) => aarch64::run_arm(t, key, nonce, aad, data, direction),
        AesTier::SoftAes(_) => soft::run(key, nonce, aad, data, direction),
    }
}

/// [`crypt`]'s encryption on the bitsliced tier, for `fuzz/`.
#[cfg(fuzzing)]
pub(crate) fn soft_seal(key: &[u8], nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Block {
    let encrypt = Direction::Encrypt;
    match (key.len(), nonce.len()) {
        (16, 16) => soft::run::<16>(
            key.try_into().unwrap_or(&[0; 16]),
            nonce.try_into().unwrap_or(&[0; 16]),
            aad,
            data,
            encrypt,
        ),
        (32, 32) => soft::run::<32>(
            key.try_into().unwrap_or(&[0; 32]),
            nonce.try_into().unwrap_or(&[0; 32]),
            aad,
            data,
            encrypt,
        ),
        _ => [0; 16],
    }
}

/// `LE64(ad_len_bits) || LE64(msg_len_bits)`.
fn lengths(aad: &[u8], data: &[u8]) -> Block {
    let mut block = [0; 16];
    let (a, m) = block.split_at_mut(8);
    copy(a, &bits(aad.len()).to_le_bytes());
    copy(m, &bits(data.len()).to_le_bytes());
    block
}

/// `ZeroPad(bytes, 128N)`, for at most `16N` bytes.
fn padded<const N: usize>(bytes: &[u8]) -> [Block; N] {
    let mut out = [[0; 16]; N];
    copy(out.as_flattened_mut(), bytes);
    out
}

/// `bytes` as 256-bit blocks, as block pairs, and the rest.
const fn pairs(bytes: &[u8]) -> (&[[Block; 2]], &[u8]) {
    let (pairs, tail) = bytes.as_chunks::<32>();
    (
        pairs.as_flattened().as_chunks::<16>().0.as_chunks::<2>().0,
        tail,
    )
}

/// [`pairs`], mutable.
const fn pairs_mut(bytes: &mut [u8]) -> (&mut [[Block; 2]], &mut [u8]) {
    let (pairs, tail) = bytes.as_chunks_mut::<32>();
    let pairs = pairs.as_flattened_mut().as_chunks_mut::<16>().0;
    (pairs.as_chunks_mut::<2>().0, tail)
}

#[cfg(test)]
mod tests;
