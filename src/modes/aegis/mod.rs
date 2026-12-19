//! AEGIS-128L and AEGIS-256 (draft-irtf-cfrg-aegis-aead-18 §3, §4) and
//! their parallel forms AEGIS-128X and AEGIS-256X (§5), with 128-bit tags.
//!
//! `aegis!` writes the algorithm once over a backend's 128-bit lane and
//! `AESRound`; each AES tier instantiates it with its target features, so
//! the state stays in registers. Without AES instructions the rounds are
//! bitsliced, four blocks of the state at a time.

/// The algorithm over a backend: `$v` holds a block, `$load` and `$store`
/// move one, `$xor` and `$and` combine two, and `$rounds` takes `[$v; N]`
/// states and round keys to `AESRound` of each. Defines `run`, which
/// encrypts or decrypts `data` in place and returns the tag (expected, when
/// decrypting): AEGIS-128X for 16-byte keys and nonces and AEGIS-256X for
/// 32-byte ones, of degree `D`; degree 1 is AEGIS-128L and AEGIS-256.
/// Whole blocks go between `data` and registers with no copy on the stack.
macro_rules! aegis {
    (
        $(#[$attr:meta])*
        lane: $v:ty, load: $load:path, store: $store:path, xor: $xor:path, and: $and:path,
        rounds: $rounds:path $(,)?
    ) => {
        use crate::block::{Block, Direction};
        use crate::modes::aegis::{C0, C1, chunks, chunks_mut, context, lengths, padded};
        use crate::platform::array::copy;
        use crate::platform::zeroize::overwrite;

        $(#[$attr])*
        pub(super) fn run<const K: usize, const D: usize>(
            key: &[u8; K],
            nonce: &[u8; K],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            let (key, nonce) = (key.as_slice(), nonce.as_slice());
            if let (Ok(key), Ok(nonce)) = (key.try_into(), nonce.try_into()) {
                aegis128x::<D>(key, nonce, aad, data, direction)
            } else if let (Ok(key), Ok(nonce)) = (key.try_into(), nonce.try_into()) {
                aegis256x::<D>(key, nonce, aad, data, direction)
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

        /// All ones when decrypting, so `x ^ (z & mask)` is the plaintext
        /// either way. Opaque: a select on `direction` compiles to BLENDVPS
        /// on the bitsliced tier, which is not in Intel's DOIT list.
        $(#[$attr])*
        fn plaintext_mask(direction: Direction) -> $v {
            let decrypting = u64::from(direction == Direction::Decrypt);
            let [byte, ..] = crate::platform::ct::opaque(decrypting).wrapping_neg().to_le_bytes();
            $load(&[byte; 16])
        }

        /// §3.6 and §3.7: Enc or Dec of a 256-bit block.
        $(#[$attr])*
        fn crypt128l(s: &mut [$v; 8], [x0, x1]: [$v; 2], mask: $v) -> [$v; 2] {
            let [_, s1, s2, s3, _, s5, s6, s7] = *s;
            let z0 = $xor($xor(s1, s6), $and(s2, s3));
            let z1 = $xor($xor(s2, s5), $and(s6, s7));
            update128l(s, $xor(x0, $and(z0, mask)), $xor(x1, $and(z1, mask)));
            [$xor(x0, z0), $xor(x1, z1)]
        }

        /// §5.4.3: lane `i` absorbs block `i` of each half.
        $(#[$attr])*
        fn absorb128x<const D: usize>(s: &mut [[$v; 8]; D], [a0, a1]: &[[Block; D]; 2]) {
            for ((s, a0), a1) in s.iter_mut().zip(a0).zip(a1) {
                update128l(s, $load(a0), $load(a1));
            }
        }

        /// §5.4.4 and §5.4.5, in place.
        $(#[$attr])*
        fn crypt128x<const D: usize>(
            s: &mut [[$v; 8]; D],
            [b0, b1]: &mut [[Block; D]; 2],
            direction: Direction,
        ) {
            let mask = plaintext_mask(direction);
            for ((s, b0), b1) in s.iter_mut().zip(b0).zip(b1) {
                let [y0, y1] = crypt128l(s, [$load(b0), $load(b1)], mask);
                (*b0, *b1) = ($store(y0), $store(y1));
            }
        }

        /// §3.1, §3.2, §5.3 and §5.4, without the tag check.
        $(#[$attr])*
        fn aegis128x<const D: usize>(
            key: &[u8; 16],
            nonce: &[u8; 16],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            // §3.4 and §5.4.2.
            let (k, n, c0, c1) = ($load(key), $load(nonce), $load(&C0), $load(&C1));
            let lane = [$xor(k, n), c1, c0, c1, $xor(k, n), $xor(k, c0), $xor(k, c1), $xor(k, c0)];
            let mut s = [lane; D];
            for _ in 0..10 {
                for (i, s) in s.iter_mut().enumerate() {
                    if D > 1 {
                        let ctx = $load(&context::<D>(i));
                        let [_, _, _, s3, _, _, _, s7] = s;
                        (*s3, *s7) = ($xor(*s3, ctx), $xor(*s7, ctx));
                    }
                    update128l(s, n, k);
                }
            }
            let (blocks, tail) = chunks::<D, 2>(aad);
            for block in blocks {
                absorb128x(&mut s, block);
            }
            if !tail.is_empty() {
                absorb128x(&mut s, &padded(tail));
            }
            let (blocks, tail) = chunks_mut::<D, 2>(data);
            for block in blocks {
                crypt128x(&mut s, block, direction);
            }
            if !tail.is_empty() {
                let before = s;
                let mut block = padded(tail);
                crypt128x(&mut s, &mut block, direction);
                copy(tail, block.as_flattened().as_flattened());
                // §3.8 and §5.4.6: the plaintext absorbed is zero past the
                // tail.
                if direction == Direction::Decrypt {
                    s = before;
                    block = padded(tail);
                    crypt128x(&mut s, &mut block, Direction::Encrypt);
                }
                overwrite(&mut block, [[[0; 16]; D]; 2]);
            }
            // §3.9 and §5.4.7.
            let u = $load(&lengths(aad, data));
            let mut tag = $load(&[0; 16]);
            for s in &mut s {
                let [_, _, s2, ..] = *s;
                let t = $xor(s2, u);
                for _ in 0..7 {
                    update128l(s, t, t);
                }
                let [s0, s1, s2, s3, s4, s5, s6, _] = *s;
                let lane = $xor($xor($xor(s0, s1), $xor(s2, s3)), $xor($xor(s4, s5), s6));
                tag = $xor(tag, lane);
            }
            overwrite(&mut s, [[$load(&[0; 16]); 8]; D]);
            $store(tag)
        }

        /// §4.3: `S'i = AESRound(S{i-1}, Si)`, `M` into `S0`.
        $(#[$attr])*
        fn update256(s: &mut [$v; 6], m: $v) {
            let [s0, s1, s2, s3, s4, s5] = *s;
            *s = $rounds([s5, s0, s1, s2, s3, s4], [$xor(s0, m), s1, s2, s3, s4, s5]);
        }

        /// §4.6 and §4.7: Enc or Dec of a 128-bit block.
        $(#[$attr])*
        fn crypt256(s: &mut [$v; 6], x: $v, mask: $v) -> $v {
            let [_, s1, s2, s3, s4, s5] = *s;
            let z = $xor($xor($xor(s1, s4), s5), $and(s2, s3));
            update256(s, $xor(x, $and(z, mask)));
            $xor(x, z)
        }

        /// §5.5.3: lane `i` absorbs block `i`.
        $(#[$attr])*
        fn absorb256x<const D: usize>(s: &mut [[$v; 6]; D], [a]: &[[Block; D]; 1]) {
            for (s, a) in s.iter_mut().zip(a) {
                update256(s, $load(a));
            }
        }

        /// §5.5.4 and §5.5.5, in place.
        $(#[$attr])*
        fn crypt256x<const D: usize>(
            s: &mut [[$v; 6]; D],
            [b]: &mut [[Block; D]; 1],
            direction: Direction,
        ) {
            let mask = plaintext_mask(direction);
            for (s, b) in s.iter_mut().zip(b) {
                *b = $store(crypt256(s, $load(b), mask));
            }
        }

        /// §4.1, §4.2, §5.3 and §5.5, without the tag check.
        $(#[$attr])*
        fn aegis256x<const D: usize>(
            key: &[u8; 32],
            nonce: &[u8; 32],
            aad: &[u8],
            data: &mut [u8],
            direction: Direction,
        ) -> Block {
            // §4.4 and §5.5.2.
            let ([[[k0, k1]]], [[[n0, n1]]]) = (chunks::<2, 1>(key).0, chunks::<2, 1>(nonce).0)
            else {
                return [0; 16];
            };
            let (k0, k1, n0, n1) = ($load(k0), $load(k1), $load(n0), $load(n1));
            let (c0, c1) = ($load(&C0), $load(&C1));
            let lane = [$xor(k0, n0), $xor(k1, n1), c1, c0, $xor(k0, c0), $xor(k1, c1)];
            let mut s = [lane; D];
            for _ in 0..4 {
                for m in [k0, k1, $xor(k0, n0), $xor(k1, n1)] {
                    for (i, s) in s.iter_mut().enumerate() {
                        if D > 1 {
                            let ctx = $load(&context::<D>(i));
                            let [_, _, _, s3, _, s5] = s;
                            (*s3, *s5) = ($xor(*s3, ctx), $xor(*s5, ctx));
                        }
                        update256(s, m);
                    }
                }
            }
            let (blocks, tail) = chunks::<D, 1>(aad);
            for block in blocks {
                absorb256x(&mut s, block);
            }
            if !tail.is_empty() {
                absorb256x(&mut s, &padded(tail));
            }
            let (blocks, tail) = chunks_mut::<D, 1>(data);
            for block in blocks {
                crypt256x(&mut s, block, direction);
            }
            if !tail.is_empty() {
                let before = s;
                let mut block = padded(tail);
                crypt256x(&mut s, &mut block, direction);
                copy(tail, block.as_flattened().as_flattened());
                // §4.8 and §5.5.6, as §3.8.
                if direction == Direction::Decrypt {
                    s = before;
                    block = padded(tail);
                    crypt256x(&mut s, &mut block, Direction::Encrypt);
                }
                overwrite(&mut block, [[[0; 16]; D]; 1]);
            }
            // §4.9 and §5.5.7.
            let u = $load(&lengths(aad, data));
            let mut tag = $load(&[0; 16]);
            for s in &mut s {
                let [_, _, _, s3, ..] = *s;
                let t = $xor(s3, u);
                for _ in 0..7 {
                    update256(s, t);
                }
                let [s0, s1, s2, s3, s4, s5] = *s;
                tag = $xor(tag, $xor($xor($xor(s0, s1), $xor(s2, s3)), $xor(s4, s5)));
            }
            overwrite(&mut s, [[$load(&[0; 16]); 6]; D]);
            $store(tag)
        }
    };
}

#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    target_feature = "neon"
))]
mod aarch64;
mod soft;
#[cfg(target_feature = "sse2")]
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

/// An AEGIS key of degree `D`: AEGIS-128L or AEGIS-128X for `K = 16`,
/// AEGIS-256 or AEGIS-256X for `K = 32`. Wiped on drop (best effort).
pub(crate) struct Key<const K: usize, const D: usize> {
    key: [u8; K],
}

impl<const K: usize, const D: usize> Aead for Key<K, D> {
    fn new(key: &[u8], tag_len: usize) -> Option<Self> {
        const { assert!((K == 16 || K == 32) && matches!(D, 1 | 2 | 4)) };
        let key = key.try_into().ok().filter(|_| tag_len == 16)?;
        Some(Self { key })
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8]) -> Option<Block> {
        let nonce = nonce.try_into().ok()?;
        Some(crypt::<K, D>(
            &self.key,
            nonce,
            aad,
            in_out,
            Direction::Encrypt,
        ))
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Choice {
        let Ok(nonce) = nonce.try_into() else {
            in_out.fill(0);
            return Choice::from_bit(0);
        };
        let expected = crypt::<K, D>(&self.key, nonce, aad, in_out, Direction::Decrypt);
        let valid = tag_matches(expected, tag);
        ct::keep_or_wipe(in_out, valid);
        valid
    }
}

impl<const K: usize, const D: usize> Drop for Key<K, D> {
    fn drop(&mut self) {
        overwrite(&mut self.key, [0; K]);
    }
}

/// The algorithm on the best AES tier.
fn crypt<const K: usize, const D: usize>(
    key: &[u8; K],
    nonce: &[u8; K],
    aad: &[u8],
    data: &mut [u8],
    direction: Direction,
) -> Block {
    crypt_on::<K, D>(AesTier::get(), key, nonce, aad, data, direction)
}

fn crypt_on<const K: usize, const D: usize>(
    tier: AesTier,
    key: &[u8; K],
    nonce: &[u8; K],
    aad: &[u8],
    data: &mut [u8],
    direction: Direction,
) -> Block {
    match tier {
        #[cfg(target_feature = "sse2")]
        AesTier::AesNi(t) => x86::run_ni::<K, D>(t, key, nonce, aad, data, direction),
        #[cfg(target_feature = "sse2")]
        AesTier::AesNiAvx(t) => x86::run_avx::<K, D>(t, key, nonce, aad, data, direction),
        #[cfg(target_feature = "sse2")]
        AesTier::Vaes256(t) => x86::run_avx::<K, D>(t, key, nonce, aad, data, direction),
        #[cfg(target_feature = "sse2")]
        AesTier::Vaes512(t) => x86::run_avx::<K, D>(t, key, nonce, aad, data, direction),
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "neon"
        ))]
        AesTier::ArmAes(t) => aarch64::run_arm::<K, D>(t, key, nonce, aad, data, direction),
        AesTier::SoftAes(_) => soft::run::<K, D>(key, nonce, aad, data, direction),
    }
}

/// [`crypt`]'s encryption of AEGIS-128L or AEGIS-256 on the bitsliced tier,
/// for `fuzz/`.
#[cfg(fuzzing)]
pub(crate) fn soft_seal(key: &[u8], nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Block {
    let encrypt = Direction::Encrypt;
    match (key.len(), nonce.len()) {
        (16, 16) => soft::run::<16, 1>(
            key.try_into().unwrap_or(&[0; 16]),
            nonce.try_into().unwrap_or(&[0; 16]),
            aad,
            data,
            encrypt,
        ),
        (32, 32) => soft::run::<32, 1>(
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

/// §5's `ctx[i] = ZeroPad(Byte(i) || Byte(D - 1), 128)`.
fn context<const D: usize>(i: usize) -> Block {
    let byte = |x: usize| u8::try_from(x).unwrap_or(u8::MAX);
    let mut block = [0; 16];
    copy(&mut block, &[byte(i), byte(D.saturating_sub(1))]);
    block
}

/// `ZeroPad(bytes, 128NM)`, for at most `16NM` bytes, as `M` runs of `N`
/// blocks.
fn padded<const N: usize, const M: usize>(bytes: &[u8]) -> [[Block; N]; M] {
    let mut out = [[[0; 16]; N]; M];
    copy(out.as_flattened_mut().as_flattened_mut(), bytes);
    out
}

/// `bytes` as `M` runs of `N` blocks each, and the rest.
fn chunks<const N: usize, const M: usize>(bytes: &[u8]) -> (&[[[Block; N]; M]], &[u8]) {
    let (head, tail) = bytes.split_at(whole::<N, M>(bytes));
    (head.as_chunks().0.as_chunks().0.as_chunks().0, tail)
}

/// [`chunks`], mutable.
fn chunks_mut<const N: usize, const M: usize>(
    bytes: &mut [u8],
) -> (&mut [[[Block; N]; M]], &mut [u8]) {
    let (head, tail) = bytes.split_at_mut(whole::<N, M>(bytes));
    (
        head.as_chunks_mut().0.as_chunks_mut().0.as_chunks_mut().0,
        tail,
    )
}

/// The length of the leading runs of `N * M` blocks in `bytes`.
fn whole<const N: usize, const M: usize>(bytes: &[u8]) -> usize {
    let runs: &[[[Block; N]; M]] = bytes.as_chunks().0.as_chunks().0.as_chunks().0;
    runs.as_flattened().as_flattened().as_flattened().len()
}

#[cfg(test)]
mod tests;
