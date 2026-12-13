//! SEED sixteen blocks at a time, `G`'s S-boxes bitsliced through AES's
//! S-box circuit: no table lookups, no secret-dependent branches. The rest
//! of the round is word arithmetic, so each `G` packs its sixteen words into
//! [`crate::aes::soft`]'s planes and back: byte `m` (little-endian) of word
//! `n` is byte `4n + m`, so its S-box follows `m mod 4` as
//! [`PositionAffine`] selects.

use super::{POST0, POST0_C, POST1, POST1_C, PRE, mix};
use crate::aes::soft::{pack, sub_bytes, unpack};
use crate::block::affine::PositionAffine;
use crate::block::{BLOCK_LEN, Block};
use crate::platform::zeroize::overwrite;

/// Blocks per batch: one word of each fills the 64 bytes of the planes.
const BATCH: usize = 16;

const INTO_AES: PositionAffine = PositionAffine::new([(PRE, 0); 4]);
const OUT_OF_AES: PositionAffine = PositionAffine::new([
    (POST0, POST0_C),
    (POST1, POST1_C),
    (POST0, POST0_C),
    (POST1, POST1_C),
]);

type Words = [u32; BATCH];

pub(super) fn crypt(round_keys: &[u32; 32], blocks: &mut [Block]) {
    let (batches, rest) = blocks.as_chunks_mut::<BATCH>();
    for batch in batches {
        crypt16(round_keys, batch);
    }
    if !rest.is_empty() {
        let mut batch = [[0; BLOCK_LEN]; BATCH];
        batch.iter_mut().zip(rest.iter()).for_each(|(d, s)| *d = *s);
        crypt16(round_keys, &mut batch);
        rest.iter_mut().zip(batch.iter()).for_each(|(d, s)| *d = *s);
        overwrite(&mut batch, [[0; BLOCK_LEN]; BATCH]);
    }
}

/// `G` (§2.2) on each word.
pub(super) fn g16(words: &mut Words) {
    let mut bytes = [[0u8; BLOCK_LEN]; 4];
    for (slot, word) in bytes
        .as_flattened_mut()
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(*words)
    {
        *slot = word.to_le_bytes();
    }
    let mut planes = INTO_AES.apply(&pack(&bytes));
    sub_bytes(&mut planes);
    planes = OUT_OF_AES.apply(&planes);
    bytes = unpack(planes);
    for (word, slot) in words
        .iter_mut()
        .zip(bytes.as_flattened().as_chunks::<4>().0)
    {
        *word = mix(u32::from_le_bytes(*slot));
    }
    overwrite(&mut planes, [0; 8]);
    overwrite(&mut bytes, [[0; BLOCK_LEN]; 4]);
}

/// §2 on sixteen blocks: `L = L0 || L1`, `R = R0 || R1`, big-endian words.
fn crypt16(round_keys: &[u32; 32], blocks: &mut [Block; BATCH]) {
    let mut words = blocks.map(|block| {
        let [
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ] = block;
        [
            u32::from_be_bytes([b0, b1, b2, b3]),
            u32::from_be_bytes([b4, b5, b6, b7]),
            u32::from_be_bytes([b8, b9, b10, b11]),
            u32::from_be_bytes([b12, b13, b14, b15]),
        ]
    });
    let mut l0 = words.map(|[w, _, _, _]| w);
    let mut l1 = words.map(|[_, w, _, _]| w);
    let mut r0 = words.map(|[_, _, w, _]| w);
    let mut r1 = words.map(|[_, _, _, w]| w);
    for [k0, k1] in round_keys.as_chunks::<2>().0 {
        let [mut t0, mut t1] = f(&r0, &r1, *k0, *k1);
        let next = [lanes(&l0, &t0, |l, t| l ^ t), lanes(&l1, &t1, |l, t| l ^ t)];
        [l0, l1] = [r0, r1];
        [r0, r1] = next;
        overwrite(&mut t0, [0; BATCH]);
        overwrite(&mut t1, [0; BATCH]);
    }
    // The last round does not swap: the output is `R || L`.
    for (((word, a), b), (c, d)) in words.iter_mut().zip(r0).zip(r1).zip(l0.into_iter().zip(l1)) {
        *word = [a, b, c, d];
    }
    for (block, word) in blocks.iter_mut().zip(&words) {
        for (bytes, w) in block.as_chunks_mut::<4>().0.iter_mut().zip(word) {
            *bytes = w.to_be_bytes();
        }
    }
    overwrite(&mut words, [[0; 4]; BATCH]);
    for half in [&mut l0, &mut l1, &mut r0, &mut r1] {
        overwrite(half, [0; BATCH]);
    }
}

/// `F` (§2.1): `C = R0 ^ K0`, `D = R1 ^ K1`; `T1 = G(C ^ D)`,
/// `T0 = G(C + T1)`, `T1 = G(T1 + T0)`, `T0 += T1`; the output `(T0, T1)`.
fn f(r0: &Words, r1: &Words, k0: u32, k1: u32) -> [Words; 2] {
    let mut c = r0.map(|r| r ^ k0);
    let mut t1 = lanes(&c, r1, |c, r| c ^ r ^ k1);
    g16(&mut t1);
    let mut t0 = lanes(&c, &t1, u32::wrapping_add);
    g16(&mut t0);
    t1 = lanes(&t1, &t0, u32::wrapping_add);
    g16(&mut t1);
    t0 = lanes(&t0, &t1, u32::wrapping_add);
    overwrite(&mut c, [0; BATCH]);
    [t0, t1]
}

fn lanes(a: &Words, b: &Words, op: impl Fn(u32, u32) -> u32) -> Words {
    let mut out = *a;
    out.iter_mut().zip(b).for_each(|(o, b)| *o = op(*o, *b));
    out
}
