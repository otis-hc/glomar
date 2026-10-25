//! AES Key Wrap's KW (SP 800-38F §6.2, RFC 3394), over any 128-bit block
//! cipher.

use crate::block::{BLOCK_LEN, BlockCipher};
use crate::error::Unspecified;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;

pub(crate) const SEMIBLOCK: usize = 8;
/// SP 800-38F §6.2: `ICV1 = 0xA6A6A6A6A6A6A6A6`.
pub(crate) const ICV1: [u8; SEMIBLOCK] = [0xa6; SEMIBLOCK];
/// SP 800-38F §5.3.1: fewer than `2^54` semiblocks.
const MAX_SEMIBLOCKS: u64 = (1 << 54) - 1;

/// At least two whole semiblocks, and not too many.
pub(crate) fn semiblocks(data: &mut [u8]) -> Result<&mut [[u8; SEMIBLOCK]], Unspecified> {
    match data.as_chunks_mut::<SEMIBLOCK>() {
        (r, []) if r.len() >= 2 && u64::try_from(r.len()).is_ok_and(|n| n <= MAX_SEMIBLOCKS) => {
            Ok(r)
        }
        _ => Err(Unspecified),
    }
}

/// W (Algorithm 1): six passes of `A || R_i = E(A || R_i)`, `A ^= t`.
/// Returns the final `A`; `semiblocks` holds the rest of the ciphertext.
pub(crate) fn wrap<C: BlockCipher>(
    cipher: &C,
    icv: [u8; SEMIBLOCK],
    semiblocks: &mut [[u8; SEMIBLOCK]],
) -> [u8; SEMIBLOCK] {
    let mut integrity = icv;
    let mut step = 0u64;
    for _ in 0..6 {
        for semiblock in semiblocks.iter_mut() {
            step = step.wrapping_add(1);
            let mut block = cipher.encrypt_block(join(integrity, *semiblock));
            let (msb, lsb) = split(&block);
            integrity = (u64::from_be_bytes(msb) ^ step).to_be_bytes();
            *semiblock = lsb;
            overwrite(&mut block, [0; BLOCK_LEN]);
        }
    }
    integrity
}

/// W^-1 (Algorithm 2), then the ICV check (Algorithm 4); `semiblocks` is
/// zeroed if it fails.
pub(crate) fn unwrap<C: BlockCipher>(
    cipher: &C,
    first: [u8; SEMIBLOCK],
    semiblocks: &mut [[u8; SEMIBLOCK]],
) -> Choice {
    let mut integrity = first;
    let mut step = u64::try_from(semiblocks.len()).unwrap_or(0).wrapping_mul(6);
    for _ in 0..6 {
        for semiblock in semiblocks.iter_mut().rev() {
            let masked = (u64::from_be_bytes(integrity) ^ step).to_be_bytes();
            let mut block = cipher.decrypt_block(join(masked, *semiblock));
            (integrity, *semiblock) = split(&block);
            step = step.wrapping_sub(1);
            overwrite(&mut block, [0; BLOCK_LEN]);
        }
    }
    let ok = ct::bytes_equal(&integrity, &ICV1);
    ct::keep_or_wipe(semiblocks.as_flattened_mut(), ok);
    ok
}

const fn join(msb: [u8; SEMIBLOCK], lsb: [u8; SEMIBLOCK]) -> [u8; BLOCK_LEN] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = msb;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = lsb;
    [
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ]
}

const fn split(b: &[u8; BLOCK_LEN]) -> ([u8; SEMIBLOCK], [u8; SEMIBLOCK]) {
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
    ] = *b;
    (
        [b0, b1, b2, b3, b4, b5, b6, b7],
        [b8, b9, b10, b11, b12, b13, b14, b15],
    )
}
