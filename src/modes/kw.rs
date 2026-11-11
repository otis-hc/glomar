//! AES Key Wrap's KW (SP 800-38F §6.2, RFC 3394) and KWP (§6.3, RFC 5649),
//! over any 128-bit block cipher.

use crate::block::{BLOCK_LEN, BlockCipher};
use crate::error::Unspecified;
use crate::platform::ct::{self, Choice};
use crate::platform::zeroize::overwrite;

pub(crate) const SEMIBLOCK: usize = 8;
/// SP 800-38F §6.2: `ICV1 = 0xA6A6A6A6A6A6A6A6`.
pub(crate) const ICV1: [u8; SEMIBLOCK] = [0xa6; SEMIBLOCK];
/// SP 800-38F §6.3: `ICV2 = 0xA65959A6`, the first half of KWP's `AIV`.
const ICV2: [u8; 4] = [0xa6, 0x59, 0x59, 0xa6];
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
    let integrity = unwind(cipher, first, semiblocks);
    let ok = ct::bytes_equal(&integrity, &ICV1);
    ct::keep_or_wipe(semiblocks.as_flattened_mut(), ok);
    ok
}

/// W^-1 (Algorithm 2): the recovered `A`, unchecked.
fn unwind<C: BlockCipher>(
    cipher: &C,
    first: [u8; SEMIBLOCK],
    semiblocks: &mut [[u8; SEMIBLOCK]],
) -> [u8; SEMIBLOCK] {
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
    integrity
}

/// KWP-AE (Algorithm 5) of the padded plaintext in `padded`, whose first
/// `len` bytes are the key data and the rest zeros. A single semiblock is
/// one block encryption; more take W.
pub(crate) fn wrap_padded<C: BlockCipher>(
    cipher: &C,
    len: u32,
    padded: &mut [[u8; SEMIBLOCK]],
) -> [u8; SEMIBLOCK] {
    let aiv = aiv(len);
    if let [only] = padded {
        let mut block = cipher.encrypt_block(join(aiv, *only));
        let (a, c) = split(&block);
        *only = c;
        overwrite(&mut block, [0; BLOCK_LEN]);
        a
    } else {
        wrap(cipher, aiv, padded)
    }
}

/// KWP-AD (Algorithm 6): the key data's length if `A` holds `ICV2` and a
/// length that the padding (all zero) completes to `padded`'s size; the
/// verdict stays a [`Choice`] and `padded` is zeroed if it fails.
pub(crate) fn unwrap_padded<C: BlockCipher>(
    cipher: &C,
    first: [u8; SEMIBLOCK],
    padded: &mut [[u8; SEMIBLOCK]],
) -> (Choice, usize) {
    let a = if let [only] = padded {
        let mut block = cipher.decrypt_block(join(first, *only));
        let (a, p) = split(&block);
        *only = p;
        overwrite(&mut block, [0; BLOCK_LEN]);
        a
    } else {
        unwind(cipher, first, padded)
    };
    let [i0, i1, i2, i3, l0, l1, l2, l3] = a;
    let claimed = u64::from(u32::from_be_bytes([l0, l1, l2, l3]));
    let size = u64::try_from(padded.len()).unwrap_or(0).wrapping_mul(8);
    // `size - claimed` must be 0 to 7: nonzero high bits otherwise.
    let pad = size.wrapping_sub(claimed);
    // The padding is the last `pad` bytes, the low `8 pad` bits of the last
    // semiblock read big-endian: one shift and mask, not a loop LLVM could
    // vectorize into variable blends.
    let last = u64::from_be_bytes(padded.last().copied().unwrap_or_default());
    // A rotate, as a shift's overflow check and `wrapping_shl`'s
    // precondition check branch on `pad` in debug builds.
    let [pad_low, ..] = pad.to_le_bytes();
    let padding = 1u64
        .rotate_left(u32::from(pad_low & 7) << 3)
        .wrapping_sub(1);
    let bad = (pad >> 3) | (last & padding);
    let icv = ct::bytes_equal(&[i0, i1, i2, i3], &ICV2);
    let ok = Choice::from_bit(icv.bit() & Choice::is_zero(bad).bit());
    ct::keep_or_wipe(padded.as_flattened_mut(), ok);
    let keep = 0u64.wrapping_sub(u64::from(ok.bit()));
    (ok, usize::try_from(claimed & keep).unwrap_or(0))
}

/// `AIV = ICV2 || [len]_32`.
const fn aiv(len: u32) -> [u8; SEMIBLOCK] {
    let [l0, l1, l2, l3] = len.to_be_bytes();
    let [i0, i1, i2, i3] = ICV2;
    [i0, i1, i2, i3, l0, l1, l2, l3]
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
