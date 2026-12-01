//! The FIPS 202 sponge (SHA-3 and SHAKE): XOR input into the state, pad,
//! and read output back out. `ROUNDS` is 24 (Keccak-f\[1600\]) but for
//! `TurboSHAKE`'s 12 (RFC 9861).

use super::{keccak_f1600, keccak_p1600_12};
use crate::platform::array::copy;
use crate::platform::buffer::BlockBuffer;
use crate::platform::zeroize::overwrite;

/// SHA-3 domain separation and the first padding bit (FIPS 202 §6.1).
pub(crate) const SHA3_SUFFIX: u8 = 0x06;
/// The original Keccak submission's padding, with no domain separation.
pub(crate) const KECCAK_SUFFIX: u8 = 0x01;
/// SHAKE domain separation and the first padding bit (FIPS 202 §6.2).
pub(crate) const SHAKE_SUFFIX: u8 = 0x1f;

/// The rate in bytes of Keccak\[c\] with capacity `c = 2 * strength` bytes:
/// `200 - c` (FIPS 202 §6). SHA3-d's strength is its output length.
pub(crate) const fn rate(strength: usize) -> usize {
    200usize.saturating_sub(strength.saturating_mul(2))
}

/// The rate of SHAKE128, and of cSHAKE128, KMAC128 and `TurboSHAKE128`.
pub(crate) const RATE_128: usize = rate(16);
/// The rate of SHAKE256 and SHA3-256, and of cSHAKE256, KMAC256 and
/// `TurboSHAKE256`.
pub(crate) const RATE_256: usize = rate(32);

/// The absorbing phase; `RATE` is in bytes. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Sponge<const RATE: usize, const ROUNDS: usize = 24> {
    state: [u64; 25],
    buffer: BlockBuffer<RATE>,
}

impl<const RATE: usize, const ROUNDS: usize> Sponge<RATE, ROUNDS> {
    pub(crate) const fn new() -> Self {
        Self {
            state: [0; 25],
            buffer: BlockBuffer::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.buffer
            .update(data, |block| absorb::<RATE, ROUNDS>(state, block));
    }

    /// Bytes absorbed since the last whole block, below `RATE`.
    pub(crate) const fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Pads with `suffix` and pad10*1 (FIPS 202 §5.1) and switches to
    /// squeezing.
    pub(crate) fn finish(mut self, suffix: u8) -> Squeeze<RATE, ROUNDS> {
        let mut last = self.buffer.padded();
        // `len < RATE`, so this always succeeds; the two bytes may coincide.
        if let Some(byte) = last.get_mut(self.buffer.len()) {
            *byte ^= suffix;
        }
        if let Some(byte) = last.last_mut() {
            *byte ^= 0x80;
        }
        absorb::<RATE, ROUNDS>(&mut self.state, &last);
        overwrite(&mut last, [0; RATE]);
        Squeeze::new(self.state)
    }
}

/// The squeezing phase. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Squeeze<const RATE: usize, const ROUNDS: usize = 24> {
    state: [u64; 25],
    block: [u8; RATE],
    used: usize,
}

impl<const RATE: usize, const ROUNDS: usize> Squeeze<RATE, ROUNDS> {
    fn new(state: [u64; 25]) -> Self {
        let mut squeeze = Self {
            state,
            block: [0; RATE],
            used: 0,
        };
        squeeze.extract();
        squeeze
    }

    fn extract(&mut self) {
        for (chunk, lane) in self.block.as_chunks_mut::<8>().0.iter_mut().zip(self.state) {
            *chunk = lane.to_le_bytes();
        }
        self.used = 0;
    }

    pub(crate) fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.used == RATE {
                permute::<ROUNDS>(&mut self.state);
                self.extract();
            }
            let block = self.block.get(self.used..).unwrap_or_default();
            let (head, tail) = out.split_at_mut(block.len().min(out.len()));
            copy(head, block);
            self.used = self.used.wrapping_add(head.len());
            out = tail;
        }
    }
}

impl<const RATE: usize, const ROUNDS: usize> Drop for Sponge<RATE, ROUNDS> {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 25]);
    }
}

impl<const RATE: usize, const ROUNDS: usize> Drop for Squeeze<RATE, ROUNDS> {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 25]);
        overwrite(&mut self.block, [0; RATE]);
    }
}

fn absorb<const RATE: usize, const ROUNDS: usize>(state: &mut [u64; 25], block: &[u8; RATE]) {
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    permute::<ROUNDS>(state);
}

fn permute<const ROUNDS: usize>(state: &mut [u64; 25]) {
    if ROUNDS == 12 {
        keccak_p1600_12(state);
    } else {
        keccak_f1600(state);
    }
}

/// SHAKE128 of the concatenated `parts`, ready to squeeze.
pub(crate) fn shake128(parts: &[&[u8]]) -> Squeeze<RATE_128> {
    absorb_all::<RATE_128>(parts).finish(SHAKE_SUFFIX)
}

/// SHAKE256 of the concatenated `parts`, ready to squeeze.
pub(crate) fn shake256(parts: &[&[u8]]) -> Squeeze<RATE_256> {
    absorb_all::<RATE_256>(parts).finish(SHAKE_SUFFIX)
}

/// SHAKE256 of the concatenated `parts`, filling `out`.
pub(crate) fn shake256_into(parts: &[&[u8]], out: &mut [u8]) {
    shake256(parts).squeeze(out);
}

/// SHA3-256 of the concatenated `parts`.
pub(crate) fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    absorb_all::<RATE_256>(parts)
        .finish(SHA3_SUFFIX)
        .squeeze(&mut out);
    out
}

/// SHA3-512 of the concatenated `parts`.
pub(crate) fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0; 64];
    absorb_all::<{ rate(64) }>(parts)
        .finish(SHA3_SUFFIX)
        .squeeze(&mut out);
    out
}

fn absorb_all<const RATE: usize>(parts: &[&[u8]]) -> Sponge<RATE> {
    let mut sponge = Sponge::new();
    for part in parts {
        sponge.update(part);
    }
    sponge
}
