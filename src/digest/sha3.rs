//! The FIPS 202 sponge (SHA-3 and SHAKE): XOR input into the state, pad,
//! and read output back out.

use super::block::BlockBuffer;
use super::keccak::keccak_f1600;

/// SHA-3 domain separation and the first padding bit (FIPS 202 §6.1).
pub(super) const SHA3_SUFFIX: u8 = 0x06;
/// SHAKE domain separation and the first padding bit (FIPS 202 §6.2).
pub(super) const SHAKE_SUFFIX: u8 = 0x1f;

/// The absorbing phase; `RATE` is in bytes.
#[derive(Clone)]
pub(super) struct Sponge<const RATE: usize> {
    state: [u64; 25],
    buffer: BlockBuffer<RATE>,
}

impl<const RATE: usize> Sponge<RATE> {
    pub(super) const fn new() -> Self {
        Self {
            state: [0; 25],
            buffer: BlockBuffer::new(),
        }
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.buffer.update(data, |block| absorb(state, block));
    }

    /// Pads with `suffix` and pad10*1 (FIPS 202 §5.1) and switches to
    /// squeezing.
    pub(super) fn finish(mut self, suffix: u8) -> Squeeze<RATE> {
        let mut last = self.buffer.padded();
        // `len < RATE`, so this always succeeds; the two bytes may coincide.
        if let Some(byte) = last.get_mut(self.buffer.len()) {
            *byte ^= suffix;
        }
        if let Some(byte) = last.last_mut() {
            *byte ^= 0x80;
        }
        absorb(&mut self.state, &last);
        Squeeze::new(self.state)
    }
}

/// The squeezing phase.
#[derive(Clone)]
pub(super) struct Squeeze<const RATE: usize> {
    state: [u64; 25],
    block: [u8; RATE],
    used: usize,
}

impl<const RATE: usize> Squeeze<RATE> {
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

    pub(super) fn squeeze(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.used == RATE {
                keccak_f1600(&mut self.state);
                self.extract();
            }
            *byte = self.block.get(self.used).copied().unwrap_or(0);
            self.used = self.used.wrapping_add(1);
        }
    }
}

fn absorb<const RATE: usize>(state: &mut [u64; 25], block: &[u8; RATE]) {
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    keccak_f1600(state);
}
