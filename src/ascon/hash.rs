//! Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (SP 800-232 §5,
//! Algorithms 5 to 7): one sponge with a different `IV` each. Hash256 is
//! the XOF construction squeezed for 32 bytes.

use super::{State, load, permute};
use crate::platform::buffer::BlockBuffer;
use crate::platform::zeroize::overwrite;

/// `Ascon-p[12](IV || 0^256)` for each `IV`: Table 12, so that the
/// constructors can be `const`.
pub(super) const HASH256_INIT: State = [
    0x9b1e_5494_e934_d681,
    0x4bc3_a01e_3337_51d2,
    0xae65_396c_6b34_b81a,
    0x3c7f_d4a4_d56a_4db3,
    0x1a5c_4649_06c5_976d,
];
pub(super) const XOF128_INIT: State = [
    0xda82_ce76_8d94_47eb,
    0xcc7c_e6c7_5f1e_f969,
    0xe750_8fd7_8008_5631,
    0x0ee0_ea53_416b_58cc,
    0xe054_7524_db6f_0bde,
];
pub(super) const CXOF128_INIT: State = [
    0x6755_27c2_a0e8_de03,
    0x43d1_2d7d_c037_7bbc,
    0xe990_1dec_426e_81b5,
    0x2ab1_4907_7207_80b6,
    0x8f3f_1d02_d432_bc46,
];

/// §5.3: `|Z| <= 2048` bits.
pub(crate) const MAX_CUSTOMIZATION_LEN: usize = 256;

/// The absorbing phase. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Sponge {
    state: State,
    buffer: BlockBuffer<8>,
}

impl Sponge {
    pub(crate) const fn hash256() -> Self {
        Self::new(HASH256_INIT)
    }

    pub(crate) const fn xof128() -> Self {
        Self::new(XOF128_INIT)
    }

    /// Algorithm 7's customization: `Z0 = int64(|Z|)`, then `Z` padded.
    /// `None` past [`MAX_CUSTOMIZATION_LEN`].
    pub(crate) fn cxof128(customization: &[u8]) -> Option<Self> {
        if customization.len() > MAX_CUSTOMIZATION_LEN {
            return None;
        }
        let mut sponge = Self::new(CXOF128_INIT);
        let bits = u64::try_from(customization.len()).unwrap_or(0) << 3;
        absorb(&mut sponge.state, bits.to_le_bytes());
        sponge.update(customization);
        sponge.pad();
        Some(sponge)
    }

    const fn new(state: State) -> Self {
        Self {
            state,
            buffer: BlockBuffer::new(),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.buffer.update(data, |block| absorb(state, *block));
    }

    /// Algorithm 2's `pad` of the buffered bytes (always fewer than 8),
    /// absorbed.
    fn pad(&mut self) {
        let mut last = self.buffer.padded();
        if let Some(byte) = last.get_mut(self.buffer.len()) {
            *byte = 0x01;
        }
        absorb(&mut self.state, last);
        overwrite(&mut last, [0; 8]);
        self.buffer = BlockBuffer::new();
    }

    pub(crate) fn finish(mut self) -> Squeeze {
        self.pad();
        Squeeze {
            state: self.state,
            block: self.state[0].to_le_bytes(),
            used: 0,
        }
    }

    pub(crate) fn finish_hash256(self) -> [u8; 32] {
        let mut out = [0; 32];
        self.finish().squeeze(&mut out);
        out
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 5]);
    }
}

/// `S[0:63] ← S[0:63] ⊕ block`, then `Ascon-p[12]`: an absorbing step,
/// and after the padded block the first squeezing permutation.
fn absorb(s: &mut State, block: [u8; 8]) {
    s[0] ^= load(block);
    permute::<12>(s);
}

/// The squeezing phase: `S0` a block at a time, `Ascon-p[12]` between.
/// Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Squeeze {
    state: State,
    block: [u8; 8],
    /// Bytes of `block` already output.
    used: usize,
}

impl Squeeze {
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.used == 8 {
                permute::<12>(&mut self.state);
                self.block = self.state[0].to_le_bytes();
                self.used = 0;
            }
            *byte = self.block.get(self.used).copied().unwrap_or(0);
            self.used = self.used.wrapping_add(1);
        }
    }
}

impl Drop for Squeeze {
    fn drop(&mut self) {
        overwrite(&mut self.state, [0; 5]);
        overwrite(&mut self.block, [0; 8]);
    }
}
