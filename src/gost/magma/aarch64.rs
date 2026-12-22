//! Magma on Advanced SIMD (Arm ACLE), TBL for the S-boxes (see
//! [`super::vector`]).

use super::vector::{LOOKUPS, PLACE_SBOXES, PLACES, key_bytes, rounds};
use super::{BLOCK_LEN, Block, RoundKeys, pass, passes};
use crate::block::Direction;
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { MagmaNeon =>
    pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        neon::crypt(keys, direction, blocks);
    }
}

mod neon {
    super::rounds!(neon, "neon");
}
