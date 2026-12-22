//! Magma on x86 (Intel Intrinsics Guide), PSHUFB for the S-boxes on 128- or
//! 256-bit registers (see [`super::vector`]).

use super::vector::{LOOKUPS, PLACE_SBOXES, PLACES, key_bytes, rounds};
use super::{BLOCK_LEN, Block, RoundKeys, pass, passes};
use crate::block::Direction;
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { MagmaSsse3 =>
    pub(super) fn crypt_ssse3(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        ssse3::crypt(keys, direction, blocks);
    }
}

cpu::kernel! { MagmaAvx2 =>
    pub(super) fn crypt_avx2(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        avx2::crypt(keys, direction, blocks);
    }
}

mod ssse3 {
    super::rounds!(ssse3, "ssse3");
}

mod avx2 {
    super::rounds!(avx2, "avx2");
}
