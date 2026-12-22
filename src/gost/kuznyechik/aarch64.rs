//! Kuznyechik on Advanced SIMD (Arm ACLE), TBL for the byte shuffles (see
//! [`super::vector`]).

use super::RoundKeys;
use super::vector::{REVERSE, Selected, products, rotations, rounds, selected};
use crate::block::{Block, Direction};
use crate::gost::pi::{vector_pi, vector_pi_inv};
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { KuznyechikNeon =>
    pub(super) fn expand(key: &[u8; 32]) -> RoundKeys {
        neon::expand(key)
    }
}

cpu::kernel! { KuznyechikNeon =>
    pub(super) fn crypt(keys: &RoundKeys, direction: Direction, blocks: &mut [Block]) {
        neon::crypt(keys, direction, blocks);
    }
}

mod neon {
    super::rounds!(neon, "neon", 4, |x| x);
}
