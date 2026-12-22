//! Streebog on Advanced SIMD (Arm ACLE), TBL for the byte shuffles (see
//! [`super::vector`]).

use super::Words;
use super::vector::{
    Constants, KEY, KEY_TO_STATE, Tables, UNZIP, ZIP, constants, halves, rounds, tables,
    transpose_rows,
};
use crate::gost::pi::vector_pi;
use crate::platform::cpu;
use crate::platform::zeroize::overwrite;

cpu::kernel! { StreebogNeon =>
    pub(super) fn g(h: &mut Words, n: &Words, m: &Words) {
        neon::g(h, n, m);
    }
}

mod neon {
    super::rounds!(neon, "neon", transpose);
    super::transpose_rows!("neon");
}
