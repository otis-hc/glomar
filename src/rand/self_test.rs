//! Known-answer tests of both DRBG mechanisms (SP 800-90A §11.3), each
//! through instantiate, reseed and generate as the tree uses them. Run once
//! per process, before the root's first instantiation. The answers come
//! from an independent implementation checked against ACVP's vectors.

use super::ctr_drbg::{CtrDrbg, SEED_LEN};
use super::hmac_drbg::HmacDrbg;
use crate::digest;
use crate::error::Unspecified;
use core::sync::atomic::{AtomicBool, Ordering};

static PASSED: AtomicBool = AtomicBool::new(false);

/// `HMAC_DRBG` with SHA-512: instantiated from bytes `00..5f`, reseeded
/// with `80..bf` and additional input `c0..cf`, then 32 bytes.
const HMAC_SHA512: [u8; 32] = [
    0xad, 0x65, 0x2d, 0x88, 0xbc, 0xbd, 0xc3, 0xea, 0x1e, 0x5f, 0x98, 0x49, 0x09, 0x3f, 0xa4, 0x30,
    0xfc, 0xcb, 0x98, 0xe9, 0x33, 0xe5, 0x13, 0x66, 0x6c, 0x01, 0x9d, 0x75, 0x2a, 0xd1, 0xa2, 0x31,
];

/// `CTR_DRBG` with AES-256: instantiated from bytes `10..3f`, reseeded
/// with `40..6f`, then 32 bytes.
const CTR_AES256: [u8; 32] = [
    0xdc, 0x52, 0x1a, 0x69, 0xbd, 0xc2, 0xb1, 0x14, 0x81, 0xc7, 0x87, 0x35, 0xe0, 0xaa, 0xac, 0xce,
    0x98, 0x66, 0x2b, 0x25, 0x17, 0xeb, 0x17, 0x81, 0x26, 0xd1, 0x61, 0x5e, 0x5d, 0x43, 0xcf, 0xb2,
];

pub(super) fn run() -> Result<(), Unspecified> {
    if PASSED.load(Ordering::Acquire) {
        return Ok(());
    }
    verdict(&answers())?;
    PASSED.store(true, Ordering::Release);
    Ok(())
}

/// Both mechanisms' outputs, `HMAC_DRBG` first.
fn answers() -> [[u8; 32]; 2] {
    let mut out = [[0; 32]; 2];

    let mut hmac = HmacDrbg::instantiate(&digest::SHA512, &[&pattern::<0x60>(0x00)]);
    hmac.reseed(&pattern::<0x40>(0x80), &pattern::<0x10>(0xc0));
    hmac.generate(&mut out[0], &[]);

    let mut ctr = CtrDrbg::instantiate(&pattern::<SEED_LEN>(0x10));
    ctr.reseed(&pattern::<SEED_LEN>(0x40));
    ctr.generate(&mut out[1], None);
    out
}

fn verdict(answers: &[[u8; 32]; 2]) -> Result<(), Unspecified> {
    if *answers != [HMAC_SHA512, CTR_AES256] {
        return Err(Unspecified);
    }
    Ok(())
}

/// `start, start + 1, ...`, wrapping.
fn pattern<const N: usize>(start: u8) -> [u8; N] {
    let mut out = [0; N];
    let mut byte = start;
    for o in &mut out {
        *o = byte;
        byte = byte.wrapping_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn passes() {
        super::run().unwrap();
        assert!(super::PASSED.load(super::Ordering::Relaxed));
    }

    #[test]
    fn a_wrong_answer_fails() {
        let mut answers = super::answers();
        let bit = rand::random_range(0..2 * 32 * 8);
        answers.as_flattened_mut()[bit >> 3] ^= 1 << (bit & 7);
        assert!(super::verdict(&answers).is_err());
    }
}
