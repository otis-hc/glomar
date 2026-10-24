//! Differential: X25519 must agree with x25519-dalek on arbitrary scalars and
//! u-coordinates, including non-canonical ones.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tachyon_crypto::fuzzing;

fuzz_target!(|input: ([u8; 32], [u8; 32])| {
    let (scalar, u) = input;
    assert_eq!(
        fuzzing::x25519(&scalar, &u),
        x25519_dalek::x25519(scalar, u)
    );
    assert_eq!(
        fuzzing::x25519_base(&scalar),
        x25519_dalek::x25519(scalar, x25519_dalek::X25519_BASEPOINT_BYTES)
    );
});
