//! Differential: every HKDF agrees with RustCrypto's `hkdf` over its `sha1`,
//! `sha2` and `sha3`, for any salt, secret, multi-part info and output
//! length; lengths over `255 * HashLen` are refused by both.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tachyon_crypto::hkdf::{self as ours, Algorithm};

fn theirs<D>(salt: &[u8], ikm: &[u8], info: &[&[u8]], okm: &mut [u8]) -> bool
where
    D: ::hmac::digest::Digest + ::hmac::digest::common::BlockSizeUser + Clone,
{
    ::hkdf::SimpleHkdf::<D>::new(Some(salt), ikm)
        .expand_multi_info(info, okm)
        .is_ok()
}

type Oracle = fn(&[u8], &[u8], &[&[u8]], &mut [u8]) -> bool;

const ALGORITHMS: [(Algorithm, Oracle); 8] = [
    (ours::HKDF_SHA1_FOR_LEGACY_USE_ONLY, theirs::<sha1::Sha1>),
    (ours::HKDF_SHA256, theirs::<sha2::Sha256>),
    (ours::HKDF_SHA384, theirs::<sha2::Sha384>),
    (ours::HKDF_SHA512, theirs::<sha2::Sha512>),
    (ours::HKDF_SHA3_224, theirs::<sha3::Sha3_224>),
    (ours::HKDF_SHA3_256, theirs::<sha3::Sha3_256>),
    (ours::HKDF_SHA3_384, theirs::<sha3::Sha3_384>),
    (ours::HKDF_SHA3_512, theirs::<sha3::Sha3_512>),
];

struct Len(usize);

impl ours::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fuzz_target!(|input: (u8, Vec<u8>, Vec<u8>, Vec<Vec<u8>>, u16)| {
    let (choice, salt, ikm, info, len) = input;
    let (algorithm, oracle) = ALGORITHMS[usize::from(choice) % ALGORITHMS.len()];
    let info: Vec<&[u8]> = info.iter().map(Vec::as_slice).collect();
    let len = usize::from(len);

    let (mut a, mut b) = (vec![0; len], vec![0; len]);
    let prk = ours::Salt::new(algorithm, &salt).extract(&ikm);
    let ok = prk
        .expand(&info, Len(len))
        .is_ok_and(|okm| okm.fill(&mut a).is_ok());
    assert_eq!(ok, oracle(&salt, &ikm, &info, &mut b));
    assert_eq!(a, b);
});
