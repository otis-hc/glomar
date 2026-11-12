//! Differential: every HMAC agrees with RustCrypto's `hmac` over its `sha1`,
//! `sha2`, `sha3`, `md-5` and `ripemd`, for keys and messages of any length
//! fed in two pieces, and `verify` accepts that tag and no tag with a bit
//! flipped.

#![no_main]

use ::hmac::{Mac as _, SimpleHmac, digest::KeyInit as _};
use glomar::hmac::{self as ours, Algorithm};
use libfuzzer_sys::fuzz_target;

fn theirs<D>(key: &[u8], msg: &[u8]) -> Vec<u8>
where
    D: ::hmac::digest::Digest + ::hmac::digest::common::BlockSizeUser,
{
    let mut mac = SimpleHmac::<D>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

const ALGORITHMS: [(Algorithm, fn(&[u8], &[u8]) -> Vec<u8>); 11] = [
    (ours::HMAC_MD5_FOR_LEGACY_USE_ONLY, theirs::<md5::Md5>),
    (ours::HMAC_RIPEMD160, theirs::<ripemd::Ripemd160>),
    (ours::HMAC_SHA1_FOR_LEGACY_USE_ONLY, theirs::<sha1::Sha1>),
    (ours::HMAC_SHA224, theirs::<sha2::Sha224>),
    (ours::HMAC_SHA256, theirs::<sha2::Sha256>),
    (ours::HMAC_SHA384, theirs::<sha2::Sha384>),
    (ours::HMAC_SHA512, theirs::<sha2::Sha512>),
    (ours::HMAC_SHA3_224, theirs::<sha3::Sha3_224>),
    (ours::HMAC_SHA3_256, theirs::<sha3::Sha3_256>),
    (ours::HMAC_SHA3_384, theirs::<sha3::Sha3_384>),
    (ours::HMAC_SHA3_512, theirs::<sha3::Sha3_512>),
];

fuzz_target!(|input: (u8, Vec<u8>, Vec<u8>, usize, u16)| {
    let (choice, raw_key, msg, cut, flip) = input;
    let (algorithm, oracle) = ALGORITHMS[usize::from(choice) % ALGORITHMS.len()];
    let cut = cut % (msg.len() + 1);

    let key = ours::Key::new(algorithm, &raw_key);
    let mut ctx = ours::Context::with_key(&key);
    ctx.update(&msg[..cut]);
    ctx.update(&msg[cut..]);
    let tag = ctx.sign();
    assert_eq!(tag.as_ref(), oracle(&raw_key, &msg));

    assert!(ours::verify(&key, &msg, tag.as_ref()).is_ok());
    let mut bent = tag.as_ref().to_vec();
    let bit = usize::from(flip) % (8 * bent.len());
    bent[bit / 8] ^= 1 << (bit % 8);
    assert!(ours::verify(&key, &msg, &bent).is_err());
    assert!(ours::verify(&key, &msg, &tag.as_ref()[1..]).is_err());
});
