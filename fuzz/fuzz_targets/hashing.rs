//! Differential: every SHA-2, SHA-3, BLAKE2, MD5 and RIPEMD-160 digest, and
//! SHAKE output, must equal RustCrypto's (`sha2`, `sha3`, `blake2`, `md-5`,
//! `ripemd`, `shake`) on arbitrary messages, fed in two pieces split at an
//! arbitrary point; SHAKE output is also read in two arbitrary pieces.

#![no_main]

use glomar::digest::{self, Algorithm, XofAlgorithm, XofContext};
use libfuzzer_sys::fuzz_target;
use sha2::Digest as _;
use shake::digest::{ExtendableOutput, Update, XofReader as _};

fn ours(algorithm: &'static Algorithm, msg: &[u8], cut: usize) -> Vec<u8> {
    let mut ctx = digest::Context::new(algorithm);
    ctx.update(&msg[..cut]);
    ctx.update(&msg[cut..]);
    ctx.finish().as_ref().to_vec()
}

fn ours_xof(
    algorithm: &'static XofAlgorithm,
    msg: &[u8],
    cut: usize,
    out: &mut [u8],
    split: usize,
) {
    let mut xof = XofContext::new(algorithm);
    xof.update(&msg[..cut]);
    xof.update(&msg[cut..]);
    let mut reader = xof.finish();
    let (first, second) = out.split_at_mut(split);
    reader.squeeze(first);
    reader.squeeze(second);
}

fn theirs_xof(mut hasher: impl Update + ExtendableOutput, msg: &[u8], out: &mut [u8]) {
    hasher.update(msg);
    hasher.finalize_xof().read(out);
}

fuzz_target!(|input: (Vec<u8>, u16, u16, u16)| {
    let (msg, cut, out_len, split) = input;
    let cut = usize::from(cut) % (msg.len() + 1);

    let digests: [(&'static Algorithm, Vec<u8>); 15] = [
        (
            &digest::MD5_FOR_LEGACY_USE_ONLY,
            md5::Md5::digest(&msg).to_vec(),
        ),
        (&digest::RIPEMD160, ripemd::Ripemd160::digest(&msg).to_vec()),
        (&digest::SHA224, sha2::Sha224::digest(&msg).to_vec()),
        (&digest::SHA256, sha2::Sha256::digest(&msg).to_vec()),
        (&digest::SHA384, sha2::Sha384::digest(&msg).to_vec()),
        (&digest::SHA512, sha2::Sha512::digest(&msg).to_vec()),
        (&digest::SHA512_224, sha2::Sha512_224::digest(&msg).to_vec()),
        (&digest::SHA512_256, sha2::Sha512_256::digest(&msg).to_vec()),
        (&digest::SHA3_224, sha3::Sha3_224::digest(&msg).to_vec()),
        (&digest::SHA3_256, sha3::Sha3_256::digest(&msg).to_vec()),
        (&digest::SHA3_384, sha3::Sha3_384::digest(&msg).to_vec()),
        (&digest::SHA3_512, sha3::Sha3_512::digest(&msg).to_vec()),
        (
            &digest::BLAKE2B_256,
            blake2::Blake2b256::digest(&msg).to_vec(),
        ),
        (
            &digest::BLAKE2B_512,
            blake2::Blake2b512::digest(&msg).to_vec(),
        ),
        (
            &digest::BLAKE2S_256,
            blake2::Blake2s256::digest(&msg).to_vec(),
        ),
    ];
    for (algorithm, expected) in digests {
        assert_eq!(ours(algorithm, &msg, cut), expected, "{algorithm:?}");
    }

    let out_len = usize::from(out_len) % 1024;
    let split = usize::from(split) % (out_len + 1);
    let (mut a, mut b) = (vec![0; out_len], vec![0; out_len]);
    ours_xof(&digest::SHAKE128, &msg, cut, &mut a, split);
    theirs_xof(shake::Shake128::default(), &msg, &mut b);
    assert_eq!(a, b, "SHAKE128");
    ours_xof(&digest::SHAKE256, &msg, cut, &mut a, split);
    theirs_xof(shake::Shake256::default(), &msg, &mut b);
    assert_eq!(a, b, "SHAKE256");
});
