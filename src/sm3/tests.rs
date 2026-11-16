use super::*;
use crate::test_vectors::hex;
use ::sm3::Digest;
use std::vec::Vec;

fn sm3_with(tier: Sm3Tier, msg: &[u8]) -> [u8; 32] {
    let mut h = Sm3::new();
    let (blocks, rest) = msg.as_chunks::<64>();
    compress_with(tier, &mut h.state, blocks);
    h.total = u64::try_from(blocks.len() * 64).unwrap();
    h.update(rest);
    h.finish()
}

/// GB/T 32905-2016 Appendix A.
#[test]
fn standard_examples() {
    for tier in Sm3Tier::available() {
        assert_eq!(
            sm3_with(tier, b"abc").to_vec(),
            hex("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
        );
        assert_eq!(
            sm3_with(tier, "abcd".repeat(16).as_bytes()).to_vec(),
            hex("debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")
        );
    }
}

/// Every tier against RustCrypto's `sm3`, over random lengths, the input
/// split at a random point.
#[test]
fn matches_rustcrypto() {
    for _ in 0..200 {
        let msg: Vec<u8> = (0..rand::random_range(0..1000))
            .map(|_| rand::random())
            .collect();
        let want = ::sm3::Sm3::digest(&msg);
        for tier in Sm3Tier::available() {
            assert_eq!(sm3_with(tier, &msg), want.as_slice());
        }
        let split = rand::random_range(0..=msg.len());
        let mut h = Sm3::new();
        h.update(&msg[..split]);
        h.update(&msg[split..]);
        assert_eq!(h.finish(), want.as_slice());
    }
}
