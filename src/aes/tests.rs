use super::*;
use std::vec::Vec;

/// Every tier agrees with `RustCrypto`'s `aes` on random keys and on runs of
/// blocks long enough to reach every bulk and tail path.
#[test]
fn tiers_match_rustcrypto() {
    use ::aes::cipher::{BlockCipherEncrypt, KeyInit};

    for key_len in [16, 24, 32] {
        let key: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let len = rand::random_range(0..80);
        let blocks: Vec<Block> = (0..len).map(|_| rand::random()).collect();
        let mut expected: Vec<::aes::Block> = blocks.iter().map(|&b| b.into()).collect();
        match key_len {
            16 => ::aes::Aes128::new_from_slice(&key)
                .unwrap()
                .encrypt_blocks(&mut expected),
            24 => ::aes::Aes192::new_from_slice(&key)
                .unwrap()
                .encrypt_blocks(&mut expected),
            _ => ::aes::Aes256::new_from_slice(&key)
                .unwrap()
                .encrypt_blocks(&mut expected),
        }
        let expected: Vec<Block> = expected.into_iter().map(Into::into).collect();
        for tier in AesTier::available() {
            let aes = Aes::with_tier(&key, rounds(key_len).unwrap(), tier);
            let mut ours = blocks.clone();
            aes.encrypt_blocks(&mut ours);
            assert_eq!(ours, expected, "AES-{} encrypt", key_len * 8);
            aes.decrypt_blocks(&mut ours);
            assert_eq!(ours, blocks, "AES-{} decrypt", key_len * 8);
        }
    }
}

/// Every tier's `ctr` (each counter kind, from values that carry or wrap),
/// `xex` both ways, and `gctr_ghash` both ways under every GHASH tier, agree
/// with the portable loops, on lengths that reach the kernels' groups,
/// single registers and the portable tail. The portable `ctr` takes its
/// first block alone, through its single-block path.
#[test]
fn fused_kernels_match_portable() {
    use crate::block::{
        BlockCipher, Counter, Direction, portable_ctr, portable_gctr_ghash, portable_xex,
    };
    use crate::modes::sp800_38a::cbc_decrypt_blocks;
    use crate::polyval::HashKey;

    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for key_len in [16, 24, 32] {
        let key = random(key_len);
        let blocks = rand::random_range(0..80);
        let data = random(16 * blocks + rand::random_range(0..16));
        let h: Block = rand::random();
        for tier in AesTier::available() {
            let aes = Aes::with_tier(&key, rounds(key_len).unwrap(), tier);

            let mut start: Block = rand::random();
            start[8..].fill(0xff);
            let wrap = u32::MAX - rand::random_range(0..40);
            start[..4].copy_from_slice(&wrap.to_le_bytes());
            start[12..].copy_from_slice(&wrap.to_be_bytes());
            for kind in [Counter::Be128, Counter::Be32, Counter::Le32] {
                let (mut ours, mut theirs) = (data.clone(), data.clone());
                let (mut c1, mut c2) = (start, start);
                aes.ctr(&mut c1, kind, &mut ours);
                let (first, rest) = theirs.split_at_mut(data.len().min(16));
                portable_ctr(&aes, &mut c2, kind, first);
                portable_ctr(&aes, &mut c2, kind, rest);
                assert_eq!((ours, c1), (theirs, c2), "ctr AES-{}", key_len * 8);
            }

            let tweak: u128 = rand::random();
            let whole: Vec<Block> = data.as_chunks::<16>().0.to_vec();
            for direction in [Direction::Encrypt, Direction::Decrypt] {
                let (mut ours, mut theirs) = (whole.clone(), whole.clone());
                let t1 = aes.xex(direction, tweak, &mut ours);
                let t2 = portable_xex(&aes, direction, tweak, &mut theirs);
                assert_eq!((ours, t1), (theirs, t2), "xex AES-{}", key_len * 8);
            }

            let iv: Block = rand::random();
            let (mut ours, mut theirs) = (whole.clone(), whole);
            BlockCipher::cbc_decrypt(&aes, iv, &mut ours);
            cbc_decrypt_blocks(&aes, iv, &mut theirs);
            assert_eq!(ours, theirs, "cbc AES-{}", key_len * 8);

            for clmul in cpu::ClmulTier::available() {
                let ghash = HashKey::ghash_with(&h, clmul);
                for direction in [Direction::Encrypt, Direction::Decrypt] {
                    let (mut ours, mut theirs) = (data.clone(), data.clone());
                    let (mut c1, mut c2) = (start, start);
                    let (mut h1, mut h2) = (ghash.start(), ghash.start());
                    aes.gctr_ghash(&mut c1, &mut ours, &mut h1, direction);
                    portable_gctr_ghash(&aes, &mut c2, &mut theirs, &mut h2, direction);
                    assert_eq!(
                        (ours, c1, h1.finish()),
                        (theirs, c2, h2.finish()),
                        "gcm AES-{}",
                        key_len * 8
                    );
                }
            }
        }
    }
}
