use super::*;
use std::vec::Vec;

/// Every tier this build and CPU can run.
pub(crate) fn tiers() -> Vec<AesTier> {
    let mut tiers = Vec::new();
    tiers.extend(cpu::SoftAes::get().map(AesTier::SoftAes));
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        tiers.extend(cpu::AesNi::get().map(AesTier::AesNi));
        tiers.extend(cpu::AesNiAvx::get().map(AesTier::AesNiAvx));
        tiers.extend(cpu::Vaes256::get().map(AesTier::Vaes256));
        tiers.extend(cpu::Vaes512::get().map(AesTier::Vaes512));
    }
    #[cfg(target_arch = "aarch64")]
    tiers.extend(cpu::ArmAes::get().map(AesTier::ArmAes));
    tiers
}

/// Every tier agrees with `RustCrypto`'s `aes` on random keys and on runs of
/// blocks long enough to reach every bulk and tail path. Under Miri, 39
/// blocks: VAES-512's 32-block bulk, a 4-block group and a tail; VAES-256's
/// 16-block bulk, pairs and a single; AES-NI's 8-wide bulk and a tail.
#[test]
fn tiers_match_rustcrypto() {
    use ::aes::cipher::{BlockCipherEncrypt, KeyInit};

    for key_len in [16, 24, 32] {
        let key: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let len = if cfg!(miri) {
            39
        } else {
            rand::random_range(0..80)
        };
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
        for tier in tiers() {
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
/// single registers and the portable tail.
#[test]
fn fused_kernels_match_portable() {
    use crate::block::{Counter, Direction, portable_ctr, portable_gctr_ghash, portable_xex};
    use crate::polyval::HashKey;

    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for key_len in [16, 32] {
        let key = random(key_len);
        let blocks = if cfg!(miri) {
            37
        } else {
            rand::random_range(0..80)
        };
        let data = random(16 * blocks + rand::random_range(0..16));
        let h: Block = rand::random();
        for tier in tiers() {
            let aes = Aes::with_tier(&key, rounds(key_len).unwrap(), tier);

            let mut start: Block = rand::random();
            start[8..].fill(0xff);
            start[..4].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
            start[12..].copy_from_slice(&0xffff_fff0u32.to_be_bytes());
            for kind in [Counter::Be128, Counter::Be32, Counter::Le32] {
                let (mut ours, mut theirs) = (data.clone(), data.clone());
                let (mut c1, mut c2) = (start, start);
                aes.ctr(&mut c1, kind, &mut ours);
                portable_ctr(&aes, &mut c2, kind, &mut theirs);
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

            for clmul in crate::polyval::tests::tiers() {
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
