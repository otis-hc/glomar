use super::*;
use std::vec::Vec;

/// Every tier this build and CPU can run.
pub(crate) fn tiers() -> Vec<AesTier> {
    let mut tiers = Vec::new();
    tiers.extend(cpu::SoftAes::get().map(AesTier::SoftAes));
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        tiers.extend(cpu::AesNi::get().map(AesTier::AesNi));
        tiers.extend(cpu::Vaes256::get().map(AesTier::Vaes256));
        tiers.extend(cpu::Vaes512::get().map(AesTier::Vaes512));
    }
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
