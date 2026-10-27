use super::*;
use crate::test_vectors::hex_array;
use std::vec::Vec;

pub(crate) fn tiers() -> Vec<ClmulTier> {
    let mut tiers = Vec::new();
    tiers.extend(cpu::SoftClmul::get().map(ClmulTier::SoftClmul));
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        tiers.extend(cpu::Clmul::get().map(ClmulTier::Clmul));
        tiers.extend(cpu::Vpclmul256::get().map(ClmulTier::Vpclmul256));
        tiers.extend(cpu::Vpclmul512::get().map(ClmulTier::Vpclmul512));
    }
    #[cfg(target_arch = "aarch64")]
    tiers.extend(cpu::Pmull::get().map(ClmulTier::Pmull));
    tiers
}

/// RFC 8452, Appendix A.
#[test]
fn rfc8452_example() {
    let h = hex_array("25629347589242761d31f826ba4b757b");
    let x = [
        hex_array("4f4f95668c83dfb6401762bb2d01a262"),
        hex_array("d1a24ddd2721d006bbe45f20d3c9f362"),
    ];
    for tier in tiers() {
        let key = HashKey::new(u128::from_le_bytes(h), Order::Polyval, tier, usize::MAX);
        let mut hash = key.start();
        hash.update(&x);
        assert_eq!(hash.finish(), hex_array("f7a3b47b846119fae5b7866cf5e5b77e"));
    }
}

/// Every tier agrees with the software one, fed in two random pieces, under
/// a random length hint (which may undercount).
#[test]
fn tiers_agree() {
    for order in [Order::Polyval, Order::Ghash] {
        let h: u128 = rand::random();
        // Under Miri, every group width (32, 16, 8) and a tail.
        let len = if cfg!(miri) {
            59
        } else {
            rand::random_range(0..120)
        };
        let blocks: Vec<Block> = (0..len).map(|_| rand::random()).collect();
        let cut = rand::random_range(0..=len);
        let mut expected = 0;
        for block in &blocks {
            expected = soft::dot(expected ^ element(block, order), h);
        }
        for tier in tiers() {
            let key = HashKey::new(h, order, tier, rand::random_range(0..160));
            let mut hash = key.start();
            hash.update(&blocks[..cut]);
            hash.update(&blocks[cut..]);
            assert_eq!(hash.acc, expected);
        }
    }
}
