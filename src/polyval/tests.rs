use super::*;
use crate::test_vectors::hex_array;
use std::vec::Vec;

/// RFC 8452, Appendix A.
#[test]
fn rfc8452_example() {
    let h = hex_array("25629347589242761d31f826ba4b757b");
    let x = [
        hex_array("4f4f95668c83dfb6401762bb2d01a262"),
        hex_array("d1a24ddd2721d006bbe45f20d3c9f362"),
    ];
    for tier in ClmulTier::available() {
        let key = HashKey::new(u128::from_le_bytes(h), Order::Polyval, tier, usize::MAX);
        let mut hash = key.start();
        hash.update(&x);
        assert_eq!(hash.finish(), hex_array("f7a3b47b846119fae5b7866cf5e5b77e"));
    }
}

/// Every tier agrees with the software one, fed in two random pieces and a
/// zero-padded tail of each length, under a random length hint (which may
/// undercount).
#[test]
fn tiers_agree() {
    for order in [Order::Polyval, Order::Ghash] {
        let h: u128 = rand::random();
        let len = rand::random_range(0..120);
        let blocks: Vec<Block> = (0..len).map(|_| rand::random()).collect();
        let cut = rand::random_range(0..=len);
        let mut acc = 0;
        for block in &blocks {
            acc = soft::dot(acc ^ element(block, order), h);
        }
        for n in 0..BLOCK_LEN {
            let mut last: Block = rand::random();
            last[n..].fill(0);
            let expected = match n {
                0 => acc,
                _ => soft::dot(acc ^ element(&last, order), h),
            };
            for tier in ClmulTier::available() {
                let key = HashKey::new(h, order, tier, rand::random_range(0..160));
                let mut hash = key.start();
                hash.update(&blocks[..cut]);
                hash.update(&blocks[cut..]);
                hash.update_padded(&last[..n]);
                assert_eq!(hash.acc, expected, "tail of {n}");
            }
        }
    }
}
