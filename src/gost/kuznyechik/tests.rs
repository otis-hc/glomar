use super::*;
use crate::gost::pi::VALUES;
use crate::test_vectors::hex;

/// RFC 7801 §4.5 as written, with §4.3's `L`.
fn reference(keys: &RoundKeys, block: &Block) -> Block {
    let mut x = *block;
    for (round, key) in keys.iter().enumerate() {
        x.iter_mut().zip(key).for_each(|(x, k)| *x ^= k);
        if round < 9 {
            let s = x.map(|b| VALUES[usize::from(b)]);
            x = linear(u128::from_be_bytes(s)).to_be_bytes();
        }
    }
    x
}

/// RFC 7801 §5.4 and §5.5, and GOST R 34.13-2015 §A.1's ECB blocks.
#[test]
fn rfc7801_examples() {
    let key = hex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    let plaintext = [
        "1122334455667700ffeeddccbbaa9988",
        "00112233445566778899aabbcceeff0a",
        "112233445566778899aabbcceeff0a00",
        "2233445566778899aabbcceeff0a0011",
    ];
    let ciphertext = [
        "7f679d90bebc24305a468d42b9d4edcd",
        "b429912c6e0032f9285452d76718d08b",
        "f0ca33549d247ceef3f5a5313bd4b157",
        "d0b09ccde830b9eb3a02c4c5aa8ada98",
    ];
    let blocks = |hexes: [&str; 4]| hexes.map(|h| -> Block { hex(h).try_into().unwrap() });
    for tier in KuznyechikTier::available() {
        let cipher = Kuznyechik::with_tier(tier, key.as_slice().try_into().unwrap());
        assert_eq!(
            cipher.encrypt[9].as_slice(),
            hex("72e9dd7416bcf45b755dbaa88e4a4043")
        );
        let mut data = blocks(plaintext);
        cipher.crypt(tier, Direction::Encrypt, &mut data);
        assert_eq!(data, blocks(ciphertext), "{:?}", tier.backend());
    }
}

/// Lengths around every batch size.
#[test]
fn every_tier_matches_the_standard() {
    for tier in KuznyechikTier::available() {
        let cipher = Kuznyechik::with_tier(tier, &rand::random());
        assert_eq!(
            cipher.encrypt,
            Kuznyechik::with_tier(
                KuznyechikTier::SoftKuznyechik(crate::platform::cpu::SoftKuznyechik),
                &[cipher.encrypt[0], cipher.encrypt[1]]
                    .concat()
                    .try_into()
                    .unwrap()
            )
            .encrypt
        );
        for len in [1, 3, 5, 7, 8, 16, 21, 32, 33, 70] {
            let plaintext: std::vec::Vec<Block> = (0..len).map(|_| rand::random()).collect();
            let mut data = plaintext.clone();
            cipher.crypt(tier, Direction::Encrypt, &mut data);
            for (got, block) in data.iter().zip(&plaintext) {
                assert_eq!(
                    *got,
                    reference(&cipher.encrypt, block),
                    "{:?}",
                    tier.backend()
                );
            }
            cipher.crypt(tier, Direction::Decrypt, &mut data);
            assert_eq!(data, plaintext, "{:?}", tier.backend());
        }
    }
}
