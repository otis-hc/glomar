use super::*;
use crate::test_vectors::hex;

/// `g[k]` as RFC 8891 §4.2 writes it.
fn reference_g(k: u32, a: u32) -> u32 {
    let sum = a.wrapping_add(k);
    let t = SBOXES.iter().enumerate().fold(0, |out, (i, sbox)| {
        let nibble = usize::try_from(sum >> (4 * i) & 15).unwrap();
        out | u32::from(sbox[nibble]) << (4 * i)
    });
    t.rotate_left(11)
}

fn reference(keys: &RoundKeys, block: Block) -> Block {
    let (mut high, mut low) = crate::block::halves64(block);
    for i in 0..32 {
        let key = keys[if i < 24 { i & 7 } else { 31 - i }];
        (high, low) = (low, high ^ reference_g(key, low));
    }
    crate::block::join64(low, high)
}

/// RFC 8891 §A.2 to §A.4, and GOST R 34.13-2015 §A.2's ECB blocks.
#[test]
fn rfc8891_examples() {
    assert_eq!(reference_g(0x8765_4321, 0xfedc_ba98), 0xfdcb_c20c);
    let key = hex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let cipher = Magma::new(&key).unwrap();
    let block = |h: &str| -> Block { hex(h).try_into().unwrap() };
    for tier in MagmaTier::available() {
        let mut data = [
            "fedcba9876543210",
            "92def06b3c130a59",
            "db54c704f8189d20",
            "4a98fb2e67a8024c",
            "8912409b17b57e41",
        ]
        .map(block);
        cipher.crypt(tier, Direction::Encrypt, &mut data);
        let expected = [
            "4ee901e5c2d8ca3d",
            "2b073f0494f372a0",
            "de70e715d3556e48",
            "11d8d9e9eacfbc1e",
            "7c68260996c67efb",
        ];
        assert_eq!(data, expected.map(block), "{:?}", tier.backend());
    }
}

/// Lengths around every batch size, and carries through whole words.
#[test]
fn every_tier_matches_the_standard() {
    for tier in MagmaTier::available() {
        let mut keys: RoundKeys = rand::random();
        (keys[0], keys[1], keys[2], keys[3]) = (0, 1, u32::MAX, 0x00ff_ff01);
        let cipher = Magma(keys);
        for len in [1, 7, 8, 16, 21, 32, 47, 67, 131] {
            let mut plaintext: std::vec::Vec<Block> = (0..len).map(|_| rand::random()).collect();
            plaintext[0] = [0xff; 8];
            let mut data = plaintext.clone();
            cipher.crypt(tier, Direction::Encrypt, &mut data);
            for (got, block) in data.iter().zip(&plaintext) {
                assert_eq!(*got, reference(&keys, *block), "{:?}", tier.backend());
            }
            cipher.crypt(tier, Direction::Decrypt, &mut data);
            assert_eq!(data, plaintext, "{:?}", tier.backend());
        }
    }
}
