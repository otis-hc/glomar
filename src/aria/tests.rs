use super::*;
use crate::block::affine::mul;
use crate::test_vectors::hex;
use std::vec::Vec;

/// RFC 5794 §2.4.2's `SB2`.
#[rustfmt::skip]
const SB2: [u8; 256] = [
    0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
    0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
    0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
    0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
    0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
    0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
    0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
    0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
    0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
    0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
    0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
    0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
    0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
    0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
    0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
    0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
];

/// RFC 5794 §2.4.3: the inputs of each output byte of `A`.
const A_ROWS: [[usize; 7]; 16] = [
    [3, 4, 6, 8, 9, 13, 14],
    [2, 5, 7, 8, 9, 12, 15],
    [1, 4, 6, 10, 11, 12, 15],
    [0, 5, 7, 10, 11, 13, 14],
    [0, 2, 5, 8, 11, 14, 15],
    [1, 3, 4, 9, 10, 14, 15],
    [0, 2, 7, 9, 10, 12, 13],
    [1, 3, 6, 8, 11, 12, 13],
    [0, 1, 4, 7, 10, 13, 15],
    [0, 1, 5, 6, 11, 12, 14],
    [2, 3, 5, 6, 8, 13, 15],
    [2, 3, 4, 7, 9, 12, 14],
    [1, 2, 6, 7, 9, 11, 12],
    [0, 3, 6, 7, 8, 10, 13],
    [0, 3, 4, 5, 9, 11, 14],
    [1, 2, 4, 5, 8, 10, 15],
];

/// The inverse in AES's field, `x^254`, as GFNI's GF2P8AFFINEINVQB takes it.
fn aes_inverse(x: u8) -> u8 {
    let mul_gf = |mut a: u8, mut b: u8| {
        let mut out = 0;
        while b != 0 {
            if b & 1 == 1 {
                out ^= a;
            }
            a = (a << 1) ^ (0x1b * (a >> 7));
            b >>= 1;
        }
        out
    };
    (0..254).fold(1, |acc, _| mul_gf(acc, x))
}

/// FIPS 197's S-box from its definition.
fn aes_sbox(x: u8) -> u8 {
    let inv = aes_inverse(x);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn aes_table() -> [u8; 256] {
    let mut table = [0; 256];
    for (s, x) in table.iter_mut().zip(0..=255u8) {
        *s = aes_sbox(x);
    }
    table
}

fn inverse(table: &[u8; 256]) -> [u8; 256] {
    let mut out = [0; 256];
    for (x, &y) in (0..=255u8).zip(table.iter()) {
        out[usize::from(y)] = x;
    }
    out
}

/// RFC 5794 written out with lookup tables and the matrix of `A`.
pub(crate) fn reference(key: &[u8], block: Block, decrypt: bool) -> Block {
    let sb1: [u8; 256] = aes_table();
    let sboxes = [sb1, SB2, inverse(&sb1), inverse(&SB2)];
    let sl = |x: u128, odd: bool| {
        let bytes = x.to_be_bytes();
        let out: [u8; 16] = core::array::from_fn(|j| {
            let kind = (j & 3) ^ if odd { 0 } else { 2 };
            sboxes[kind][usize::from(bytes[j])]
        });
        u128::from_be_bytes(out)
    };
    let a = |x: u128| {
        let bytes = x.to_be_bytes();
        let out: [u8; 16] =
            core::array::from_fn(|i| A_ROWS[i].iter().fold(0, |acc, &j| acc ^ bytes[j]));
        u128::from_be_bytes(out)
    };
    let (rounds, ck) = match key.len() {
        16 => (12, [C[0], C[1], C[2]]),
        24 => (14, [C[1], C[2], C[0]]),
        _ => (16, [C[2], C[0], C[1]]),
    };
    let mut padded = [0u8; 32];
    padded[..key.len()].copy_from_slice(key);
    let kl = u128::from_be_bytes(padded[..16].try_into().unwrap());
    let kr = u128::from_be_bytes(padded[16..].try_into().unwrap());
    let w0 = kl;
    let w1 = a(sl(w0 ^ ck[0], true)) ^ kr;
    let w2 = a(sl(w1 ^ ck[1], false)) ^ w0;
    let w3 = a(sl(w2 ^ ck[2], true)) ^ w1;
    let ek = [
        w0 ^ w1.rotate_right(19),
        w1 ^ w2.rotate_right(19),
        w2 ^ w3.rotate_right(19),
        w0.rotate_right(19) ^ w3,
        w0 ^ w1.rotate_right(31),
        w1 ^ w2.rotate_right(31),
        w2 ^ w3.rotate_right(31),
        w0.rotate_right(31) ^ w3,
        w0 ^ w1.rotate_left(61),
        w1 ^ w2.rotate_left(61),
        w2 ^ w3.rotate_left(61),
        w0.rotate_left(61) ^ w3,
        w0 ^ w1.rotate_left(31),
        w1 ^ w2.rotate_left(31),
        w2 ^ w3.rotate_left(31),
        w0.rotate_left(31) ^ w3,
        w0 ^ w1.rotate_left(19),
    ];
    let keys: Vec<u128> = if decrypt {
        (0..=rounds)
            .map(|i| match i {
                0 => ek[rounds],
                i if i == rounds => ek[0],
                i => a(ek[rounds - i]),
            })
            .collect()
    } else {
        ek[..=rounds].to_vec()
    };
    let mut x = u128::from_be_bytes(block);
    for (key, odd) in keys[..rounds - 1]
        .iter()
        .zip([true, false].into_iter().cycle())
    {
        x = a(sl(x ^ key, odd));
    }
    x = sl(x ^ keys[rounds - 1], false) ^ keys[rounds];
    x.to_be_bytes()
}

/// RFC 5794 Appendix A: every tier, both ways, and A.1's round keys.
#[test]
fn rfc5794_vectors() {
    let plaintext: Block = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
    let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let round_keys: Vec<Block> = [
        "d415a75c794b85c5e0d2a0b3cb793bf6",
        "369c65e4b11777ab713a3e1e6601b8f4",
        "0368d4f13d14497b6529ad7ac809e7d0",
        "c644552b549a263fb8d0b50906229eec",
        "5f9c434951f2d2ef342787b1a781794c",
        "afea2c0ce71db6de42a47461f4323c54",
        "324286db44ba4db6c44ac306f2a84b2c",
        "7f9fa93574d842b9101a58063771eb7b",
        "aab9c57731fcd213ad5677458fcfe6d4",
        "2f4423bb06465abada5694a19eb88459",
        "9f8772808f5d580d810ef8ddac13abeb",
        "8684946a155be77ef810744847e35fad",
        "0f0aa16daee61bd7dfee5a599970fb35",
    ]
    .iter()
    .map(|k| hex(k).try_into().unwrap())
    .collect();
    for tier in AriaTier::available() {
        for (len, ciphertext) in [
            (16, "d718fbd6ab644c739da95f3be6451778"),
            (24, "26449c1805dbe7aa25a468ce263a9e79"),
            (32, "f92bd7c79fb72e2f2b8f80c1972d24fc"),
        ] {
            let aria = Aria::with_tier(tier, &key[..len]).unwrap();
            let ct = aria.encrypt_block(plaintext);
            assert_eq!(ct.to_vec(), hex(ciphertext), "{len}, {}", tier.backend());
            assert_eq!(aria.decrypt_block(ct), plaintext);
            if len == 16 {
                let want: Vec<Block> = match tier {
                    AriaTier::SoftAria(_) => round_keys.iter().map(|k| soft::lanes(*k)).collect(),
                    _ => round_keys.clone(),
                };
                assert_eq!(aria.encrypt[..13], want[..]);
            }
        }
    }
}

/// Every tier against [`reference`], with random keys of each size and
/// every batch length up to two of the widest batches plus a tail.
#[test]
fn matches_reference() {
    for (len, key_len) in (0..80).zip([16, 24, 32].into_iter().cycle()) {
        let key: Vec<u8> = (0..key_len).map(|_| rand::random()).collect();
        let blocks: Vec<Block> = (0..len).map(|_| rand::random()).collect();
        let want: Vec<Block> = blocks.iter().map(|b| reference(&key, *b, false)).collect();
        for tier in AriaTier::available() {
            let aria = Aria::with_tier(tier, &key).unwrap();
            let mut got = blocks.clone();
            aria.encrypt_blocks(&mut got);
            assert_eq!(got, want, "{len} blocks, {key_len}, {}", tier.backend());
            if let Some(first) = got.first() {
                assert_eq!(*first, reference(&key, blocks[0], false));
                assert_eq!(reference(&key, *first, true), blocks[0]);
            }
            aria.decrypt_blocks(&mut got);
            assert_eq!(got, blocks);
        }
    }
    assert!(Aria::new(&[0; 20]).is_none());
}

/// The S-boxes against RFC 5794's tables (`SB1` is AES's, `SB3` and `SB4`
/// the inverses), through the decompositions the tiers use, GFNI's included.
#[test]
fn sbox_decompositions() {
    let sb1: [u8; 256] = aes_table();
    let (sb3, sb4) = (inverse(&sb1), inverse(&SB2));
    assert_eq!((sb1[0x23], sb4[0xef]), (0x26, 0xd3));
    for x in 0..=255u8 {
        let i = usize::from(x);
        let g = |v: u8| mul(G, v) ^ G_C;
        assert_eq!(g(sb1[usize::from(g(x))]), sb3[i]);
        assert_eq!(mul(POST2, sb1[i]) ^ POST2_C, SB2[i]);
        assert_eq!(sb3[usize::from(mul(PRE4, x) ^ PRE4_C)], sb4[i]);
        assert_eq!(g(sb1[usize::from(mul(SOFT_PRE4, x) ^ SOFT_PRE4_C)]), sb4[i]);
        let affine = |(m, c): (Matrix, u8), v: u8| mul(m, v) ^ c;
        assert_eq!(affine(GFNI_SB1, aes_inverse(x)), sb1[i]);
        assert_eq!(affine(GFNI_SB2, aes_inverse(x)), SB2[i]);
        assert_eq!(aes_inverse(affine(GFNI_SB3, x)), sb3[i]);
        assert_eq!(aes_inverse(affine(GFNI_SB4, x)), sb4[i]);
    }
}

/// [`diffuse`] is RFC 5794's matrix, an involution.
#[test]
fn diffuse_matches_matrix() {
    let x: Block = rand::random();
    let want: Vec<u8> = A_ROWS
        .iter()
        .map(|row| row.iter().fold(0, |acc, &j| acc ^ x[j]))
        .collect();
    assert_eq!(diffuse_block(x).to_vec(), want);
    assert_eq!(diffuse_block(diffuse_block(x)), x);
}
