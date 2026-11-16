use super::*;
use crate::test_vectors::hex;
use ::sm4::cipher::{Array, BlockCipherEncrypt, KeyInit};
use std::vec::Vec;

fn block(s: &str) -> Block {
    hex(s).try_into().unwrap()
}

/// GB/T 32907-2016 Appendix A, example 1, and its first and last round
/// keys.
#[test]
fn standard_example() {
    let key = block("0123456789abcdeffedcba9876543210");
    for tier in Sm4Tier::available() {
        let sm4 = Sm4::with_tier(tier, &key);
        assert_eq!(
            (sm4.encrypt[0], sm4.encrypt[31]),
            (0xf121_86f9, 0x9124_a012)
        );
        let ct = sm4.encrypt_block(key);
        assert_eq!(ct, block("681edf34d206965e86b3e94f536e4246"));
        assert_eq!(sm4.decrypt_block(ct), key);
    }
}

/// Every tier against RustCrypto's `sm4`, with random keys and every batch
/// length up to two of the widest batches, so each tail runs.
#[test]
fn matches_rustcrypto() {
    for len in 0..72 {
        let key: Block = rand::random();
        let blocks: Vec<Block> = (0..len).map(|_| rand::random()).collect();
        let oracle = ::sm4::Sm4::new(&Array::from(key));
        let want: Vec<Block> = blocks
            .iter()
            .map(|b| {
                let mut b = Array::from(*b);
                oracle.encrypt_block(&mut b);
                b.into()
            })
            .collect();
        for tier in Sm4Tier::available() {
            let sm4 = Sm4::with_tier(tier, &key);
            let mut got = blocks.clone();
            sm4.encrypt_blocks(&mut got);
            assert_eq!(got, want, "{} blocks, {}", len, tier.backend());
            sm4.decrypt_blocks(&mut got);
            assert_eq!(got, blocks);
        }
    }
}

/// The S-box from its definition (Liu, Ji, Hu and Sun, "Structure of the
/// SM4 S-box"): `A · I(A · x ^ 0xd3) ^ 0xd3`, `I` inversion modulo
/// `x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1` and `A` circulant; and the
/// decompositions through AES's inversion and S-box that the tiers use.
#[test]
fn sbox_decompositions() {
    const A: Matrix = [0xa7, 0x4f, 0x9e, 0x3d, 0x7a, 0xf4, 0xe9, 0xd3];
    fn gf_mul(mut a: u8, mut b: u8, poly: u8) -> u8 {
        let mut out = 0;
        while b != 0 {
            if b & 1 == 1 {
                out ^= a;
            }
            let carry = a >> 7;
            a = (a << 1) ^ (poly * carry);
            b >>= 1;
        }
        out
    }
    // `x^254`, which is 0 for 0.
    let inv = |x: u8, poly: u8| (0..254).fold(1, |acc, _| gf_mul(acc, x, poly));
    // FIPS 197 §5.1.1's affine map.
    let aes_sbox = |x: u8| {
        let b = inv(x, 0x1b);
        b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
    };
    for x in 0..=255u8 {
        let s = mul(A, inv(mul(A, x) ^ 0xd3, 0xf5)) ^ 0xd3;
        let pre = mul(PRE, x) ^ PRE_C;
        assert_eq!(mul(POST_INV, inv(pre, 0x1b)) ^ POST_INV_C, s);
        assert_eq!(mul(POST_AES, aes_sbox(pre)) ^ POST_AES_C, s);
    }
    // The standard's first S-box row (§6.2).
    let row: Vec<u8> = (0..16)
        .map(|x| mul(A, inv(mul(A, x) ^ 0xd3, 0xf5)) ^ 0xd3)
        .collect();
    assert_eq!(row, hex("d690e9fecce13db716b614c228fb2c05"));
}
