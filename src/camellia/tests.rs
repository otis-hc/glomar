use super::*;
use crate::test_vectors::{hex, text};

/// RFC 3713 §2.4.4's `SBOX1`.
#[rustfmt::skip]
const SBOX1: [u8; 256] = [
    112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
    35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
    134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
    166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
    139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
    223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
    20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
    254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
    170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
    16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
    135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
    82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
    233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
    120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
    114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
    64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
];

/// The computed `s1` is RFC 3713's table, and the other three follow it
/// as §2.4.4 defines them.
#[test]
fn s_boxes_match_rfc3713() {
    for x in 0..=255u8 {
        let lanes = u64::from_be_bytes([x; 8]);
        let [t1, t2, t3, t4, t5, t6, t7, t8] = s_boxes(lanes).to_be_bytes();
        let s1 = SBOX1[usize::from(x)];
        let s4 = SBOX1[usize::from(x.rotate_left(1))];
        assert_eq!([t1, t8], [s1; 2]);
        assert_eq!([t2, t5], [s1.rotate_left(1); 2]);
        assert_eq!([t3, t6], [s1.rotate_right(1); 2]);
        assert_eq!([t4, t7], [s4; 2]);
    }
}

/// RFC 3713 Appendix A, both ways.
#[test]
fn rfc3713_vectors() {
    let plaintext = hex("0123456789abcdeffedcba9876543210");
    for (key, ciphertext) in [
        (
            "0123456789abcdeffedcba9876543210",
            "67673138549669730857065648eabe43",
        ),
        (
            "0123456789abcdeffedcba98765432100011223344556677",
            "b4993401b3e996f84ee5cee7d79b09b9",
        ),
        (
            "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
            "9acc237dff16d76c20ef7c919e3a7509",
        ),
    ] {
        let camellia = Camellia::new(&hex(key)).unwrap();
        let block: Block = plaintext.clone().try_into().unwrap();
        let encrypted = camellia.encrypt_block(block);
        assert_eq!(encrypted.to_vec(), hex(ciphertext), "key {key}");
        assert_eq!(camellia.decrypt_block(encrypted), block);
    }
}

/// NTT's `t_camellia.txt`: 128 plaintexts under each of 30 keys, both
/// ways.
#[test]
fn ntt_known_answers() {
    let bytes = |rest: &str| hex(&rest.split_once(':').unwrap().1.replace(' ', ""));
    let (mut camellia, mut plaintext, mut checked) = (None, [0; 16], 0);
    for line in text("camellia/t_camellia.txt").lines() {
        if let Some(rest) = line.strip_prefix("K No.") {
            camellia = Camellia::new(&bytes(rest));
        } else if let Some(rest) = line.strip_prefix("P No.") {
            plaintext = bytes(rest).try_into().unwrap();
        } else if let Some(rest) = line.strip_prefix("C No.") {
            let camellia = camellia.as_ref().unwrap();
            let ciphertext = camellia.encrypt_block(plaintext);
            assert_eq!(ciphertext.to_vec(), bytes(rest), "{line}");
            assert_eq!(camellia.decrypt_block(ciphertext), plaintext);
            checked += 1;
        }
    }
    assert_eq!(checked, 30 * 128);
}

#[test]
fn random_round_trips() {
    for len in [16, 24, 32] {
        let key: std::vec::Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let camellia = Camellia::new(&key).unwrap();
        let mut blocks: [Block; 3] = rand::random();
        let original = blocks;
        camellia.encrypt_blocks(&mut blocks);
        assert_ne!(blocks, original);
        camellia.decrypt_blocks(&mut blocks);
        assert_eq!(blocks, original);
    }
    assert!(Camellia::new(&[0; 20]).is_none());
}
