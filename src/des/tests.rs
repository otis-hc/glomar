use super::*;
use ::des::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

/// FIPS 46-3's permutation `P` of `f`'s S-box output.
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

/// FIPS 46-3's `S1` to `S8`, by row (`b1 b6`) and column (`b2 b3 b4 b5`).
const S: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];
/// FIPS 46-3's initial permutation `IP`.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// `IP^-1`.
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// `LANES`, `FP` and `P_SOURCES` follow from FIPS 46-3's tables, and the
/// delta swaps are `IP` and `FP`.
#[test]
fn derived_tables() {
    for (v, &lanes) in LANES.iter().enumerate() {
        let (row, column) = ((v >> 4 & 2) | (v & 1), (v >> 1) & 15);
        let want = (0..8).fold(0, |acc, j| acc | u64::from(S[j][row][column]) << (8 * j));
        assert_eq!(lanes, want, "entry {v}");
    }
    for (i, &bit) in IP.iter().enumerate() {
        assert_eq!(usize::from(FP[usize::from(bit) - 1]), i + 1);
    }
    for (&p, &source) in P.iter().zip(&P_SOURCES) {
        let bit = u32::from(p) - 1;
        assert_eq!(source, 8 * (bit >> 2) + 3 - (bit & 3));
    }
    for _ in 0..64 {
        let x = rand::random();
        assert_eq!(ip(x), permute(x, &IP));
        assert_eq!(fp(x), permute(x, &FP));
    }
}

/// Random keys and blocks against RustCrypto's `des`: DES, 2TDEA, 3TDEA.
#[test]
fn matches_rustcrypto() {
    fn check<O: BlockCipher64, T: KeyInit + BlockCipherEncrypt + BlockCipherDecrypt>(key: &[u8]) {
        let Some(ours) = O::new(key) else {
            return;
        };
        let theirs = T::new_from_slice(key).unwrap();
        let block: [u8; 8] = rand::random();
        let mut expected = Array::try_from(&block[..]).unwrap();
        theirs.encrypt_block(&mut expected);
        let ciphertext = ours.encrypt_block(block);
        assert_eq!(ciphertext[..], expected[..]);
        theirs.decrypt_block(&mut expected);
        assert_eq!(ours.decrypt_block(ciphertext)[..], expected[..]);
    }
    for _ in 0..64 {
        let key: [u8; 24] = rand::random();
        check::<Des, ::des::Des>(&key[..8]);
        check::<TripleDes, ::des::TdesEde2>(&key[..16]);
        check::<TripleDes, ::des::TdesEde3>(&key);
    }
}

/// `WEAK_KEYS` is what SP 800-67 says: a weak key's encryption is its own
/// inverse, a semi-weak pair's undo each other. Each is refused whatever its
/// parity bits, alone or inside TDEA, as are repeated keys and wrong lengths.
#[test]
fn rejects_weak_and_degenerate_keys() {
    let block = Array::from(rand::random::<[u8; 8]>());
    for (i, &weak) in WEAK_KEYS.iter().enumerate() {
        let partner = if i < 4 { weak } else { WEAK_KEYS[i ^ 1] };
        let mut twice = block;
        ::des::Des::new_from_slice(&weak.to_be_bytes())
            .unwrap()
            .encrypt_block(&mut twice);
        ::des::Des::new_from_slice(&partner.to_be_bytes())
            .unwrap()
            .encrypt_block(&mut twice);
        assert_eq!(twice, block, "entry {i}");

        let key = (weak ^ (rand::random::<u64>() & LSB)).to_be_bytes();
        let other: [u8; 8] = rand::random();
        assert!(Des::new(&key).is_none());
        assert!(TripleDes::new(&[other, key].concat()).is_none());
    }

    let [k1, k2, k3]: [[u8; 8]; 3] = rand::random();
    let flipped = k1.map(|b| b ^ 1);
    for key in [[k1, flipped, k2], [k2, k1, flipped], [k1, k2, flipped]] {
        assert!(TripleDes::new(&key.concat()).is_none());
    }
    assert!(TripleDes::new(&[k1, flipped].concat()).is_none());
    assert!(TripleDes::new(&[k1, k2, k3].concat()).is_some());
    assert!(TripleDes::new(&[k1, k2].concat()).is_some());
    assert!(TripleDes::new(&k1).is_none());
    assert!(Des::new(&[k1, k2].concat()).is_none());
}
