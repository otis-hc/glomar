use super::*;
use crate::signature::dsa::tests::DSA1024;
use crate::test_vectors::hex;

/// RFC 3526's 2048-bit MODP group (group 14), generator 2.
const P: &str = concat!(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74",
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437",
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed",
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05",
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb",
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b",
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718",
    "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff",
);
const G: &str = "02";

/// A ciphertext built outside glomar (Python's integers) under this key:
/// `00 02 PS 00 M` with random `PS`, and a random `k`.
const X: &str = concat!(
    "a3b6c5fa93a8d3093ecd45f6cc8b04019c44ab5a8880c85ed6e1ec94ddd48e50",
    "49892988e1f4ad8b5f6dcb5c9ed15daa8e0d800aece8f5a615071e5bceaf3b22",
    "0bb988b273b17a4345cd3e6f07b5f434c75d0e8844caf8046db8094eefdc26c4",
    "612ae4d4e18ea066fc3d8b7e182ee898e4488ec3ef6aabf3894ddb530c9996e7",
    "e4d4809ec7100d91d75af4b819438ce8af8e44a3e39335f68b22bebaa0748b67",
    "71d1db7cf581d7e1720ced2981ca4b0ffd8c2c1da1624655801efa724ff3fc44",
    "3e951d7a7bc2072922df90afe5008d1fcc38ef84c35d1c0aca9a2b96f864bb69",
    "ae3cad5ebfcccaa8b5e635cacdf9341529705b9e4c21b14ff00dad4a4469dc9d",
);
const Y: &str = concat!(
    "eb71d5282ae0ee6b7f834a8fe3ba09146d0461744b9a63e761367bb0189b9ffd",
    "fd04496862f6905efcb09872aa5def8ca3208990a9396b4d3594d53e730075f9",
    "a1c23749c523b8318fd5fedd60f72e7940bf1eedfd320139ca84dbb588bd520c",
    "d24902db886c5a591a327fc75f7c01be27646605236a215b13eadd3bfcf87d3f",
    "3189b50c6ab3334b28dcf7a87735362788c8bc22bfbe6b876709cace1ca8a329",
    "f7f1eaec99fd6c34880b328e0ad42d6578a623e5fc02c13bc1e35be94810061d",
    "61816798f1855f203270acab6f473510afa784a1153b4dd0014e322d53675a96",
    "b80c2994bac3d64201aba4e00f403de82c8809ea344e8df088fa6f9b6ec20b7c",
);
const C1: &str = concat!(
    "350280c3d4dbbc67bd6b9b19e44242c87bf2ca5c749d69fbf33578f4d6618a65",
    "76ed61fd3d9282b373747dec565069c1c12f3cddebc7e352aea958eabb1faaa7",
    "b04eb37f8c1ba1b4d0c328fdacf7cb7f1bd9a114bbab4b9e2f9bfe12be294f6f",
    "6cd96112c6d16db0d5946b884cd53c7197cb3427e8ae363ebf16f0bf7164dc06",
    "f2ccfa8cfdbfdecc20e2818d6c84892f42e9d3c6e4ecf3675a551f4730c65287",
    "5ef9f2f3b8fc73ff9e3c626b5e745e1ae81b39bf6a2a9c6d88dd4edd5fd49c03",
    "bd3ac3e306309e1be64617d00de0db1dc678317dec3654dccf24874e646d7b19",
    "19d0905557e45410dc0f0973b92274c39fe2c8cf56d9aeb667abec39db01e912",
);
const C2: &str = concat!(
    "3ed534788610fb42255229b06b57045298fd1216fe469c0638522e90ee619923",
    "d2c0e5a862c9bd6c25f5aa5551a17b6b80a3b46353e76f87f180eea630b2c62a",
    "085b0c1750b5a64b00a4a4fe2bb2e449c88e857f2fc90fed286076b3418fd9c5",
    "d9caaeab5db16089aa7b428922ab99feba327722421786b7377cda1ce6885a5c",
    "35128bbe45608f086b02668458189109490ab20b7a8a3ad80c193363e9fc134f",
    "cde6a30bf059927e3afb6b89c74ca72474d7be5fb916983754b09e4825996ba5",
    "4e227c6f71495fd79272cbed50ceb1e02c9b9451b6c3eab0022f90cdd52b8497",
    "33444f442c14a8ff3f1bc11d352ce4ef7ba3d39c3ebfd86b3a87f2bc0342460b",
);
const MESSAGE: &str = "676c6f6d617220456c47616d616c206b6e6f776e20616e73776572";

fn private_key() -> PrivateKey {
    PrivateKey::from_components(&hex(P), &hex(G), &hex(Y), &hex(X)).unwrap()
}

/// The independently built ciphertext decrypts; a tampered one does not
/// fail, but gives the same pseudo-random message each time.
#[test]
fn known_answer_and_implicit_rejection() {
    let key = private_key();
    let mut plaintext = [0; 256];
    let decrypted = key.decrypt(&hex(C1), &hex(C2), &mut plaintext).unwrap();
    assert_eq!(decrypted, hex(MESSAGE));

    let mut c2 = hex(C2);
    c2[100] ^= 1;
    let first = key.decrypt(&hex(C1), &c2, &mut plaintext).unwrap().to_vec();
    let second = key.decrypt(&hex(C1), &c2, &mut plaintext).unwrap().to_vec();
    assert_eq!(first, second);
    assert_ne!(first, hex(MESSAGE));

    assert!(key.decrypt(&[1], &hex(C2), &mut plaintext).is_err());
    assert!(key.decrypt(&hex(P), &hex(C2), &mut plaintext).is_err());
    assert!(
        key.decrypt(&hex(C1), &hex(C2), &mut plaintext[1..])
            .is_err()
    );
}

/// Random messages round trip, through ciphertexts that differ each time.
#[test]
fn random_round_trips() {
    let key = private_key();
    let public = key.public_key();
    let len = public.key_size_bytes();
    let mut previous = std::vec::Vec::new();
    for _ in 0..3 {
        let msg: std::vec::Vec<u8> = (0..rand::random_range(0..=public.max_plaintext_size()))
            .map(|_| rand::random())
            .collect();
        let (mut c1, mut c2) = (std::vec![0; len], std::vec![0; len]);
        public.encrypt(&msg, &mut c1, &mut c2).unwrap();
        assert_ne!(c1, previous);
        let mut plaintext = std::vec![0; len];
        assert_eq!(key.decrypt(&c1, &c2, &mut plaintext).unwrap(), msg);
        previous = c1;
    }
    let too_long = std::vec![0; public.max_plaintext_size() + 1];
    let (mut c1, mut c2) = (std::vec![0; len], std::vec![0; len]);
    assert!(public.encrypt(&too_long, &mut c1, &mut c2).is_err());
}

/// 1024-bit keys decrypt but take no new messages; inconsistent and
/// out-of-range components are rejected.
#[test]
fn key_checks() {
    // RFC 6979 §A.2.1's 1024-bit DSA key is an ElGamal key too.
    let k = &DSA1024;
    let small = PrivateKey::from_components(&hex(k.p), &hex(k.g), &hex(k.y), &hex(k.x)).unwrap();
    let public = small.public_key();
    let (mut c1, mut c2) = (std::vec![0; 128], std::vec![0; 128]);
    assert!(public.encrypt(b"no", &mut c1, &mut c2).is_err());

    assert!(PrivateKey::from_components(&hex(P), &hex(G), &hex(Y), &hex(k.x)).is_err());
    assert!(PrivateKey::from_components(&hex(P), &hex(G), &hex(Y), &[0]).is_err());
    assert!(PublicKey::from_components(&hex(P), &[1], &hex(Y)).is_err());
    assert!(PublicKey::from_components(&hex(P), &hex(G), &hex(P)).is_err());
    let mut even = hex(P);
    *even.last_mut().unwrap() ^= 1;
    assert!(PublicKey::from_components(&even, &hex(G), &hex(Y)).is_err());
    assert_eq!(
        private_key().public_key().components()[2],
        hex(Y).as_slice()
    );
}
