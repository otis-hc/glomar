//! Self-consistency for ElGamal, which no audited crate implements, under
//! RFC 3526's 2048-bit MODP group and a fixed key:
//!
//! - arbitrary messages up to the limit decrypt to themselves;
//! - arbitrary `(c1, c2)` decrypt or fail without panicking; implicit
//!   rejection gives the same message twice, never longer than `p` less 11
//!   bytes;
//! - arbitrary components never panic the public key import.

#![no_main]

use glomar::elgamal::{PrivateKey, PublicKey};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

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
const LEN: usize = 256;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::from_components(&hex(P), &hex(G), &hex(Y), &hex(X)).unwrap())
}

// Each run checks one property: every exponentiation here is 2048 bits.
fuzz_target!(|input: (bool, Vec<u8>, Vec<u8>)| {
    let (round_trip, a, b) = input;
    let key = key();
    let mut plaintext = [0; LEN];
    if round_trip {
        let public = key.public_key();
        let msg = &a[..a.len().min(public.max_plaintext_size())];
        let (mut c1, mut c2) = ([0; LEN], [0; LEN]);
        public.encrypt(msg, &mut c1, &mut c2).unwrap();
        assert_eq!(key.decrypt(&c1, &c2, &mut plaintext).unwrap(), msg);
        return;
    }
    let _ = PublicKey::from_components(&a, &[2], &b);
    let Ok(first) = key.decrypt(&a, &b, &mut plaintext).map(|m| m.to_vec()) else {
        return;
    };
    assert!(first.len() <= LEN - 11);
    assert_eq!(key.decrypt(&a, &b, &mut plaintext).unwrap(), first);
});
