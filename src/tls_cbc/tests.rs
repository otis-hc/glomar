use super::*;
use std::vec;
use std::vec::Vec;

const ALGORITHMS: [&Algorithm; 11] = [
    &AES_128_CBC_SHA,
    &AES_256_CBC_SHA,
    &AES_128_CBC_SHA256,
    &AES_256_CBC_SHA256,
    &CAMELLIA_128_CBC_SHA,
    &CAMELLIA_256_CBC_SHA,
    &CAMELLIA_128_CBC_SHA256,
    &CAMELLIA_256_CBC_SHA256,
    &AES_256_CBC_SHA384,
    &CAMELLIA_256_CBC_SHA384,
    &DES_EDE3_CBC_SHA,
];

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

fn random_header() -> Header {
    Header {
        seq: rand::random(),
        content_type: rand::random(),
        version: rand::random(),
    }
}

/// `RustCrypto`'s HMAC over the MAC input of RFC 5246 §6.2.3.1.
fn oracle_mac(alg: &Algorithm, key: &[u8], header: Header, fragment: &[u8]) -> Vec<u8> {
    use ::hmac::{KeyInit as _, Mac as _};
    let input = [&header.bytes(wide(fragment.len()))[..], fragment].concat();
    match alg.mac {
        Mac::Sha1 => {
            let mut mac = ::hmac::SimpleHmac::<::sha1::Sha1>::new_from_slice(key).unwrap();
            mac.update(&input);
            mac.finalize().into_bytes().to_vec()
        }
        Mac::Sha256 => {
            let mut mac = ::hmac::SimpleHmac::<::sha2::Sha256>::new_from_slice(key).unwrap();
            mac.update(&input);
            mac.finalize().into_bytes().to_vec()
        }
        Mac::Sha384 => {
            let mut mac = ::hmac::SimpleHmac::<::sha2::Sha384>::new_from_slice(key).unwrap();
            mac.update(&input);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

struct Keys {
    mac: Vec<u8>,
    enc: Vec<u8>,
}

impl Keys {
    fn new(alg: &Algorithm) -> Self {
        Self {
            mac: random(alg.mac_key_len()),
            enc: random(alg.enc_key_len()),
        }
    }

    fn cbc(&self, alg: &'static Algorithm) -> (EncryptingKey, DecryptingKey) {
        let key = || UnboundCipherKey::new(alg.cipher, &self.enc).unwrap();
        (
            EncryptingKey::cbc(key()).unwrap(),
            DecryptingKey::cbc(key()).unwrap(),
        )
    }
}

fn context(iv: &[u8]) -> EncryptionContext {
    match iv.len() {
        16 => EncryptionContext::Iv128(array::<16>(iv).unwrap().into()),
        _ => EncryptionContext::Iv64(array::<8>(iv).unwrap().into()),
    }
}

/// A record as RFC 5246 builds it, with `padding` bytes of padding (any
/// length that fills the last block, not only the shortest), then any
/// `tamper` applied to the plaintext before encryption.
fn oracle_record(
    alg: &'static Algorithm,
    keys: &Keys,
    header: Header,
    fragment: &[u8],
    padding: usize,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut plain = [fragment, &oracle_mac(alg, &keys.mac, header, fragment)].concat();
    plain.extend(core::iter::repeat_n(padding_byte(padding), padding));
    tamper(&mut plain);
    let iv = random(alg.record_iv_len());
    keys.cbc(alg)
        .0
        .less_safe_encrypt(&mut plain, context(&iv))
        .unwrap();
    [iv, plain].concat()
}

/// Each byte of `padding` bytes of padding, length byte included.
fn padding_byte(padding: usize) -> u8 {
    u8::try_from(padding - 1).unwrap()
}

/// A random padding length, 1 to 256 bytes, that fills the last block.
fn random_padding(alg: &Algorithm, fragment_len: usize) -> usize {
    let block = alg.record_iv_len();
    let unpadded = fragment_len + alg.mac_key_len();
    let shortest = block - (unpadded & (block - 1));
    let extra_blocks = (MAX_PADDING - shortest) >> block.trailing_zeros();
    shortest + block * rand::random_range(0..=extra_blocks)
}

/// Sealed records hold the fragment, `RustCrypto`'s MAC and the shortest
/// padding; records with any valid padding open to their fragment. Random
/// lengths put the fragment's end, the MAC and the hash padding at every
/// offset of the constant-time HMAC's blocks.
#[test]
fn matches_rustcrypto() {
    let rng = crate::rand::SystemRandom::new();
    for alg in ALGORITHMS {
        let keys = Keys::new(alg);
        let sealer = SealingKey::new(alg, &keys.mac, &keys.enc).unwrap();
        let opener = OpeningKey::new(alg, &keys.mac, &keys.enc).unwrap();
        for _ in 0..64 {
            let header = random_header();
            let fragment = random(rand::random_range(0..600));

            let mut ours = vec![0; sealer.sealed_len(fragment.len())];
            sealer.seal(&rng, header, &fragment, &mut ours).unwrap();
            let (iv, body) = ours.split_at(alg.record_iv_len());
            let mut plain = body.to_vec();
            let decrypted = keys.cbc(alg).1;
            let iv = DecryptionContext::from(context(iv));
            decrypted.decrypt(&mut plain, iv).unwrap();
            let mac = oracle_mac(alg, &keys.mac, header, &fragment);
            let padding = plain.len() - fragment.len() - mac.len();
            assert!(padding <= alg.record_iv_len(), "{alg:?}");
            let expected = [&fragment[..], &mac, &vec![padding_byte(padding); padding]].concat();
            assert_eq!(plain, expected, "{alg:?}");

            let padding = random_padding(alg, fragment.len());
            let mut record = oracle_record(alg, &keys, header, &fragment, padding, |_| ());
            let fragment_out = opener.open_in_place(header, &mut record);
            assert_eq!(
                fragment_out.as_deref(),
                Ok(&fragment[..]),
                "{alg:?}, padding {padding}"
            );
        }
    }
}

/// Any change to the MAC input, MAC, padding or framing fails the same way.
#[test]
fn rejects_tampering() {
    for alg in ALGORITHMS {
        let keys = Keys::new(alg);
        let opener = OpeningKey::new(alg, &keys.mac, &keys.enc).unwrap();
        for _ in 0..64 {
            let header = random_header();
            let fragment = random(rand::random_range(0..300));
            let padding = random_padding(alg, fragment.len());
            let flip = |plain: &mut Vec<u8>| {
                let i = rand::random_range(0..plain.len());
                plain[i] ^= 1 << rand::random_range(0..8);
            };
            let bad_padding = |plain: &mut Vec<u8>| {
                // A padding byte other than the length byte, so the MAC still lines up.
                let last = plain.len() - 1;
                if padding > 1 {
                    plain[last - rand::random_range(1..padding)] ^= 1 << rand::random_range(0..8);
                } else {
                    plain[last] = rand::random_range(1..=255);
                }
            };
            let mut other = header;
            other.seq ^= 1 << rand::random_range(0..64);
            let records = [
                (
                    header,
                    oracle_record(alg, &keys, header, &fragment, padding, flip),
                ),
                (
                    header,
                    oracle_record(alg, &keys, header, &fragment, padding, bad_padding),
                ),
                (
                    other,
                    oracle_record(alg, &keys, header, &fragment, padding, |_| ()),
                ),
            ];
            for (header, mut record) in records {
                assert!(
                    opener.open_in_place(header, &mut record).is_err(),
                    "{alg:?}"
                );
            }

            let mut record = oracle_record(alg, &keys, header, &fragment, padding, |_| ());
            let cut = rand::random_range(1..alg.record_iv_len());
            assert!(opener.open_in_place(header, &mut record[cut..]).is_err());
        }
    }
}
