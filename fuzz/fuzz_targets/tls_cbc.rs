//! Differential: TLS 1.2 CBC records with AES must agree with a reference
//! built on RustCrypto's `cbc`, `aes` and `hmac` (RFC 5246 §6.2.3.2):
//!
//! - what glomar seals, the reference opens, with the shortest padding;
//! - what the reference seals, with any valid padding, glomar opens;
//! - for a record with a flipped bit, and for arbitrary bytes, glomar and
//!   the reference accept the same fragment or both reject.

#![no_main]

use aes::cipher::{Array, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::{Aes128, Aes256};
use glomar::rand::SystemRandom;
use glomar::tls_cbc::{self, Algorithm, Header, OpeningKey, SealingKey};
use hmac::{Mac as _, SimpleHmac, digest::KeyInit as _};
use libfuzzer_sys::fuzz_target;

const ALGORITHMS: [&Algorithm; 5] = [
    &tls_cbc::AES_128_CBC_SHA,
    &tls_cbc::AES_256_CBC_SHA,
    &tls_cbc::AES_128_CBC_SHA256,
    &tls_cbc::AES_256_CBC_SHA256,
    &tls_cbc::AES_256_CBC_SHA384,
];

fn hmac<D>(key: &[u8], parts: [&[u8]; 2]) -> Vec<u8>
where
    D: hmac::digest::Digest + hmac::digest::common::BlockSizeUser,
{
    let mut mac = SimpleHmac::<D>::new_from_slice(key).unwrap();
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().into_bytes().to_vec()
}

struct Reference {
    mac_key: Vec<u8>,
    enc_key: Vec<u8>,
    header: Header,
}

impl Reference {
    fn mac(&self, fragment: &[u8]) -> Vec<u8> {
        let mut prefix = self.header.seq.to_be_bytes().to_vec();
        prefix.push(self.header.content_type);
        prefix.extend(self.header.version.to_be_bytes());
        prefix.extend(u16::try_from(fragment.len()).unwrap().to_be_bytes());
        let parts = [&prefix[..], fragment];
        match self.mac_key.len() {
            20 => hmac::<sha1::Sha1>(&self.mac_key, parts),
            32 => hmac::<sha2::Sha256>(&self.mac_key, parts),
            _ => hmac::<sha2::Sha384>(&self.mac_key, parts),
        }
    }

    fn seal(&self, iv: [u8; 16], fragment: &[u8], extra_blocks: usize) -> Vec<u8> {
        let mut body = [fragment, &self.mac(fragment)].concat();
        let shortest = 15 - body.len() % 16;
        let pad = shortest + 16 * (extra_blocks % ((255 - shortest) / 16 + 1));
        body.resize(body.len() + pad + 1, u8::try_from(pad).unwrap());
        let blocks = Array::slice_as_chunks_mut(&mut body).0;
        match self.enc_key.len() {
            16 => cbc::Encryptor::<Aes128>::new_from_slices(&self.enc_key, &iv)
                .unwrap()
                .encrypt_blocks(blocks),
            _ => cbc::Encryptor::<Aes256>::new_from_slices(&self.enc_key, &iv)
                .unwrap()
                .encrypt_blocks(blocks),
        }
        [&iv[..], &body].concat()
    }

    fn open(&self, record: &[u8]) -> Option<Vec<u8>> {
        if record.len() < 32 || record.len() % 16 != 0 {
            return None;
        }
        let (iv, body) = record.split_at(16);
        let mut body = body.to_vec();
        let blocks = Array::slice_as_chunks_mut(&mut body).0;
        match self.enc_key.len() {
            16 => cbc::Decryptor::<Aes128>::new_from_slices(&self.enc_key, iv)
                .unwrap()
                .decrypt_blocks(blocks),
            _ => cbc::Decryptor::<Aes256>::new_from_slices(&self.enc_key, iv)
                .unwrap()
                .decrypt_blocks(blocks),
        }
        let pad = usize::from(*body.last()?);
        let mac_len = self.mac_key.len();
        let fragment_len = body.len().checked_sub(pad + 1 + mac_len)?;
        let (fragment, rest) = body.split_at(fragment_len);
        let (mac, padding) = rest.split_at(mac_len);
        let padded = padding.iter().all(|&b| usize::from(b) == pad);
        (padded && mac == self.mac(fragment)).then(|| fragment.to_vec())
    }
}

type Input = (u8, [u8; 48], [u8; 32], [u8; 16], (u64, u8, u16), Vec<u8>, u8, u32, Vec<u8>);

fuzz_target!(|input: Input| {
    let (choice, mac_key, enc_key, iv, (seq, content_type, version), fragment, extra, flip, garbage) =
        input;
    let header = Header {
        seq,
        content_type,
        version,
    };
    let alg = ALGORITHMS[usize::from(choice) % ALGORITHMS.len()];
    if fragment.len() > 1 << 14 {
        return;
    }
    let reference = Reference {
        mac_key: mac_key[..alg.mac_key_len()].to_vec(),
        enc_key: enc_key[..alg.enc_key_len()].to_vec(),
        header,
    };
    let sealer = SealingKey::new(alg, &reference.mac_key, &reference.enc_key).unwrap();
    let opener = OpeningKey::new(alg, &reference.mac_key, &reference.enc_key).unwrap();
    let open = |record: &[u8]| {
        let mut record = record.to_vec();
        let opened = opener.open_in_place(header, &mut record);
        opened.ok().map(|fragment| fragment.to_vec())
    };

    let mut ours = vec![0; sealer.sealed_len(fragment.len())];
    sealer
        .seal(&SystemRandom::new(), header, &fragment, &mut ours)
        .unwrap();
    assert_eq!(reference.open(&ours).as_ref(), Some(&fragment), "{alg:?} seal");
    assert!(ours.len() - 16 - fragment.len() - alg.mac_key_len() <= 16);

    let mut theirs = reference.seal(iv, &fragment, usize::from(extra));
    assert_eq!(open(&theirs).as_ref(), Some(&fragment), "{alg:?} open");

    let bit = usize::try_from(flip).unwrap() % (theirs.len() * 8);
    theirs[bit / 8] ^= 1 << (bit % 8);
    assert_eq!(open(&theirs), reference.open(&theirs), "{alg:?} tampered");
    assert_eq!(open(&garbage), reference.open(&garbage), "{alg:?} garbage");
});
