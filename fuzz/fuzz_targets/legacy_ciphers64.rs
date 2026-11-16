//! Differential: DES, 2TDEA, 3TDEA, CAST5, IDEA and Blowfish in CTR and CBC
//! must agree with RustCrypto's `des`, `cast5`, `idea` and `blowfish`
//! (through `ctr` and `cbc`) on arbitrary keys and messages; CFB64
//! (OpenPGP's) and CBC with PKCS#7 padding decrypt what they encrypt. DES
//! keys with two equal `Ki`, parity aside, are refused, and every refused
//! one is weak by RustCrypto's (larger) list.

#![no_main]

use aes::cipher::consts::U8;
use aes::cipher::{
    Array, BlockCipherEncrypt, BlockModeEncrypt, BlockSizeUser, InnerIvInit, KeyInit, StreamCipher,
};
use glomar::cipher::{
    self, DecryptingKey, EncryptingKey, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use glomar::error::Unspecified;
use glomar::iv::FixedLength;
use libfuzzer_sys::fuzz_target;

type Mode<K> = fn(UnboundCipherKey) -> Result<K, Unspecified>;

/// `data` encrypted with glomar in one mode, after checking it decrypts.
fn ours(
    algorithm: &'static cipher::Algorithm,
    key: &[u8],
    iv: &[u8; 8],
    (encrypt, decrypt): (Mode<EncryptingKey>, Mode<DecryptingKey>),
    data: &[u8],
) -> Vec<u8> {
    let key = || UnboundCipherKey::new(algorithm, key).unwrap();
    let context = || EncryptionContext::Iv64(FixedLength::from(*iv));
    let mut sealed = data.to_vec();
    encrypt(key())
        .unwrap()
        .less_safe_encrypt(&mut sealed, context())
        .unwrap();
    let mut opened = sealed.clone();
    let plain = decrypt(key())
        .unwrap()
        .decrypt(&mut opened, context().into())
        .unwrap();
    assert_eq!(plain, data, "{algorithm:?} decryption");
    sealed
}

/// CTR on `msg` and CBC on `whole` through RustCrypto's `C`.
fn theirs<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U8> + KeyInit>(
    key: &[u8],
    iv: &[u8; 8],
    msg: &[u8],
    whole: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let cipher = || C::new_from_slice(key).unwrap();
    let mut ctr = msg.to_vec();
    let core = ctr::CtrCore::<C, ctr::flavors::Ctr64BE>::inner_iv_slice_init(cipher(), iv);
    ctr::Ctr64BE::<C>::from_core(core.unwrap()).apply_keystream(&mut ctr);
    let mut cbc = whole.to_vec();
    cbc::Encryptor::<C>::inner_iv_slice_init(cipher(), iv)
        .unwrap()
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut cbc).0);
    (ctr, cbc)
}

/// Whether two DES keys are equal but for their parity bits.
fn same_des_key(a: &[u8], b: &[u8]) -> bool {
    a.iter().zip(b).all(|(x, y)| (x ^ y) & 0xfe == 0)
}

/// Whether glomar's verdict on a DES or TDEA `key` is consistent: two equal
/// `Ki` are refused, and anything refused is in RustCrypto's weak-key test,
/// which compares exactly, so against the key with odd parity. Returns
/// whether it was refused.
fn des_key_refused(algorithm: &'static cipher::Algorithm, key: &[u8]) -> bool {
    let subkeys: Vec<&[u8]> = key.chunks(8).collect();
    let repeated = subkeys
        .iter()
        .enumerate()
        .any(|(i, a)| subkeys[i + 1..].iter().any(|b| same_des_key(a, b)));
    let refused = UnboundCipherKey::new(algorithm, key).is_err();
    let odd: Vec<u8> = key
        .iter()
        .map(|b| b & 0xfe | u8::from((b & 0xfe).count_ones() % 2 == 0))
        .collect();
    assert!(!repeated || refused, "{algorithm:?}: repeated key taken");
    assert!(
        !refused || des::weak_key_test(&odd).is_err(),
        "{algorithm:?}: key refused"
    );
    refused
}

fuzz_target!(|input: (u8, [u8; 24], [u8; 8], Vec<u8>)| {
    let (choice, raw_key, iv, msg) = input;
    let whole = &msg[..msg.len() & !7];
    let choice = choice % 6;
    let (algorithm, key) = match choice {
        0 => (&cipher::DES_FOR_LEGACY_USE_ONLY, &raw_key[..8]),
        1 => (&cipher::DES_EDE_FOR_LEGACY_USE_ONLY, &raw_key[..16]),
        2 => (&cipher::DES_EDE3_FOR_LEGACY_USE_ONLY, &raw_key[..]),
        3 => (&cipher::CAST5_128_FOR_LEGACY_USE_ONLY, &raw_key[..16]),
        4 => (&cipher::IDEA_128_FOR_LEGACY_USE_ONLY, &raw_key[..16]),
        _ => (&cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY, &raw_key[..16]),
    };
    if choice < 3 && des_key_refused(algorithm, key) {
        return;
    }
    let expected = match choice {
        0 => theirs::<des::Des>(key, &iv, &msg, whole),
        1 => theirs::<des::TdesEde2>(key, &iv, &msg, whole),
        2 => theirs::<des::TdesEde3>(key, &iv, &msg, whole),
        3 => theirs::<cast5::Cast5>(key, &iv, &msg, whole),
        4 => theirs::<idea::Idea>(key, &iv, &msg, whole),
        _ => theirs::<blowfish::Blowfish>(key, &iv, &msg, whole),
    };
    let ctr = (EncryptingKey::ctr as Mode<_>, DecryptingKey::ctr as Mode<_>);
    let cbc = (EncryptingKey::cbc as Mode<_>, DecryptingKey::cbc as Mode<_>);
    let cfb = (
        EncryptingKey::cfb64 as Mode<_>,
        DecryptingKey::cfb64 as Mode<_>,
    );
    assert_eq!(
        ours(algorithm, key, &iv, ctr, &msg),
        expected.0,
        "{algorithm:?} CTR"
    );
    assert_eq!(
        ours(algorithm, key, &iv, cbc, whole),
        expected.1,
        "{algorithm:?} CBC"
    );
    ours(algorithm, key, &iv, cfb, &msg);

    let unbound = || UnboundCipherKey::new(algorithm, key).unwrap();
    let mut padded = msg.clone();
    let context = PaddedBlockEncryptingKey::cbc_pkcs7(unbound())
        .unwrap()
        .encrypt(&mut padded)
        .unwrap();
    assert_eq!(padded.len(), (msg.len() | 7) + 1);
    let plain = PaddedBlockDecryptingKey::cbc_pkcs7(unbound())
        .unwrap()
        .decrypt(&mut padded, context)
        .unwrap();
    assert_eq!(plain, msg, "{algorithm:?} CBC-PKCS#7");
});
