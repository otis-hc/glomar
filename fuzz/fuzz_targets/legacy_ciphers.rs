//! Differential: Camellia, Twofish and ARIA, every key size, in CTR and CBC
//! must agree with RustCrypto's `camellia`, `twofish` and `aria` (through
//! `ctr` and `cbc`) on arbitrary keys and messages; each mode, and CFB128
//! (OpenPGP's), decrypts what it encrypts. SEED has no RustCrypto crate, so
//! only the round trips: CBC and CFB encrypt a block at a time but decrypt in
//! the widest batches, so those tie the tiers' paths together.

#![no_main]

use aes::cipher::consts::U16;
use aes::cipher::{
    Array, BlockCipherEncrypt, BlockModeEncrypt, BlockSizeUser, InnerIvInit, KeyInit, StreamCipher,
};
use glomar::cipher::{self, DecryptingKey, EncryptingKey, EncryptionContext, UnboundCipherKey};
use glomar::error::Unspecified;
use libfuzzer_sys::fuzz_target;

type Mode<K> = fn(UnboundCipherKey) -> Result<K, Unspecified>;

/// `data` encrypted with glomar in one mode, after checking it decrypts.
fn ours(
    algorithm: &'static cipher::Algorithm,
    key: &[u8],
    iv: &[u8; 16],
    (encrypt, decrypt): (Mode<EncryptingKey>, Mode<DecryptingKey>),
    data: &[u8],
) -> Vec<u8> {
    let key = || UnboundCipherKey::new(algorithm, key).unwrap();
    let context = || EncryptionContext::Iv128(glomar::iv::FixedLength::from(*iv));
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
fn theirs<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit>(
    key: &[u8],
    iv: &[u8; 16],
    msg: &[u8],
    whole: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    // Twofish takes three key lengths but names only 32 bytes as its size,
    // which `new_from_slices` would insist on.
    let cipher = || C::new_from_slice(key).unwrap();
    let mut ctr = msg.to_vec();
    let core = ctr::CtrCore::<C, ctr::flavors::Ctr128BE>::inner_iv_slice_init(cipher(), iv);
    ctr::Ctr128BE::<C>::from_core(core.unwrap()).apply_keystream(&mut ctr);
    let mut cbc = whole.to_vec();
    cbc::Encryptor::<C>::inner_iv_slice_init(cipher(), iv)
        .unwrap()
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut cbc).0);
    (ctr, cbc)
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 16], Vec<u8>)| {
    let (choice, raw_key, iv, msg) = input;
    let whole = &msg[..msg.len() & !15];
    let (algorithm, expected) = match choice % 10 {
        0 => (
            &cipher::CAMELLIA_128,
            Some(theirs::<camellia::Camellia128>(&raw_key[..16], &iv, &msg, whole)),
        ),
        1 => (
            &cipher::CAMELLIA_192,
            Some(theirs::<camellia::Camellia192>(&raw_key[..24], &iv, &msg, whole)),
        ),
        2 => (
            &cipher::CAMELLIA_256,
            Some(theirs::<camellia::Camellia256>(&raw_key, &iv, &msg, whole)),
        ),
        3 => (
            &cipher::TWOFISH_128,
            Some(theirs::<twofish::Twofish>(&raw_key[..16], &iv, &msg, whole)),
        ),
        4 => (
            &cipher::TWOFISH_192,
            Some(theirs::<twofish::Twofish>(&raw_key[..24], &iv, &msg, whole)),
        ),
        5 => (
            &cipher::TWOFISH_256,
            Some(theirs::<twofish::Twofish>(&raw_key, &iv, &msg, whole)),
        ),
        6 => (
            &cipher::ARIA_128,
            Some(theirs::<aria::Aria128>(&raw_key[..16], &iv, &msg, whole)),
        ),
        7 => (
            &cipher::ARIA_192,
            Some(theirs::<aria::Aria192>(&raw_key[..24], &iv, &msg, whole)),
        ),
        8 => (
            &cipher::ARIA_256,
            Some(theirs::<aria::Aria256>(&raw_key, &iv, &msg, whole)),
        ),
        _ => (&cipher::SEED, None),
    };
    let key = &raw_key[..algorithm.key_len()];
    let ctr = (EncryptingKey::ctr as Mode<_>, DecryptingKey::ctr as Mode<_>);
    let cbc = (EncryptingKey::cbc as Mode<_>, DecryptingKey::cbc as Mode<_>);
    let cfb = (
        EncryptingKey::cfb128 as Mode<_>,
        DecryptingKey::cfb128 as Mode<_>,
    );
    let ctr = ours(algorithm, key, &iv, ctr, &msg);
    let cbc = ours(algorithm, key, &iv, cbc, whole);
    ours(algorithm, key, &iv, cfb, &msg);
    if let Some((their_ctr, their_cbc)) = expected {
        assert_eq!(ctr, their_ctr, "{algorithm:?} CTR");
        assert_eq!(cbc, their_cbc, "{algorithm:?} CBC");
    }
});
