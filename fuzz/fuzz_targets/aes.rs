//! Differential: every AEAD and the CTR and CBC modes must agree with
//! RustCrypto on arbitrary keys, nonces, associated data and messages, and a
//! tampered ciphertext must fail to open and come back zeroed. CTR and CFB
//! must decrypt what they encrypt, on any length.

#![no_main]

use aes_gcm::aead::{AeadInOut, KeyInit};
use glomar::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use glomar::cipher::{self, DecryptingKey, EncryptingKey, EncryptionContext, UnboundCipherKey};
use libfuzzer_sys::fuzz_target;

fn theirs<C: AeadInOut + KeyInit>(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut ct = msg.to_vec();
    let tag = C::new_from_slice(key)
        .unwrap()
        .encrypt_inout_detached(nonce.try_into().unwrap(), aad, ct.as_mut_slice().into())
        .unwrap();
    ct.extend_from_slice(&tag);
    ct
}

fn ours(
    algorithm: &'static aead::Algorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let key = LessSafeKey::new(UnboundKey::new(algorithm, &key[..algorithm.key_len()]).unwrap());
    let mut sealed = msg.to_vec();
    let nonce = || Nonce::try_assume_unique_for_key(nonce).unwrap();
    key.seal_in_place_append_tag(nonce(), Aad::from(aad), &mut sealed)
        .unwrap();
    let mut opened = sealed.clone();
    assert_eq!(
        key.open_in_place(nonce(), Aad::from(aad), &mut opened)
            .unwrap(),
        msg
    );
    if !sealed.is_empty() {
        let mut tampered = sealed.clone();
        tampered[aad.len() % sealed.len()] ^= 1;
        assert!(
            key.open_in_place(nonce(), Aad::from(aad), &mut tampered)
                .is_err()
        );
        assert!(tampered[..msg.len()].iter().all(|&b| b == 0));
    }
    sealed
}

fuzz_target!(|input: ([u8; 64], [u8; 16], Vec<u8>, Vec<u8>)| {
    let (key, nonce, aad, msg) = input;
    let n12 = &nonce[..12];
    type A128 = aes::Aes128;
    type A256 = aes::Aes256;
    use aes_gcm::aead::consts::{U8, U12, U13, U16};

    assert_eq!(
        ours(&aead::AES_256_GCM, &key, n12, &aad, &msg),
        theirs::<aes_gcm::Aes256Gcm>(&key[..32], n12, &aad, &msg)
    );
    assert_eq!(
        ours(&aead::AES_128_GCM_SIV, &key, n12, &aad, &msg),
        theirs::<aes_gcm_siv::Aes128GcmSiv>(&key[..16], n12, &aad, &msg)
    );
    if msg.len() < 1 << 16 {
        assert_eq!(
            ours(&aead::AES_128_CCM_13_8, &key, &nonce[..13], &aad, &msg),
            theirs::<ccm::Ccm<A128, U8, U13>>(&key[..16], &nonce[..13], &aad, &msg)
        );
    }
    assert_eq!(
        ours(&aead::AES_256_CCM, &key, n12, &aad, &msg),
        theirs::<ccm::Ccm<A256, U16, U12>>(&key[..32], n12, &aad, &msg)
    );
    assert_eq!(
        ours(&aead::AES_128_OCB, &key, n12, &aad, &msg),
        theirs::<ocb3::Ocb3<A128, U12, U16>>(&key[..16], n12, &aad, &msg)
    );
    assert_eq!(
        ours(&aead::AES_SIV_CMAC_512, &key, &nonce, &aad, &msg),
        theirs::<aes_siv::Aes256SivAead>(&key, &nonce, &aad, &msg)
    );

    // CTR on any length, CBC on whole blocks.
    use aes::cipher::{Array, BlockModeEncrypt, KeyIvInit, StreamCipher};
    let iv = || EncryptionContext::Iv128(glomar::iv::FixedLength::from(nonce));
    let mut a = msg.clone();
    EncryptingKey::ctr(UnboundCipherKey::new(&cipher::AES_256, &key[..32]).unwrap())
        .unwrap()
        .less_safe_encrypt(&mut a, iv())
        .unwrap();
    let mut b = msg.clone();
    ctr::Ctr128BE::<A256>::new_from_slices(&key[..32], &nonce)
        .unwrap()
        .apply_keystream(&mut b);
    assert_eq!(a, b, "CTR");
    let plain = DecryptingKey::ctr(UnboundCipherKey::new(&cipher::AES_256, &key[..32]).unwrap())
        .unwrap()
        .decrypt(&mut a, iv().into())
        .unwrap();
    assert_eq!(plain, msg, "CTR decryption");

    let mut a = msg.clone();
    EncryptingKey::cfb128(UnboundCipherKey::new(&cipher::AES_128, &key[..16]).unwrap())
        .unwrap()
        .less_safe_encrypt(&mut a, iv())
        .unwrap();
    let plain = DecryptingKey::cfb128(UnboundCipherKey::new(&cipher::AES_128, &key[..16]).unwrap())
        .unwrap()
        .decrypt(&mut a, iv().into())
        .unwrap();
    assert_eq!(plain, msg, "CFB decryption");

    let whole = msg.len() & !15;
    let mut a = msg[..whole].to_vec();
    EncryptingKey::cbc(UnboundCipherKey::new(&cipher::AES_128, &key[..16]).unwrap())
        .unwrap()
        .less_safe_encrypt(&mut a, iv())
        .unwrap();
    let mut b = msg[..whole].to_vec();
    cbc::Encryptor::<A128>::new_from_slices(&key[..16], &nonce)
        .unwrap()
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut b).0);
    assert_eq!(a, b, "CBC");
});
