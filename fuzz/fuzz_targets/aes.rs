//! Differential: the AEADs must agree with RustCrypto on arbitrary keys,
//! nonces (of every length OCB, EAX and SIV take), associated data and
//! messages, and a tampered ciphertext must fail to open and come back
//! zeroed. EAX's oracle is the paper's construction over RustCrypto's
//! `cmac` and `ctr`.

#![no_main]

use aes_gcm::aead::{AeadInOut, KeyInit};
use glomar::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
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

/// EAX (Bellare, Rogaway and Wagner, FSE 2004): `OMAC^0(N)` starts CTR,
/// and the tag is `OMAC^0(N) ^ OMAC^1(H) ^ OMAC^2(C)`.
fn theirs_eax(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    use cmac::{Cmac, Mac};
    let omac = |t: u8, data: &[u8]| {
        let mut mac = <Cmac<aes::Aes128> as cmac::digest::KeyInit>::new_from_slice(key).unwrap();
        let mut block = [0; 16];
        block[15] = t;
        mac.update(&block);
        mac.update(data);
        mac.finalize().into_bytes()
    };
    let n = omac(0, nonce);
    let mut sealed = msg.to_vec();
    ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, &n)
        .unwrap()
        .apply_keystream(&mut sealed);
    let (h, c) = (omac(1, aad), omac(2, &sealed));
    sealed.extend((0..16).map(|i| n[i] ^ h[i] ^ c[i]));
    sealed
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
    use aes_gcm::aead::consts::{U6, U7, U8, U9, U10, U11, U12, U13, U14, U15, U16};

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
    // OCB on every nonce length RustCrypto takes: 6 to 15 bytes.
    let n = &nonce[..6 + usize::from(nonce[0] % 10)];
    let theirs_ocb = match n.len() {
        6 => theirs::<ocb3::Ocb3<A128, U6>>,
        7 => theirs::<ocb3::Ocb3<A128, U7>>,
        8 => theirs::<ocb3::Ocb3<A128, U8>>,
        9 => theirs::<ocb3::Ocb3<A128, U9>>,
        10 => theirs::<ocb3::Ocb3<A128, U10>>,
        11 => theirs::<ocb3::Ocb3<A128, U11>>,
        12 => theirs::<ocb3::Ocb3<A128, U12>>,
        13 => theirs::<ocb3::Ocb3<A128, U13>>,
        14 => theirs::<ocb3::Ocb3<A128, U14>>,
        _ => theirs::<ocb3::Ocb3<A128, U15>>,
    };
    assert_eq!(
        ours(&aead::AES_128_OCB, &key, n, &aad, &msg),
        theirs_ocb(&key[..16], n, &aad, &msg),
        "OCB, {}-byte nonce",
        n.len()
    );

    let n = &nonce[..1 + usize::from(nonce[2] & 15)];
    assert_eq!(
        ours(&aead::AES_128_EAX, &key, n, &aad, &msg),
        theirs_eax(&key[..16], n, &aad, &msg),
        "EAX, {}-byte nonce",
        n.len()
    );

    // RFC 5297 §3: SIV as an AEAD is S2V over the AAD then the nonce.
    let nonce = &nonce[..1 + usize::from(nonce[1] & 15)];
    let mut v_c = aes_siv::siv::Aes256Siv::new_from_slice(&key)
        .unwrap()
        .encrypt([&aad[..], nonce], &msg)
        .unwrap();
    v_c.rotate_left(16);
    assert_eq!(
        ours(&aead::AES_SIV_CMAC_512, &key, nonce, &aad, &msg),
        v_c,
        "SIV, {}-byte nonce",
        nonce.len()
    );
});
