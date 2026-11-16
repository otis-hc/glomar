//! Differential: SM3 and HMAC-SM3, SM4 in CTR, CBC, GCM and CCM, and SM2
//! must agree with RustCrypto's `sm3`, `sm4` and `sm2` on arbitrary input.
//! SM2: the same public key from a private key; signatures one makes the
//! other accepts; arbitrary signatures get the same verdict; our
//! ciphertexts decrypt there; an arbitrary ciphertext we accept they
//! accept with the same message; and ECDH with an arbitrary peer point we
//! accept gives their shared x-coordinate.

#![no_main]

use aes::cipher::consts::{U12, U16};
use aes::cipher::{Array, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher};
use aes_gcm::aead::AeadInOut;
use glomar::aead::{Aad, LessSafeKey, Nonce, SM4_CCM, SM4_GCM, UnboundKey};
use glomar::cipher::{EncryptingKey, EncryptionContext, SM4, UnboundCipherKey};
use glomar::signature::{
    EcdsaKeyPair, KeyPair, SM2_SM3_FIXED, SM2_SM3_FIXED_SIGNING, UnparsedPublicKey,
};
use glomar::{agreement, digest, hmac, rand::SystemRandom};
use libfuzzer_sys::fuzz_target;
use sm2::dsa::signature::{Signer, Verifier};
use sm2::elliptic_curve::point::AffineCoordinates;

const DEFAULT_ID: &str = "1234567812345678";

fn hashes(key: &[u8], msg: &[u8]) {
    use sm3::Digest;
    assert_eq!(
        digest::digest(&digest::SM3, msg).as_ref(),
        sm3::Sm3::digest(msg).as_slice()
    );
    use ::hmac::Mac;
    let mut theirs = ::hmac::SimpleHmac::<sm3::Sm3>::new_from_slice(key).unwrap();
    theirs.update(msg);
    let ours = hmac::sign(&hmac::Key::new(hmac::HMAC_SM3, key), msg);
    assert_eq!(ours.as_ref(), theirs.finalize().into_bytes().as_slice());
}

fn ciphers(key: &[u8; 16], iv: &[u8; 16], msg: &[u8]) {
    let encrypt = |mode: fn(UnboundCipherKey) -> Result<EncryptingKey, _>, data: &[u8]| {
        let key = mode(UnboundCipherKey::new(&SM4, key).unwrap()).unwrap();
        let mut out = data.to_vec();
        let context = EncryptionContext::Iv128(glomar::iv::FixedLength::from(*iv));
        key.less_safe_encrypt(&mut out, context).unwrap();
        out
    };
    let mut ctr = msg.to_vec();
    ctr::Ctr128BE::<sm4::Sm4>::new(key.into(), iv.into()).apply_keystream(&mut ctr);
    assert_eq!(encrypt(EncryptingKey::ctr, msg), ctr);
    let whole = &msg[..msg.len() & !15];
    let mut cbc = whole.to_vec();
    cbc::Encryptor::<sm4::Sm4>::new(key.into(), iv.into())
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut cbc).0);
    assert_eq!(encrypt(EncryptingKey::cbc, whole), cbc);

    let nonce = &iv[..12];
    for (algorithm, theirs) in [
        (&SM4_GCM, seal::<aes_gcm::AesGcm<sm4::Sm4, U12>> as Seal),
        (&SM4_CCM, seal::<ccm::Ccm<sm4::Sm4, U16, U12>>),
    ] {
        let ours = LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap());
        let n = || Nonce::try_assume_unique_for_key(nonce).unwrap();
        let mut sealed = msg.to_vec();
        ours.seal_in_place_append_tag(n(), Aad::from(&iv[12..]), &mut sealed)
            .unwrap();
        assert_eq!(sealed, theirs(key, nonce, &iv[12..], msg), "{algorithm:?}");
        let opened = ours.open_in_place(n(), Aad::from(&iv[12..]), &mut sealed);
        assert_eq!(opened.unwrap(), msg, "{algorithm:?}");
    }
}

type Seal = fn(&[u8], &[u8], &[u8], &[u8]) -> Vec<u8>;

fn seal<C: AeadInOut + KeyInit>(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut out = msg.to_vec();
    let tag = C::new_from_slice(key)
        .unwrap()
        .encrypt_inout_detached(nonce.try_into().unwrap(), aad, out.as_mut_slice().into())
        .unwrap();
    out.extend_from_slice(&tag);
    out
}

fn sm2(d: &[u8; 32], msg: &[u8], junk: &[u8]) {
    let rng = SystemRandom::new();
    let ours = EcdsaKeyPair::from_private_key(&SM2_SM3_FIXED_SIGNING, d);
    let secret = sm2::SecretKey::from_slice(d);
    // They take `n - 1`, which has no `(1 + d)^-1`.
    let n_minus_1 = secret
        .as_ref()
        .is_ok_and(|s| (*s.to_nonzero_scalar() + sm2::Scalar::ONE).is_zero().into());
    assert_eq!(ours.is_ok(), secret.is_ok() && !n_minus_1);
    let (Ok(ours), Ok(secret)) = (ours, secret) else {
        return;
    };
    let public = ours.public_key().as_ref();
    assert_eq!(public, &*secret.public_key().to_sec1_bytes());

    let theirs = sm2::dsa::SigningKey::new(DEFAULT_ID, &secret).unwrap();
    let peer = UnparsedPublicKey::new(&SM2_SM3_FIXED, public);
    let sig = ours.sign(&rng, msg).unwrap();
    let sig = sm2::dsa::Signature::from_slice(sig.as_ref()).unwrap();
    assert!(theirs.verifying_key().verify(msg, &sig).is_ok());
    let sig: sm2::dsa::Signature = theirs.sign(msg);
    assert!(peer.verify(msg, &sig.to_bytes()).is_ok());
    let theirs_accept = sm2::dsa::Signature::from_slice(junk)
        .is_ok_and(|sig| theirs.verifying_key().verify(msg, &sig).is_ok());
    assert_eq!(peer.verify(msg, junk).is_ok(), theirs_accept);

    let key = glomar::sm2::PrivateDecryptingKey::from_private_key(d).unwrap();
    let decrypting = sm2::pke::DecryptingKey::new(secret.clone());
    if !msg.is_empty() {
        let mut ciphertext = vec![0; glomar::sm2::ciphertext_len(msg.len())];
        let ciphertext = key
            .public_key()
            .encrypt(&rng, msg, &mut ciphertext)
            .unwrap();
        assert_eq!(decrypting.decrypt(ciphertext).unwrap(), msg);
    }
    let mut plaintext = vec![0; junk.len()];
    if let Ok(opened) = key.decrypt(junk, &mut plaintext) {
        assert_eq!(decrypting.decrypt(junk).unwrap(), opened);
    }

    let private = agreement::PrivateKey::from_private_key(&agreement::ECDH_SM2, d).unwrap();
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_SM2, junk);
    // We also take SPKI and hybrid points, which they don't.
    let sec1 = matches!(junk.first(), Some(2..=4));
    if let (true, Ok(shared)) = (
        sec1,
        agreement::agree(&private, peer, (), |s| Ok(s.to_vec())),
    ) {
        let point = sm2::PublicKey::from_sec1_bytes(junk).unwrap();
        let want = (point.to_projective() * *secret.to_nonzero_scalar()).to_affine();
        assert_eq!(shared, want.x().as_slice());
    }
}

fuzz_target!(|input: ([u8; 32], [u8; 16], Vec<u8>, Vec<u8>)| {
    let (key, iv, msg, junk) = input;
    hashes(&key, &msg);
    ciphers(key[..16].try_into().unwrap(), &iv, &msg);
    sm2(&key, &msg, &junk);
});
