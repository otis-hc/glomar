//! GOST has no second implementation here, so this checks it against
//! itself, on arbitrary input: Streebog in two pieces; MGM opens what it
//! sealed, and nothing else; CTR-ACPKM in two pieces undoes itself; KImp15
//! undoes KExp15; signatures verify under their own key, and reversing or
//! changing one does not; both sides of a VKO agree; and arbitrary PKCS#8,
//! SPKI, points and signatures are taken or refused without a panic, an
//! imported key surviving its own export.

#![no_main]

use glomar::aead::{Aad, KUZNYECHIK_MGM, LessSafeKey, MAGMA_MGM, Nonce, UnboundKey};
use glomar::agreement::{self, PrivateKey};
use glomar::digest;
use glomar::gost::{BlockCipher, CtrAcpkm, kexp15, kimp15, vko_256};
use glomar::signature::{self, GostKeyPair, KeyPair, UnparsedPublicKey};
use libfuzzer_sys::fuzz_target;

fn symmetric(key: &[u8; 32], iv: &[u8; 16], msg: &[u8], cut: usize) {
    for algorithm in [&digest::STREEBOG_256, &digest::STREEBOG_512] {
        let mut context = digest::Context::new(algorithm);
        context.update(&msg[..cut]);
        context.update(&msg[cut..]);
        let whole = digest::digest(algorithm, msg);
        assert_eq!(context.finish().as_ref(), whole.as_ref());
    }

    let mut iv = *iv;
    iv[0] &= 0x7f;
    let (aad, plaintext) = msg.split_at(cut);
    for algorithm in [&KUZNYECHIK_MGM, &MAGMA_MGM] {
        let key = LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap());
        let nonce = || Nonce::try_assume_unique_for_key(&iv[..algorithm.nonce_len()]).unwrap();
        let mut sealed = plaintext.to_vec();
        let result = key.seal_in_place_append_tag(nonce(), Aad::from(aad), &mut sealed);
        // RFC 9058 §4.1 refuses nothing to seal and nothing to authenticate.
        assert_eq!(result.is_ok(), !msg.is_empty());
        if msg.is_empty() {
            continue;
        }
        let mut forged = sealed.clone();
        forged[cut % sealed.len()] ^= 1;
        let opened = key.open_in_place(nonce(), Aad::from(aad), &mut sealed);
        assert_eq!(opened.unwrap(), plaintext);
        assert!(
            key.open_in_place(nonce(), Aad::from(aad), &mut forged)
                .is_err()
        );
    }

    for cipher in [BlockCipher::Kuznyechik, BlockCipher::Magma] {
        let iv = &iv[..cipher.block_len() / 2];
        let mut data = msg.to_vec();
        let mut stream = CtrAcpkm::new(cipher, key, iv, 64).unwrap();
        stream.apply(&mut data[..cut]).unwrap();
        stream.apply(&mut data[cut..]).unwrap();
        CtrAcpkm::new(cipher, key, iv, 64)
            .unwrap()
            .apply(&mut data)
            .unwrap();
        assert_eq!(data, msg);

        let keys: [u8; 64] = [*key, *key].concat().try_into().unwrap();
        let (mut wrapped, mut out) = (vec![0; msg.len() + 16], vec![0; msg.len()]);
        if let Ok(wrapped) = kexp15(cipher, &keys, iv, msg, &mut wrapped) {
            assert_eq!(kimp15(cipher, &keys, iv, wrapped, &mut out).unwrap(), msg);
        }
    }
}

fn curve(
    alg: &'static signature::GostParameters,
    ecdh: &'static agreement::Algorithm,
    d: &[u8; 64],
    msg: &[u8],
    junk: &[u8],
) {
    let public = agreement::UnparsedPublicKey::new(ecdh, junk);
    if let Ok(pair) = GostKeyPair::from_pkcs8(alg, junk) {
        let exported = pair.to_pkcs8().unwrap();
        let again = GostKeyPair::from_pkcs8(alg, exported.as_ref()).unwrap();
        assert_eq!(again.public_key().as_ref(), pair.public_key().as_ref());
    }
    let len = if format!("{alg:?}").contains("512") {
        64
    } else {
        32
    };
    let raw = GostKeyPair::from_private_key(alg, &d[..len]);
    let agreeing = PrivateKey::from_private_key(ecdh, &d[..len]);
    assert_eq!(raw.is_ok(), agreeing.is_ok());
    let (Ok(pair), Ok(ours)) = (raw, agreeing) else {
        return;
    };

    let key = UnparsedPublicKey::new(alg, pair.public_key().as_ref());
    let mut sig = pair.sign(msg).unwrap().as_ref().to_vec();
    key.verify(msg, &sig).unwrap();
    assert!(key.verify(msg, junk).is_err());
    let at = msg.len() % sig.len();
    sig[at] ^= 1;
    assert!(key.verify(msg, &sig).is_err());
    let _ = UnparsedPublicKey::new(alg, junk).verify(msg, &sig);

    let _ = agreement::agree(&ours, &public, (), |_| Ok(()));
    let theirs = PrivateKey::generate(ecdh).unwrap();
    let peer = |key: &PrivateKey| {
        agreement::UnparsedPublicKey::new(ecdh, key.compute_public_key().unwrap())
    };
    let (mut a, mut b) = ([0; 32], [0; 32]);
    let ukm = &junk[..junk.len().min(16)];
    let agreed = vko_256(&ours, &peer(&theirs), ukm, &mut a);
    assert_eq!(agreed, vko_256(&theirs, &peer(&ours), ukm, &mut b));
    assert_eq!(a, b);
}

fuzz_target!(
    |input: (u8, [[u8; 32]; 2], [u8; 16], u16, Vec<u8>, Vec<u8>)| {
        let (choice, d, iv, cut, msg, junk) = input;
        symmetric(&d[0], &iv, &msg, usize::from(cut) % (msg.len() + 1));
        let (alg, ecdh) = match choice % 7 {
            0 => (&signature::GOST_GC256A, &agreement::ECDH_GC256A),
            1 => (&signature::GOST_GC256B, &agreement::ECDH_GC256B),
            2 => (&signature::GOST_GC256C, &agreement::ECDH_GC256C),
            3 => (&signature::GOST_GC256D, &agreement::ECDH_GC256D),
            4 => (&signature::GOST_GC512A, &agreement::ECDH_GC512A),
            5 => (&signature::GOST_GC512B, &agreement::ECDH_GC512B),
            _ => (&signature::GOST_GC512C, &agreement::ECDH_GC512C),
        };
        curve(alg, ecdh, &d.concat().try_into().unwrap(), &msg, &junk);
    }
);
