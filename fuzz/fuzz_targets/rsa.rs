//! Differential: RSA against `ring` (signatures) and `aws-lc-rs`
//! (encryption, encodings), on two fixed keys (2048 and 3072 bits,
//! `common/rsa_*.pk8`, from `openssl genpkey`). Each input takes one branch.
//!
//! Signatures:
//! - the PKCS#8 document, or the PKCS#1 `RSAPrivateKey` inside it, with
//!   arbitrary bytes changed is accepted by both or neither, with the same
//!   public key, and then PKCS#1 v1.5 signing agrees: byte-identical
//!   signatures, or both fail (a changed `dP`, `dQ` passes both parsers and
//!   fails both self-checks); an accepted key re-exports to a PKCS#8 that
//!   parses back to it;
//! - `ring`'s signature, the message and the public key with arbitrary bytes
//!   changed verify for both or neither, under every verification algorithm;
//! - our signatures verify under `ring` exactly when `ring`'s own do.
//!
//! Encryption, under OAEP with every hash or PKCS#1 v1.5:
//! - the fixed keys export to the same PKCS#8 and `SubjectPublicKeyInfo`;
//!   the latter with arbitrary bytes changed is accepted by both or neither,
//!   and then re-exports identically;
//! - each side decrypts the other's ciphertext of the message;
//! - `aws-lc-rs`'s ciphertext and the label with arbitrary bytes changed
//!   decrypt to the same message for both, or fail for both, except that
//!   for PKCS#1 v1.5 padding `aws-lc-rs` rejects, ours rejects implicitly:
//!   the same synthetic message on every call;
//! - PKCS#1 v1.5 `decrypt_session_key` agrees with `aws-lc-rs`'s decryption
//!   when the message is as long as the buffer, and otherwise leaves the
//!   buffer untouched.

#![no_main]

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa as lc;
use ring::signature as theirs;
use tachyon_crypto::encoding::AsDer as _;
use tachyon_crypto::rand::SystemRandom;
use tachyon_crypto::rsa;
use tachyon_crypto::signature::{self as ours, KeyPair as _};

const KEYS: [&[u8]; 2] = [
    include_bytes!("common/rsa_2048.pk8"),
    include_bytes!("common/rsa_3072.pk8"),
];

/// Where the `RSAPrivateKey` starts in both `KEYS`: after the PKCS#8
/// version, `AlgorithmIdentifier` and the `OCTET STRING` header.
const RSA_PRIVATE_KEY_OFFSET: usize = 26;

/// The `AlgorithmIdentifier` in both keys' `SubjectPublicKeyInfo`.
const ALGORITHM_IDENTIFIER: core::ops::Range<usize> = 4..19;

type Algorithms = (
    &'static ours::RsaParameters,
    &'static theirs::RsaParameters,
    Option<(
        &'static ours::RsaSignatureEncoding,
        &'static dyn theirs::RsaEncoding,
    )>,
);

const ALGORITHMS: [Algorithms; 11] = [
    (
        &ours::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        &theirs::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        None,
    ),
    (
        &ours::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        &theirs::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        None,
    ),
    (
        &ours::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        &theirs::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        Some((&ours::RSA_PKCS1_SHA256, &theirs::RSA_PKCS1_SHA256)),
    ),
    (
        &ours::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        &theirs::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        Some((&ours::RSA_PKCS1_SHA512, &theirs::RSA_PKCS1_SHA512)),
    ),
    (
        &ours::RSA_PKCS1_2048_8192_SHA256,
        &theirs::RSA_PKCS1_2048_8192_SHA256,
        Some((&ours::RSA_PKCS1_SHA256, &theirs::RSA_PKCS1_SHA256)),
    ),
    (
        &ours::RSA_PKCS1_2048_8192_SHA384,
        &theirs::RSA_PKCS1_2048_8192_SHA384,
        Some((&ours::RSA_PKCS1_SHA384, &theirs::RSA_PKCS1_SHA384)),
    ),
    (
        &ours::RSA_PKCS1_2048_8192_SHA512,
        &theirs::RSA_PKCS1_2048_8192_SHA512,
        Some((&ours::RSA_PKCS1_SHA512, &theirs::RSA_PKCS1_SHA512)),
    ),
    (
        &ours::RSA_PKCS1_3072_8192_SHA384,
        &theirs::RSA_PKCS1_3072_8192_SHA384,
        Some((&ours::RSA_PKCS1_SHA384, &theirs::RSA_PKCS1_SHA384)),
    ),
    (
        &ours::RSA_PSS_2048_8192_SHA256,
        &theirs::RSA_PSS_2048_8192_SHA256,
        Some((&ours::RSA_PSS_SHA256, &theirs::RSA_PSS_SHA256)),
    ),
    (
        &ours::RSA_PSS_2048_8192_SHA384,
        &theirs::RSA_PSS_2048_8192_SHA384,
        Some((&ours::RSA_PSS_SHA384, &theirs::RSA_PSS_SHA384)),
    ),
    (
        &ours::RSA_PSS_2048_8192_SHA512,
        &theirs::RSA_PSS_2048_8192_SHA512,
        Some((&ours::RSA_PSS_SHA512, &theirs::RSA_PSS_SHA512)),
    ),
];

/// `None` is PKCS#1 v1.5.
const PADDINGS: [Option<(&rsa::OaepAlgorithm, &lc::OaepAlgorithm)>; 5] = [
    Some((&rsa::OAEP_SHA1_MGF1SHA1, &lc::OAEP_SHA1_MGF1SHA1)),
    Some((&rsa::OAEP_SHA256_MGF1SHA256, &lc::OAEP_SHA256_MGF1SHA256)),
    Some((&rsa::OAEP_SHA384_MGF1SHA384, &lc::OAEP_SHA384_MGF1SHA384)),
    Some((&rsa::OAEP_SHA512_MGF1SHA512, &lc::OAEP_SHA512_MGF1SHA512)),
    None,
];

type Edits = Vec<(u16, u8)>;

/// XORs each `(position, mask)` into `bytes`, positions taken modulo its
/// length.
fn bend(bytes: &[u8], edits: &[(u16, u8)]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for &(at, mask) in edits {
        let len = out.len();
        if len > 0 {
            out[usize::from(at) % len] ^= mask;
        }
    }
    out
}

fn same<T: PartialEq, E, F>(ours: &Result<T, E>, theirs: &Result<T, F>) -> bool {
    match (ours, theirs) {
        (Ok(a), Ok(b)) => a == b,
        (Err(_), Err(_)) => true,
        _ => false,
    }
}

type Input = (bool, u8, Vec<u8>, Vec<u8>, Edits, Edits, Edits, Edits);

libfuzzer_sys::fuzz_target!(|input: Input| {
    let (large, choice, msg, label, a, b, c, d) = input;
    let pkcs8 = KEYS[usize::from(large)];
    match choice >> 7 {
        0 => signatures(pkcs8, choice, &msg, &a, &b, &c, &d),
        _ => encryption(pkcs8, choice, &msg, &label, &a, &b, &c),
    }
});

fn signatures(
    pkcs8: &[u8],
    choice: u8,
    msg: &[u8],
    key_edits: &[(u16, u8)],
    sig_edits: &[(u16, u8)],
    msg_edits: &[(u16, u8)],
    public_edits: &[(u16, u8)],
) {
    let (rng, ring_rng) = (SystemRandom::new(), ring::rand::SystemRandom::new());
    let (verify, ring_verify, encodings) = ALGORITHMS[usize::from(choice) % ALGORITHMS.len()];

    let parsed = if choice & 0x40 == 0 {
        let bent = bend(pkcs8, key_edits);
        (
            ours::RsaKeyPair::from_pkcs8(&bent),
            theirs::RsaKeyPair::from_pkcs8(&bent),
        )
    } else {
        let bent = bend(&pkcs8[RSA_PRIVATE_KEY_OFFSET..], key_edits);
        (
            ours::RsaKeyPair::from_der(&bent),
            theirs::RsaKeyPair::from_der(&bent),
        )
    };
    match parsed {
        (Ok(ours), Ok(ring_key)) => {
            assert_eq!(ours.public_key().as_ref(), ring_key.public().as_ref());
            let exported = ours.as_der().unwrap();
            let reparsed = ours::RsaKeyPair::from_pkcs8(exported.as_ref()).unwrap();
            assert_eq!(reparsed.public_key().as_ref(), ours.public_key().as_ref());
            let len = ours.public_modulus_len();
            let (mut sig, mut ring_sig) = (vec![0; len], vec![0; len]);
            let signed = ours.sign(&ours::RSA_PKCS1_SHA256, &rng, msg, &mut sig);
            let ring_signed =
                ring_key.sign(&theirs::RSA_PKCS1_SHA256, &ring_rng, msg, &mut ring_sig);
            assert_eq!(signed.is_ok(), ring_signed.is_ok(), "signing");
            if signed.is_ok() {
                assert_eq!(sig, ring_sig);
            }
        }
        (Err(_), Err(_)) => {}
        // Our trial private operation rejects at import what `ring` rejects
        // at the first signature.
        (Err(_), Ok(ring_key)) => {
            let mut ring_sig = vec![0; ring_key.public().modulus_len()];
            assert!(
                ring_key
                    .sign(&theirs::RSA_PKCS1_SHA256, &ring_rng, msg, &mut ring_sig)
                    .is_err(),
                "key acceptance"
            );
        }
        (a, b) => panic!("key acceptance: ours {a:?}, ring's {b:?}"),
    }

    let (key, ring_key) = (
        ours::RsaKeyPair::from_pkcs8(pkcs8).expect("common/rsa_*.pk8: not a PKCS#8 key"),
        theirs::RsaKeyPair::from_pkcs8(pkcs8).expect("common/rsa_*.pk8: not a PKCS#8 key"),
    );
    let public_key = key.public_key().as_ref();
    let mut ring_sig = vec![0; key.public_modulus_len()];
    if let Some((encoding, ring_encoding)) = encodings {
        ring_key
            .sign(ring_encoding, &ring_rng, msg, &mut ring_sig)
            .unwrap();
        let mut sig = vec![0; key.public_modulus_len()];
        key.sign(encoding, &rng, msg, &mut sig).unwrap();
        // The algorithm's minimum modulus may exceed the key's; then all four
        // verdicts are rejections.
        let ring_peer = theirs::UnparsedPublicKey::new(ring_verify, public_key);
        let expected = ring_peer.verify(msg, &ring_sig).is_ok();
        assert_eq!(
            ring_peer.verify(msg, &sig).is_ok(),
            expected,
            "ring on ours"
        );
        assert_eq!(
            ours::UnparsedPublicKey::new(verify, public_key)
                .verify(msg, &sig)
                .is_ok(),
            expected,
            "ours on ours"
        );
    }
    let (sig, msg, public_key) = (
        bend(&ring_sig, sig_edits),
        bend(msg, msg_edits),
        bend(public_key, public_edits),
    );
    assert_eq!(
        ours::UnparsedPublicKey::new(verify, &public_key)
            .verify(&msg, &sig)
            .is_ok(),
        theirs::UnparsedPublicKey::new(ring_verify, &public_key)
            .verify(&msg, &sig)
            .is_ok(),
        "verification"
    );
}

fn encryption(
    pkcs8: &[u8],
    choice: u8,
    msg: &[u8],
    label: &[u8],
    spki_edits: &[(u16, u8)],
    ct_edits: &[(u16, u8)],
    label_edits: &[(u16, u8)],
) {
    let key = rsa::PrivateDecryptingKey::from_pkcs8(pkcs8).unwrap();
    let lc_key = lc::PrivateDecryptingKey::from_pkcs8(pkcs8).unwrap();
    assert_eq!(
        key.as_der().unwrap().as_ref(),
        lc_key.as_der().unwrap().as_ref()
    );
    let spki = key.public_key().as_der().unwrap();
    assert_eq!(
        spki.as_ref(),
        lc_key.public_key().as_der().unwrap().as_ref()
    );

    let bent = bend(spki.as_ref(), spki_edits);
    match (
        rsa::PublicEncryptingKey::from_der(&bent),
        lc::PublicEncryptingKey::from_der(&bent),
    ) {
        (Ok(ours), Ok(theirs)) => assert_eq!(
            ours.as_der().unwrap().as_ref(),
            theirs.as_der().unwrap().as_ref()
        ),
        (Err(_), Err(_)) => {}
        // RFC 3279 §2.3.1: the parameters MUST be NULL; `aws-lc-rs` takes
        // any tag there.
        (Err(_), Ok(_)) if bent[ALGORITHM_IDENTIFIER] != spki.as_ref()[ALGORITHM_IDENTIFIER] => {}
        (a, b) => panic!("public key acceptance of {bent:02x?}: ours {a:?}, aws-lc-rs's {b:?}"),
    }

    let (public, lc_public) = (key.public_key(), lc_key.public_key());
    let k = key.key_size_bytes();
    let (mut ct, mut lc_ct, mut out) = (vec![0; k], vec![0; k], vec![0; k]);
    let bent_label = bend(label, label_edits);
    match PADDINGS[usize::from(choice) % PADDINGS.len()] {
        Some((alg, lc_alg)) => {
            let (ours, theirs) = (
                rsa::OaepPrivateDecryptingKey::new(key).unwrap(),
                lc::OaepPrivateDecryptingKey::new(lc_key).unwrap(),
            );
            let (ours_public, theirs_public) = (
                rsa::OaepPublicEncryptingKey::new(public).unwrap(),
                lc::OaepPublicEncryptingKey::new(lc_public).unwrap(),
            );
            let msg = &msg[..msg.len().min(ours_public.max_plaintext_size(alg))];
            let label = Some(label);
            let ct = ours_public.encrypt(alg, msg, &mut ct, label).unwrap();
            let lc_ct = theirs_public
                .encrypt(lc_alg, msg, &mut lc_ct, label)
                .unwrap();
            assert_eq!(theirs.decrypt(lc_alg, ct, &mut out, label).unwrap(), msg);
            assert_eq!(ours.decrypt(alg, lc_ct, &mut out, label).unwrap(), msg);

            let bent = bend(lc_ct, ct_edits);
            let mut lc_out = vec![0; k];
            let label = Some(bent_label.as_slice());
            assert!(
                same(
                    &ours
                        .decrypt(alg, &bent, &mut out, label)
                        .map(|m| m.to_vec()),
                    &theirs
                        .decrypt(lc_alg, &bent, &mut lc_out, label)
                        .map(|m| m.to_vec()),
                ),
                "OAEP decryption"
            );
        }
        None => {
            let (ours, theirs) = (
                rsa::Pkcs1PrivateDecryptingKey::new(key).unwrap(),
                lc::Pkcs1PrivateDecryptingKey::new(lc_key).unwrap(),
            );
            let (ours_public, theirs_public) = (
                rsa::Pkcs1PublicEncryptingKey::new(public).unwrap(),
                lc::Pkcs1PublicEncryptingKey::new(lc_public).unwrap(),
            );
            let msg = &msg[..msg.len().min(ours_public.max_plaintext_size())];
            let ct = ours_public.encrypt(msg, &mut ct).unwrap();
            let lc_ct = theirs_public.encrypt(msg, &mut lc_ct).unwrap();
            assert_eq!(theirs.decrypt(ct, &mut out).unwrap(), msg);
            assert_eq!(ours.decrypt(lc_ct, &mut out).unwrap(), msg);

            let bent = bend(lc_ct, ct_edits);
            let mut lc_out = vec![0; k];
            let expected = theirs.decrypt(&bent, &mut lc_out).map(|m| m.to_vec());
            // Implicit rejection: where `aws-lc-rs` rejects the padding, ours
            // returns a synthetic message, the same one every time. Ours fails
            // only on public facts (length, range), which fail `aws-lc-rs` too.
            let decrypted = ours.decrypt(&bent, &mut out).map(|m| m.to_vec());
            match &expected {
                Ok(m) => assert_eq!(decrypted.as_ref().ok(), Some(m), "PKCS#1 v1.5 decryption"),
                Err(_) => assert_eq!(
                    decrypted,
                    ours.decrypt(&bent, &mut out).map(|m| m.to_vec()),
                    "PKCS#1 v1.5 implicit rejection"
                ),
            }

            // `label` stands in for the caller's random session key.
            let mut session_key = label[..label.len().min(msg.len())].to_vec();
            let before = session_key.clone();
            // Fails only on the ciphertext's range, which fails `aws-lc-rs` too.
            if ours.decrypt_session_key(&bent, &mut session_key).is_err() {
                assert!(expected.is_err(), "session key range");
            }
            match expected {
                Ok(m) if m.len() == session_key.len() => assert_eq!(session_key, m),
                _ => assert_eq!(session_key, before, "session key"),
            }
        }
    }
}
