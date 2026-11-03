use super::*;
use crate::test_vectors::{self, hex};
use std::vec::Vec;

/// Every base- and PSK-mode vector: decapsulation gives its shared secret,
/// each encryption seals from it and opens under its sequence number, and
/// each export matches. Encapsulation draws its own key, so the round trip
/// covers it.
#[test]
fn opens_and_exports_test_vectors() {
    // The authenticated modes aside, every RFC 9180 vector is ours.
    assert_eq!(check_vectors("cfrg-hpke"), 64);
    // Every post-quantum KEM, and DHKEMs with every SHA-3 KDF.
    assert_eq!(check_vectors("hpke-pq"), 13);
}

/// Checks every vector in `dir` whose mode and suite are ours, and returns
/// how many that was.
fn check_vectors(dir: &str) -> usize {
    let vectors = test_vectors::hpke(dir);
    let mut checked = 0;
    for vector in vectors.as_array().unwrap() {
        let field = |key: &str| hex(vector[key].as_str().unwrap());
        let id = |key: &str| u16::try_from(vector[key].as_u64().unwrap()).unwrap();
        let (Some(kem), Some(kdf), Some(aead)) = (
            Kem::from_id(id("kem_id")),
            Kdf::from_id(id("kdf_id")),
            Aead::from_id(id("aead_id")),
        ) else {
            continue;
        };
        let psk_field = |key: &str| vector[key].as_str().map_or_else(Vec::new, hex);
        let (psk_key, psk_id) = (psk_field("psk"), psk_field("psk_id"));
        let psk = match vector["mode"].as_u64().unwrap() {
            0 => None,
            1 => Some(Psk::new(&psk_key, &psk_id).unwrap()),
            _ => continue,
        };

        let suite = Suite::new(kem, kdf, aead);
        let shared_secret = kem.decap(&field("enc"), &field("skRm")).unwrap();
        assert_eq!(shared_secret.as_ref(), field("shared_secret"), "{suite:?}");
        let context =
            key_schedule::key_schedule(suite, shared_secret.as_ref(), &field("info"), psk);
        let mut sender = SenderContext(context.unwrap());
        let mut recipient = suite
            .setup_recipient(&field("enc"), &field("skRm"), &field("info"), psk)
            .unwrap();
        for encryption in vector["encryptions"].as_array().unwrap() {
            let field = |key: &str| hex(encryption[key].as_str().unwrap());
            let mut sealed = field("pt");
            sender
                .seal_in_place_append_tag(&field("aad"), &mut sealed)
                .unwrap();
            assert_eq!(sealed, field("ct"), "{suite:?}");
            let mut in_out = field("ct");
            let plaintext = recipient.open_in_place(&field("aad"), &mut in_out).unwrap();
            assert_eq!(plaintext, field("pt"));
        }
        for export in vector["exports"].as_array().unwrap() {
            let expected = hex(export["exported_value"].as_str().unwrap());
            let mut out = std::vec![0; usize::try_from(export["L"].as_u64().unwrap()).unwrap()];
            let context = hex(export["exporter_context"].as_str().unwrap());
            recipient.export(&context, &mut out).unwrap();
            assert_eq!(out, expected);
        }
        checked += 1;
    }
    checked
}

#[test]
fn identifiers_are_unique() {
    assert!(
        Kem::ALL
            .into_iter()
            .all(|x| Kem::from_id(x.id()) == Some(x))
    );
    assert!(
        Kdf::ALL
            .into_iter()
            .all(|x| Kdf::from_id(x.id()) == Some(x))
    );
    assert!(
        Aead::ALL
            .into_iter()
            .all(|x| Aead::from_id(x.id()) == Some(x))
    );
}

/// Every suite, both modes: each side seals and opens over several sequence
/// numbers, a forged ciphertext fails without using one up, both sides
/// export the same secret, and a wrong PSK fails to open.
#[test]
fn round_trips_every_suite() {
    for (kem, kdf, aead) in Kem::ALL
        .into_iter()
        .flat_map(|kem| Kdf::ALL.map(|kdf| (kem, kdf)))
        .flat_map(|(kem, kdf)| Aead::ALL.map(|aead| (kem, kdf, aead)))
    {
        let suite = Suite::new(kem, kdf, aead);
        let (public_key, private_key) = suite.generate_key_pair().unwrap();
        let (info, psk_key, psk_id) = (random(0..64), random(32..64), random(1..16));
        let psk = Psk::new(&psk_key, &psk_id).unwrap();

        for psk in [None, Some(psk)] {
            let (enc, mut sender) = suite.setup_sender(public_key.as_ref(), &info, psk).unwrap();
            let mut recipient = suite
                .setup_recipient(enc.as_ref(), private_key.as_ref(), &info, psk)
                .unwrap();

            let exporter_context = random(0..64);
            let (mut sent, mut received) = ([0; 48], [0; 48]);
            sender.export(&exporter_context, &mut sent).unwrap();
            recipient.export(&exporter_context, &mut received).unwrap();
            assert_eq!(sent, received, "{suite:?}");

            if aead == Aead::ExportOnly {
                assert!(
                    sender
                        .seal_in_place_append_tag(&[], &mut Vec::new())
                        .is_err()
                );
                continue;
            }
            for _ in 0..rand::random_range(1..4) {
                let (aad, plaintext) = (random(0..64), random(0..256));
                let mut ciphertext = plaintext.clone();
                sender
                    .seal_in_place_append_tag(&aad, &mut ciphertext)
                    .unwrap();

                let mut forged = ciphertext.clone();
                let i = rand::random_range(0..forged.len());
                forged[i] ^= 1 << rand::random_range(0..8);
                assert!(recipient.open_in_place(&aad, &mut forged).is_err());

                let opened = recipient.open_in_place(&aad, &mut ciphertext).unwrap();
                assert_eq!(opened, plaintext, "{suite:?}");
            }
        }

        let (enc, sender) = suite
            .setup_sender(public_key.as_ref(), &info, Some(psk))
            .unwrap();
        let other_key = random(32..64);
        let wrong = Psk::new(&other_key, &psk_id).unwrap();
        let recipient = suite
            .setup_recipient(enc.as_ref(), private_key.as_ref(), &info, Some(wrong))
            .unwrap();
        let (mut sent, mut received) = ([0; 32], [0; 32]);
        sender.export(&[], &mut sent).unwrap();
        recipient.export(&[], &mut received).unwrap();
        assert_ne!(sent, received, "{suite:?}");
    }
}

/// The base-mode vector of draft-wahby-cfrg-hpke-kem-secp256k1-01 §B.1.1.
#[test]
fn secp256k1_decaps_draft_vector() {
    let enc = hex(
        "04591775168f328a2adbcb887acd287d55a1025d7d2b15e1937278a5efd1d48b19\
         c00cf07559320e6d278a71c9e58bae5d9ab041d7905c66291f4d08459c946e18",
    );
    let sk_rm = hex("a795c287c132154a8b96dc81dc8b4e2f02bbbad78dab0567b59db1d1540751f6");
    let shared_secret = Kem::DhKemSecp256k1.decap(&enc, &sk_rm).unwrap();
    assert_eq!(
        shared_secret.as_ref(),
        hex("7eabf4bab973fc9cc8b3bb2fdaa4d7f154309c31d11214cc48b4a8f3d65236f7")
    );
}

/// A DHKEM point in any form but `SerializePublicKey`'s, uncompressed, is
/// rejected on both sides: it enters `kem_context` as given.
#[test]
fn dhkem_rejects_other_point_encodings() {
    let kems = [
        Kem::DhKemP256,
        Kem::DhKemP384,
        Kem::DhKemP521,
        Kem::DhKemSecp256k1,
    ];
    let suite = Suite::new(
        kems[rand::random_range(0..kems.len())],
        Kdf::HkdfSha256,
        Aead::Aes128Gcm,
    );
    let (public_key, private_key) = suite.generate_key_pair().unwrap();
    let (enc, _) = suite.setup_sender(public_key.as_ref(), &[], None).unwrap();
    for point in [public_key.as_ref(), enc.as_ref()] {
        let (x, y) = point[1..].split_at(point.len() >> 1);
        let parity = y[y.len() - 1] & 1;
        let compressed = [&[0x02 | parity], x].concat();
        let hybrid = [&[0x06 | parity], &point[1..]].concat();
        for other in [compressed, hybrid] {
            assert!(suite.setup_sender(&other, &[], None).is_err());
            assert!(
                suite
                    .setup_recipient(&other, private_key.as_ref(), &[], None)
                    .is_err()
            );
        }
    }
}

/// The last sequence number seals and opens; then both sides stop, before
/// a nonce could repeat.
#[test]
fn sequence_numbers_run_out() {
    let suite = Suite::new(Kem::DhKemX25519, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    let (public_key, private_key) = suite.generate_key_pair().unwrap();
    let (enc, mut sender) = suite.setup_sender(public_key.as_ref(), &[], None).unwrap();
    let mut recipient = suite
        .setup_recipient(enc.as_ref(), private_key.as_ref(), &[], None)
        .unwrap();
    (sender.0.seq, recipient.0.seq) = (u64::MAX - 1, u64::MAX - 1);

    let plaintext = random(0..64);
    let mut message = plaintext.clone();
    sender.seal_in_place_append_tag(&[], &mut message).unwrap();
    assert_eq!(
        recipient.open_in_place(&[], &mut message).unwrap(),
        plaintext
    );
    assert!(
        sender
            .seal_in_place_append_tag(&[], &mut Vec::new())
            .is_err()
    );
    assert!(recipient.open_in_place(&[], &mut message).is_err());
}

fn random(len: core::ops::Range<usize>) -> Vec<u8> {
    (0..rand::random_range(len))
        .map(|_| rand::random())
        .collect()
}
