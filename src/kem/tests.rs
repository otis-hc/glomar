use super::*;
use std::vec::Vec;

/// Whether the decapsulation key is the seed: every hybrid's, HQC's and
/// `FrodoKEM`'s are. ML-KEM's `dk` and NTRU Prime's secret key are not.
fn dk_is_seed(alg: &Algorithm) -> bool {
    matches!(
        alg.scheme,
        Scheme::XWing(_) | Scheme::MlKemEcdh(_) | Scheme::Hqc(_) | Scheme::Frodo(_)
    )
}

/// Every algorithm's keys serialize: the encoding buffers are sized from
/// [`ALL`], so this fails if an algorithm is missing from it.
#[test]
fn every_algorithm_serializes() {
    for alg in ALL {
        let dk = DecapsulationKey::generate(alg).unwrap();
        assert!(dk.key_bytes().is_ok(), "{alg:?}");
        assert!(
            dk.encapsulation_key().unwrap().key_bytes().is_ok(),
            "{alg:?}"
        );
    }
}

#[test]
fn round_trip_and_serialization() {
    for alg in ALL {
        let dk = DecapsulationKey::generate(alg).unwrap();
        let restored = DecapsulationKey::new(alg, dk.key_bytes().unwrap().as_ref()).unwrap();
        assert_eq!(restored.seed_bytes().is_ok(), dk_is_seed(alg));
        let reseeded = DecapsulationKey::from_seed(alg, &dk.seed_bytes().unwrap()).unwrap();
        assert_eq!(
            reseeded.key_bytes().unwrap().as_ref(),
            dk.key_bytes().unwrap().as_ref()
        );

        let ek_bytes = restored.encapsulation_key().unwrap().key_bytes().unwrap();
        let ek = EncapsulationKey::new(alg, ek_bytes.as_ref()).unwrap();
        let (ct, secret) = ek.encapsulate().unwrap();
        let decapsulated = dk.decapsulate(Ciphertext::from(ct.as_ref())).unwrap();
        assert_eq!(secret.as_ref(), decapsulated.as_ref());

        // A forged NIST-curve point fails outright; anything else gives a
        // different secret.
        let mut forged = Vec::from(ct.as_ref());
        let i = rand::random_range(0..forged.len());
        forged[i] ^= 1 << rand::random_range(0..8);
        let rejected = dk.decapsulate(Ciphertext::from(&forged[..]));
        assert!(rejected.is_err() || rejected.unwrap().as_ref() != secret.as_ref());
        assert!(dk.decapsulate(Ciphertext::from(&forged[1..])).is_err());
    }
}

/// draft-connolly-cfrg-xwing-kem-11's Appendix C, through the same
/// constructors as production: `sk` expands to `pk`, `eseed` encapsulates
/// to `ct` and `ss`, and decapsulation recovers `ss`.
#[test]
fn x_wing_known_answers() {
    let cases = crate::test_vectors::xwing();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let dk = DecapsulationKey::from_seed(&X_WING, &case.seed).unwrap();
        assert_eq!(dk.key_bytes().unwrap().as_ref(), case.sk);
        let ek = dk.encapsulation_key().unwrap();
        assert_eq!(ek.key_bytes().unwrap().as_ref(), case.pk);

        let ek = EncapsulationKey::new(&X_WING, &case.pk).unwrap();
        let (ct, ss) = ek.encapsulate_with(&case.eseed).unwrap();
        assert_eq!(ct.as_ref(), case.ct);
        assert_eq!(ss.as_ref(), case.ss);
        let decapsulated = dk.decapsulate(Ciphertext::from(&case.ct[..])).unwrap();
        assert_eq!(decapsulated.as_ref(), case.ss);
    }
}

/// draft-irtf-cfrg-concrete-hybrid-kems-03's Appendix A, through the same
/// constructors as production. Its MLKEM768-X25519 is X-Wing, so this also
/// checks X-Wing against a second source.
#[test]
fn concrete_hybrid_known_answers() {
    let cases = crate::test_vectors::concrete_hybrid_kems();
    assert_eq!(cases.len(), 30);
    for case in cases {
        let alg = match case.kem.as_str() {
            "MLKEM768-P256" => &ML_KEM_768_P256,
            "MLKEM768-X25519" => &X_WING,
            "MLKEM1024-P384" => &ML_KEM_1024_P384,
            other => panic!("{other}"),
        };
        let dk = DecapsulationKey::from_seed(alg, &case.seed).unwrap();
        assert_eq!(dk.key_bytes().unwrap().as_ref(), case.decapsulation_key);
        let ek = dk.encapsulation_key().unwrap();
        assert_eq!(ek.key_bytes().unwrap().as_ref(), case.encapsulation_key);

        let ek = EncapsulationKey::new(alg, &case.encapsulation_key).unwrap();
        let (ct, ss) = ek.encapsulate_with(&case.randomness).unwrap();
        assert_eq!(ct.as_ref(), case.ciphertext);
        assert_eq!(ss.as_ref(), case.shared_secret);
        let decapsulated = dk
            .decapsulate(Ciphertext::from(&case.ciphertext[..]))
            .unwrap();
        assert_eq!(decapsulated.as_ref(), case.shared_secret);
    }
}

/// A NIST-curve hybrid's point, in its key or its ciphertext, must be an
/// uncompressed point on the curve.
#[test]
fn hybrids_reject_invalid_points() {
    for alg in [&ML_KEM_768_P256, &ML_KEM_1024_P384] {
        let point_len = if alg == &ML_KEM_768_P256 { 65 } else { 97 };
        let dk = DecapsulationKey::generate(alg).unwrap();
        let mut ek = Vec::from(
            dk.encapsulation_key()
                .unwrap()
                .key_bytes()
                .unwrap()
                .as_ref(),
        );
        let (ct, _) = EncapsulationKey::new(alg, &ek)
            .unwrap()
            .encapsulate()
            .unwrap();
        let mut ct = Vec::from(ct.as_ref());

        let tag = ek.len() - point_len;
        ek[tag] = 0x02;
        assert!(EncapsulationKey::new(alg, &ek).is_err(), "{alg:?}");
        let tag = ct.len() - point_len;
        ct[tag] = 0x02;
        assert!(
            dk.decapsulate(Ciphertext::from(&ct[..])).is_err(),
            "{alg:?}"
        );
    }
}

#[test]
fn rejects_bad_keys() {
    assert!(DecapsulationKey::from_seed(&ML_KEM_768, &[0; 32]).is_err());
    let dk = DecapsulationKey::generate(&ML_KEM_512).unwrap();
    let mut bytes = Vec::from(dk.key_bytes().unwrap().as_ref());
    assert_eq!(
        DecapsulationKey::new(&ML_KEM_768, &bytes).unwrap_err(),
        KeyRejected::too_small()
    );
    // A bit of the embedded `ek` flips, so `H(ek)` no longer matches.
    bytes[800] ^= 1;
    assert!(DecapsulationKey::new(&ML_KEM_512, &bytes).is_err());

    // A 12-bit coefficient of `q` fails the modulus check, alone or as
    // X-Wing's `pk_M`.
    let mut ek = Vec::from(
        dk.encapsulation_key()
            .unwrap()
            .key_bytes()
            .unwrap()
            .as_ref(),
    );
    ek[0] = 0x01;
    ek[1] = (ek[1] & 0xf0) | 0x0d;
    assert!(EncapsulationKey::new(&ML_KEM_512, &ek).is_err());
    let x_wing = DecapsulationKey::generate(&X_WING).unwrap();
    let mut pk = Vec::from(
        x_wing
            .encapsulation_key()
            .unwrap()
            .key_bytes()
            .unwrap()
            .as_ref(),
    );
    pk[0] = 0x01;
    pk[1] = (pk[1] & 0xf0) | 0x0d;
    assert!(EncapsulationKey::new(&X_WING, &pk).is_err());

    // The same `ek` inside a `dk`, with the hash fixed up to match.
    let mut bytes = Vec::from(dk.key_bytes().unwrap().as_ref());
    let (_, inner) = bytes.split_at_mut(768);
    let (inner, h) = inner.split_at_mut(800);
    inner.copy_from_slice(&ek);
    h[..32].copy_from_slice(&crate::keccak::sponge::sha3_256(&[&ek]));
    assert!(DecapsulationKey::new(&ML_KEM_512, &bytes).is_err());

    // NTRU Prime: the public key inside the secret key must match its
    // cached hash, and a public key must be canonical.
    let dk = DecapsulationKey::generate(&SNTRUP_761).unwrap();
    let mut sk = Vec::from(dk.key_bytes().unwrap().as_ref());
    sk[382 + rand::random_range(0..1158)] ^= 1;
    assert!(DecapsulationKey::new(&SNTRUP_761, &sk).is_err());
    assert!(EncapsulationKey::new(&SNTRUP_761, &[0xff; 1158]).is_err());

    // HQC: `s`'s bits past `n` must be clear.
    assert!(EncapsulationKey::new(&HQC_1, &[0xff; 2241]).is_err());
}
