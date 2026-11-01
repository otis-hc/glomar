use super::*;
use crate::platform::dit;
use crate::test_vectors::{Acvp, hex, hex_array, wycheproof};
use ring::signature::{ED25519 as RING_ED25519, Ed25519KeyPair as RingKeyPair, UnparsedPublicKey};

fn ring_verifies(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&RING_ED25519, public_key)
        .verify(msg, sig)
        .is_ok()
}

fn verify_all(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Option<bool> {
    let (Ok(public_key), Ok(sig)) = (
        <&[u8; 32]>::try_from(public_key),
        <&[u8; 64]>::try_from(sig),
    ) else {
        return None;
    };
    Some(verify(public_key, msg, sig))
}

/// Wycheproof `ed25519_test.json`: valid cases verify, invalid ones do not,
/// and "acceptable" ones (where implementations legitimately differ) behave
/// exactly like `ring`, but for small-order keys and `R`, which we reject.
#[test]
fn wycheproof_vectors() {
    let json = wycheproof("ed25519_test");
    let mut count = 0;
    for group in json["testGroups"].as_array().unwrap() {
        let public_key = hex(group["publicKey"]["pk"].as_str().unwrap());
        for t in group["tests"].as_array().unwrap() {
            let msg = hex(t["msg"].as_str().unwrap());
            let sig = hex(t["sig"].as_str().unwrap());
            let ours = verify_all(&public_key, &msg, &sig).unwrap_or(false);
            let expected = match t["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                _ => {
                    ring_verifies(&public_key, &msg, &sig)
                        && !has_small_order_part(&public_key, &sig)
                }
            };
            assert_eq!(ours, expected, "tcId {} ({})", t["tcId"], t["comment"]);
            count += 1;
        }
    }
    assert_eq!(count, 210);
}

fn has_small_order_part(public_key: &[u8], sig: &[u8]) -> bool {
    let small = |encoded: &[u8]| {
        <&[u8; 32]>::try_from(encoded)
            .ok()
            .and_then(decode_affine)
            .is_some_and(|point| Point::from_affine(point).has_small_order())
    };
    small(public_key) || small(&sig[..32])
}

/// NIST ACVP `EdDSA` (FIPS 186-5), pure Ed25519 groups: key generation,
/// signature verification, and the server's signatures from `SigGen`.
#[test]
fn acvp_eddsa() {
    let is_pure_ed25519 = |g: &serde_json::Value| g["curve"] == "ED-25519" && g["preHash"] != true;

    let mut keygen = 0;
    let set = Acvp::load("EDDSA-KeyGen-1.0");
    for case in set
        .cases()
        .into_iter()
        .filter(|c| c.group["curve"] == "ED-25519")
    {
        let seed = hex_array::<32>(case.expected["d"].as_str().unwrap());
        let q = hex_array::<32>(case.expected["q"].as_str().unwrap());
        assert_eq!(
            ExpandedSecret::from_seed(&seed, &dit::enable()).public_key(&dit::enable()),
            q
        );
        keygen += 1;
    }

    let mut sigver = 0;
    let set = Acvp::load("EDDSA-SigVer-1.0");
    for case in set.cases().into_iter().filter(|c| is_pure_ed25519(c.group)) {
        let ours = verify_all(
            &hex(case.test["q"].as_str().unwrap()),
            &hex(case.test["message"].as_str().unwrap()),
            &hex(case.test["signature"].as_str().unwrap()),
        );
        assert_eq!(
            ours,
            Some(case.expected["testPassed"] == true),
            "tcId {}",
            case.test["tcId"]
        );
        sigver += 1;
    }

    // SigGen gives the server's public key but not its seed: its signatures
    // must verify.
    let set = Acvp::load("EDDSA-SigGen-1.0");
    let mut siggen = 0;
    for case in set
        .cases()
        .into_iter()
        .filter(|c| is_pure_ed25519(c.group) && c.test.get("context").is_none())
    {
        let ok = verify_all(
            &hex(case.expected_group["q"].as_str().unwrap()),
            &hex(case.test["message"].as_str().unwrap()),
            &hex(case.expected["signature"].as_str().unwrap()),
        );
        assert_eq!(ok, Some(true), "tcId {}", case.test["tcId"]);
        siggen += 1;
    }
    assert!(
        keygen > 0 && sigver > 0 && siggen > 0,
        "{keygen} {sigver} {siggen}"
    );
}

/// Keys and signatures agree with `ring` and `ed25519-dalek` on random seeds
/// and messages (Ed25519 signing is deterministic), and each library accepts
/// the others' signatures.
#[test]
fn matches_ring_and_dalek() {
    use ed25519_dalek::Signer as _;
    for _ in 0..32 {
        let seed: [u8; 32] = rand::random();
        let msg: std::vec::Vec<u8> = (0..rand::random_range(0..300))
            .map(|_| rand::random())
            .collect();

        let dalek = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_key = dalek.verifying_key().to_bytes();
        let signature = dalek.sign(&msg).to_bytes();
        let ring_key = RingKeyPair::from_seed_unchecked(&seed).unwrap();
        assert_eq!(
            ring::signature::KeyPair::public_key(&ring_key).as_ref(),
            public_key
        );
        assert_eq!(ring_key.sign(&msg).as_ref(), signature);

        let secret = ExpandedSecret::from_seed(&seed, &dit::enable());
        assert_eq!(secret.public_key(&dit::enable()), public_key);
        assert_eq!(secret.sign(&public_key, &msg, &dit::enable()), signature);
        assert_eq!(verify_all(&public_key, &msg, &signature), Some(true));
        assert!(ring_verifies(&public_key, &msg, &signature));
    }
}

/// Random corruptions of a valid signature or key are judged exactly like
/// `ring`, except where `ring` accepts a non-canonical key encoding that RFC
/// 8032 §5.1.3 rejects.
#[test]
fn verify_agrees_with_ring() {
    for _ in 0..256 {
        let seed: [u8; 32] = rand::random();
        let msg: [u8; 16] = rand::random();
        let secret = ExpandedSecret::from_seed(&seed, &dit::enable());
        let mut public_key = secret.public_key(&dit::enable());
        let mut sig = secret.sign(&public_key, &msg, &dit::enable());

        let bit = rand::random_range(0..96 * 8);
        let target = if bit < 512 {
            &mut sig[bit >> 3]
        } else {
            &mut public_key[(bit - 512) >> 3]
        };
        *target ^= 1 << (bit & 7);

        let ours = verify_all(&public_key, &msg, &sig).unwrap();
        if ours != ring_verifies(&public_key, &msg, &sig) {
            assert!(
                decode_affine(&public_key).is_none(),
                "unexplained divergence"
            );
        }
    }
}

/// The documented divergence: `ring` decodes the non-canonical encoding
/// `p + 1` of the identity point (y = 1); RFC 8032 §5.1.3 and we reject it.
/// With the identity as the key, any `(R, S) = ([S]B, S)` verifies in `ring`.
#[test]
fn rejects_non_canonical_public_key() {
    let mut p_plus_one = [0xff; 32];
    p_plus_one[0] = 0xee;
    p_plus_one[31] = 0x7f;

    let s: [u8; 32] = core::array::from_fn(|i| if i == 0 { 7 } else { 0 });
    let r = Point::mul_base(Scalar::from_bytes_mod_order(&s)).encode();
    let sig: std::vec::Vec<u8> = r.iter().chain(&s).copied().collect();

    assert!(ring_verifies(&p_plus_one, b"any", &sig));
    assert_eq!(verify_all(&p_plus_one, b"any", &sig), Some(false));
}

/// The eight canonical encodings of points of small order.
fn small_order_points() -> [[u8; 32]; 8] {
    let order_8 =
        hex_array::<32>("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05");
    let other_8 =
        hex_array::<32>("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut minus_one = [0xff; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    let order_4 = [0; 32];
    let signed = |mut point: [u8; 32]| {
        point[31] |= 0x80;
        point
    };
    [
        identity,
        minus_one,
        order_4,
        signed(order_4),
        order_8,
        signed(order_8),
        other_8,
        signed(other_8),
    ]
}

/// Small-order `A` and `R` are rejected where `ring` accepts them: under the
/// identity as key `(identity, 0)` verifies for every message, and the owner
/// of a real key can sign without a nonce through `R = identity`.
#[test]
fn rejects_small_order_key_and_r() {
    let msg: [u8; 16] = rand::random();
    let points = small_order_points();
    for point in points {
        assert!(decode_affine(&point).is_some_and(|p| Point::from_affine(p).has_small_order()));
    }
    for a in points {
        for r in points {
            let sig = [r, [0; 32]].concat();
            assert_eq!(verify_all(&a, &msg, &sig), Some(false));
        }
    }
    let identity_sig = [points[0], [0; 32]].concat();
    assert!(ring_verifies(&points[0], &msg, &identity_sig));

    let seed: [u8; 32] = rand::random();
    let secret = ExpandedSecret::from_seed(&seed, &dit::enable());
    let public_key = secret.public_key(&dit::enable());
    let k = Scalar::from_bytes_wide(&sha512(&[&points[0], &public_key, &msg]));
    let sig = [points[0], (k * secret.scalar).to_bytes()].concat();
    assert!(ring_verifies(&public_key, &msg, &sig));
    assert_eq!(verify_all(&public_key, &msg, &sig), Some(false));
}

/// Hedged signing (draft-irtf-cfrg-det-sigs-with-noise-05 §3) through the
/// public API: `r = SHA-512(SHA-512(prefix || Z)[..32] || M)` for the `Z`
/// drawn, every signature verifies in `ring` and `ed25519-dalek`, and two
/// signatures of one message differ.
#[test]
fn hedged_signatures_interoperate() {
    use crate::signature::{Ed25519KeyPair, KeyPair as _};
    use ::sha2::Digest as _;

    let seed: [u8; 32] = rand::random();
    let msg: std::vec::Vec<u8> = (0..rand::random_range(0..300))
        .map(|_| rand::random())
        .collect();
    let z: [u8; 32] = rand::random();

    let secret = ExpandedSecret::from_seed(&seed, &dit::enable());
    let public_key = secret.public_key(&dit::enable());
    let prefix = &::sha2::Sha512::digest(seed)[32..];
    let hedged = &::sha2::Sha512::digest([prefix, &z].concat())[..32];
    let r = ::sha2::Sha512::digest([hedged, &msg].concat());
    let r = Point::mul_base(Scalar::from_bytes_wide(&r.into())).encode();
    let sig = secret.sign_hedged(&public_key, &msg, &z, &dit::enable());
    assert_eq!(sig[..32], r);

    let key_pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let (a, b) = (key_pair.sign(&msg), key_pair.sign(&msg));
    assert_ne!(a.as_ref(), b.as_ref());
    let dalek = ed25519_dalek::VerifyingKey::from_bytes(&public_key).unwrap();
    for sig in [&sig[..], a.as_ref(), b.as_ref()] {
        assert!(ring_verifies(key_pair.public_key().as_ref(), &msg, sig));
        assert_eq!(verify_all(&public_key, &msg, sig), Some(true));
        let sig = ed25519_dalek::Signature::from_slice(sig).unwrap();
        assert!(dalek.verify_strict(&msg, &sig).is_ok());
    }
}
