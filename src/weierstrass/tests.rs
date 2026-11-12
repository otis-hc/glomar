use super::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use super::p256::P256;
use super::p384::P384;
use super::p521::P521;
use super::secp256k1::Secp256k1;
use super::*;
use crate::platform::dit;
use crate::rand::SystemRandom;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

/// Big-endian hex as exactly `len` bytes, dropping Wycheproof's sign byte.
pub(crate) fn fixed(be: &str, len: usize) -> Vec<u8> {
    let mut bytes = hex(be);
    while bytes.len() > len {
        assert_eq!(bytes.remove(0), 0, "{be} is longer than {len} bytes");
    }
    let mut out = std::vec![0; len - bytes.len()];
    out.extend(bytes);
    out
}

fn random_scalar<C: Curve>() -> C::Scalar {
    let mut bytes = [0; MAX_LEN];
    generate_scalar::<C>(&SystemRandom::new(), &mut bytes, &dit::enable()).unwrap();
    C::Scalar::from_be(&bytes[..C::Scalar::LEN]).unwrap()
}

/// The affine encoding, or `None` for the identity.
fn affine<C: Curve>(p: &Point<C>) -> Option<Vec<u8>> {
    let (p, identity) = p.to_affine();
    let mut out = std::vec![0; point_len::<C>()];
    p.encode(&mut out)?;
    (identity.bit() == 0).then_some(out)
}

/// `G` is on the curve with order `n`; doubling, adding and both scalar
/// multiplications agree; `C::mul` matches `Point::mul`; and every SEC 1
/// form of a point decodes to it.
fn group_laws<C: Curve>() {
    let g = Point::from_affine(&C::G);
    assert!(Affine::<C>::decode(&encoded(&C::G)).is_some());
    let minus_one = C::Scalar::ZERO.sub(&C::Scalar::ONE);
    assert_eq!(affine(&g.mul(&minus_one)), affine(&g.negate()));
    assert_eq!(affine(&g.mul(&C::Scalar::ZERO)), None);
    assert_eq!(affine(&g.add(&Point::IDENTITY)), affine(&g));

    let (a, b, c) = (
        random_scalar::<C>(),
        random_scalar::<C>(),
        random_scalar::<C>(),
    );
    let (ga, gb) = (g.mul(&a), g.mul(&b));
    assert_eq!(affine(&ga.add(&gb)), affine(&g.mul(&a.add(&b))));
    for k in [a, minus_one, C::Scalar::ZERO] {
        assert_eq!(affine(&Point::<C>::mul_base(&k)), affine(&g.mul(&k)));
    }
    assert_eq!(affine(&ga.double()), affine(&ga.add(&ga)));
    assert_eq!(affine(&ga.add(&ga.negate())), None);
    assert_eq!(
        affine(&Point::vartime_mul_double_base(&a, &b, &g.mul(&c))),
        affine(&g.mul(&a.add(&b.mul(&c))))
    );

    let (pa, _) = ga.to_affine();
    let (ours, identity) = C::mul(&b, &pa);
    assert_eq!(identity.bit(), 0);
    assert_eq!(
        Some(encoded(&ours)),
        affine(&Point::from_affine(&pa).mul(&b))
    );
    sec1_forms::<C>(&encoded(&pa));
}

fn sec1_forms<C: Curve>(uncompressed: &[u8]) {
    let decode = |bytes: &[u8]| Affine::<C>::decode_sec1(bytes).map(|p| encoded(&p));
    let xy = &uncompressed[1..];
    let parity = xy[xy.len() - 1] & 1;
    let compressed = [&[2 | parity], &xy[..C::Fe::LEN]].concat();
    let hybrid = [&[6 | parity], xy].concat();
    for form in [uncompressed, &compressed, &hybrid] {
        assert_eq!(decode(form).as_deref(), Some(uncompressed));
    }
    let flipped = |form: &[u8]| [&[form[0] ^ 1], &form[1..]].concat();
    assert_ne!(decode(&flipped(&compressed)).as_deref(), Some(uncompressed));
    assert_eq!(decode(&flipped(&hybrid)), None);
    assert_eq!(Affine::<C>::decode(&compressed).map(|p| encoded(&p)), None);
}

fn encoded<C: Curve>(p: &Affine<C>) -> Vec<u8> {
    let mut out = std::vec![0; point_len::<C>()];
    p.encode(&mut out).unwrap();
    out
}

/// Each comb tooth is the previous one doubled `ceil(N_BITS / 4)` times.
fn comb_teeth<C: Curve>() {
    let mut tooth = Point::from_affine(&C::G);
    for expected in &C::COMB {
        for _ in 0..C::N_BITS.div_ceil(4) {
            tooth = tooth.double();
        }
        assert_eq!(affine(&tooth), Some(encoded(expected)));
    }
}

#[test]
fn comb_teeth_are_powers_of_two_of_g() {
    comb_teeth::<P256>();
    comb_teeth::<P384>();
    comb_teeth::<P521>();
    comb_teeth::<Secp256k1>();
    comb_teeth::<BrainpoolP256R1>();
    comb_teeth::<BrainpoolP384R1>();
    comb_teeth::<BrainpoolP512R1>();
}

#[test]
fn group_laws_hold() {
    for _ in 0..4 {
        group_laws::<P256>();
        group_laws::<P384>();
        group_laws::<P521>();
        group_laws::<Secp256k1>();
        group_laws::<BrainpoolP256R1>();
        group_laws::<BrainpoolP384R1>();
        group_laws::<BrainpoolP512R1>();
    }
}

/// Every Wycheproof ECDH case: valid ones agree on the secret, invalid ones
/// fail, and acceptable ones (compressed points, which `ring` rejects too)
/// agree if accepted. secp256k1's file has DER public keys; only the
/// uncompressed named-curve ones are this API's input.
fn wycheproof_ecdh<C: Curve>(file: &str, spki_prefix: &str) {
    let spki_prefix = hex(spki_prefix);
    let json = wycheproof(file);
    let mut valid = 0;
    for t in json["testGroups"][0]["tests"].as_array().unwrap() {
        let mut public = hex(t["public"].as_str().unwrap());
        if !spki_prefix.is_empty() {
            let Some(point) = public.strip_prefix(spki_prefix.as_slice()) else {
                assert_ne!(t["result"], "valid", "tcId {}", t["tcId"]);
                continue;
            };
            public = point.to_vec();
        }
        let d = fixed(t["private"].as_str().unwrap(), C::Scalar::LEN);
        let mut shared = std::vec![0; C::Fe::LEN];
        let ok = ecdh::<C>(&d, &public, &mut shared, &dit::enable()).is_ok();
        let expected = hex(t["shared"].as_str().unwrap());
        match t["result"].as_str().unwrap() {
            "valid" => {
                assert!(ok && shared == expected, "{file} tcId {}", t["tcId"]);
                valid += 1;
            }
            "invalid" => assert!(!ok, "{file} tcId {}", t["tcId"]),
            _ => assert!(!ok || shared == expected, "{file} tcId {}", t["tcId"]),
        }
    }
    assert!(valid > 100, "{file}: {valid} valid cases");
}

#[test]
fn wycheproof_ecdh_vectors() {
    wycheproof_ecdh::<P256>("ecdh_secp256r1_ecpoint_test", "");
    wycheproof_ecdh::<P384>("ecdh_secp384r1_ecpoint_test", "");
    wycheproof_ecdh::<P521>("ecdh_secp521r1_ecpoint_test", "");
    wycheproof_ecdh::<Secp256k1>(
        "ecdh_secp256k1_test",
        "3056301006072a8648ce3d020106052b8104000a034200",
    );
}

/// The ACVP hash names this crate's digests answer to.
fn acvp_digest(name: &serde_json::Value) -> Option<&'static crate::digest::Algorithm> {
    use crate::digest::*;
    Some(match name.as_str()? {
        "SHA2-224" => &SHA224,
        "SHA2-256" => &SHA256,
        "SHA2-384" => &SHA384,
        "SHA2-512" => &SHA512,
        "SHA2-512/224" => &SHA512_224,
        "SHA2-512/256" => &SHA512_256,
        "SHA3-224" => &SHA3_224,
        "SHA3-256" => &SHA3_256,
        "SHA3-384" => &SHA3_384,
        "SHA3-512" => &SHA3_512,
        _ => return None,
    })
}

/// NIST ACVP ECDSA (FIPS 186-5) on one curve: `KeyGen`'s `Q` is `[d]G`;
/// `KeyVer` accepts exactly the valid public keys; `SigVer` exactly the
/// valid signatures; and `SigGen`'s signatures, made under each group's key
/// with a random nonce, verify. SHAKE and SP 800-106 randomized hashing are not
/// offered and are skipped. Returns the number of cases checked.
fn acvp_ecdsa<C: Curve>(curve: &str) -> usize {
    let text = |v: &serde_json::Value, n: &str| std::string::String::from(v[n].as_str().unwrap());
    // `None` for a coordinate too long to be any field element.
    let coordinate = |v: &serde_json::Value, n: &str| {
        let bytes = hex(v[n].as_str().unwrap());
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let digits = &bytes[start..];
        (digits.len() <= C::Fe::LEN).then(|| fixed(&text(v, n), C::Fe::LEN))
    };
    let point = |v: &serde_json::Value| {
        let (x, y) = (coordinate(v, "qx")?, coordinate(v, "qy")?);
        Some([&[4][..], &x, &y].concat())
    };
    let mut checked = 0;
    let set = Acvp::load("ECDSA-KeyGen-FIPS186-5");
    for case in set.cases().iter().filter(|c| c.group["curve"] == curve) {
        let mut q = std::vec![0; point_len::<C>()];
        public_key::<C>(
            &fixed(&text(case.expected, "d"), C::Scalar::LEN),
            &mut q,
            &dit::enable(),
        )
        .unwrap();
        assert_eq!(
            Some(q),
            point(case.expected),
            "KeyGen tcId {}",
            case.test["tcId"]
        );
        checked += 1;
    }
    let set = Acvp::load("ECDSA-KeyVer-FIPS186-5");
    for case in set.cases().iter().filter(|c| c.group["curve"] == curve) {
        let decoded = point(case.test).and_then(|q| Affine::<C>::decode(&q));
        let valid = case.expected["testPassed"].as_bool().unwrap();
        assert_eq!(
            decoded.is_some(),
            valid,
            "KeyVer tcId {}",
            case.test["tcId"]
        );
        checked += 1;
    }
    for (dir, keys) in [
        ("ECDSA-SigVer-FIPS186-5", false),
        ("ECDSA-SigGen-FIPS186-5", true),
    ] {
        let set = Acvp::load(dir);
        for case in set.cases().iter().filter(|c| c.group["curve"] == curve) {
            // SP 800-106 randomized hashing signs a randomized message.
            let Some(digest) = acvp_digest(&case.group["hashAlg"]) else {
                continue;
            };
            if !case.group["conformance"].is_null() {
                continue;
            }
            let (key, sig) = if keys {
                (case.expected_group, case.expected)
            } else {
                (case.test, case.test)
            };
            let q = Affine::<C>::decode(&point(key).unwrap()).unwrap();
            let (r, s) = (
                fixed(&text(sig, "r"), C::Scalar::LEN),
                fixed(&text(sig, "s"), C::Scalar::LEN),
            );
            let msg = hex(case.test["message"].as_str().unwrap());
            let valid = case.expected["testPassed"].as_bool().unwrap_or(true);
            assert_eq!(
                ecdsa::verify::<C>(&q, &crate::digest::digest(digest, &msg), &r, &s),
                valid,
                "{dir} tcId {}",
                case.test["tcId"]
            );
            checked += 1;
        }
    }
    checked
}

#[test]
fn acvp_ecdsa_vectors() {
    for (curve, checked) in [
        ("P-256", acvp_ecdsa::<P256>("P-256")),
        ("P-384", acvp_ecdsa::<P384>("P-384")),
        ("P-521", acvp_ecdsa::<P521>("P-521")),
    ] {
        assert!(checked >= 100, "{curve}: only {checked} cases");
    }
}
