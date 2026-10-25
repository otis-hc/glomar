use super::p256::P256;
use super::p384::P384;
use super::p521::P521;
use super::secp256k1::Secp256k1;
use super::*;
use crate::rand::SystemRandom;
use crate::test_vectors::{hex, wycheproof};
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
    generate_scalar::<C>(&SystemRandom::new(), &mut bytes).unwrap();
    C::Scalar::from_be(&bytes[..C::Scalar::LEN]).unwrap()
}

/// The affine encoding, or `None` for the identity.
fn affine<C: Curve>(p: &Point<C>) -> Option<Vec<u8>> {
    let (p, identity) = p.to_affine();
    let mut out = std::vec![0; point_len::<C>()];
    p.encode(&mut out);
    (identity.bit() == 0).then_some(out)
}

/// `G` is on the curve with order `n`; doubling, adding and both scalar
/// multiplications agree; and `C::mul` (s2n-bignum's where linked) matches
/// the Rust ladder.
fn group_laws<C: Curve>() {
    let g = Point::from_affine(&C::G);
    assert!(C::G.is_on_curve());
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
}

fn encoded<C: Curve>(p: &Affine<C>) -> Vec<u8> {
    let mut out = std::vec![0; point_len::<C>()];
    p.encode(&mut out);
    out
}

#[test]
fn group_laws_hold() {
    for _ in 0..4 {
        group_laws::<P256>();
        group_laws::<P384>();
        group_laws::<P521>();
        group_laws::<Secp256k1>();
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
        let ok = ecdh::<C>(&d, &public, &mut shared).is_ok();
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
