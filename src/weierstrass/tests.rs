use super::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use super::gost::{Gost256A, Gost256B, Gost256C, Gost256D, Gost512A, Gost512B, Gost512C};
use super::p256::P256;
use super::p384::P384;
use super::p521::P521;
use super::secp256k1::Secp256k1;
use super::sm2::Sm2;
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

/// `G` is on the curve with order `n`; doubling, adding and the scalar
/// multiplications agree, the double one through its exceptional cases;
/// `C::mul` matches `Point::mul`; and every SEC 1 form of a point decodes
/// to it.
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
    // `-m` for `m <= 64` takes every value whose last window would meet
    // an exception without the complete formulas; the comb takes them too.
    let (mut small, mut multiple) = (C::Scalar::ZERO, Point::IDENTITY);
    for _ in 0..64 {
        (small, multiple) = (small.add(&C::Scalar::ONE), multiple.add(&g));
        assert_eq!(affine(&g.mul(&small.negate())), affine(&multiple.negate()));
        assert_eq!(
            affine(&Point::<C>::mul_base(&small.negate())),
            affine(&multiple.negate())
        );
    }
    assert_eq!(affine(&ga.double()), affine(&ga.add(&ga)));
    assert_eq!(affine(&ga.add(&ga.negate())), None);
    assert_eq!(
        affine(&Point::vartime_straus(&a, &b, &g.mul(&c))),
        affine(&g.mul(&a.add(&b.mul(&c))))
    );
    // With `Q = G`, equal digits meet an equal point (doubling) and
    // opposite scalars cancel on the last addition (the identity).
    assert_eq!(
        affine(&Point::vartime_straus(&a, &a, &g)),
        affine(&g.mul(&a.add(&a)))
    );
    assert_eq!(affine(&Point::vartime_straus(&a, &a.negate(), &g)), None);

    let (pa, _) = ga.to_affine();
    assert_eq!(pa.x.mul(&pa.x.invert()).sub(&C::Fe::ONE).is_zero().bit(), 1);
    assert_eq!(C::Fe::ZERO.invert().is_zero().bit(), 1);
    let ours = |(p, identity): (Affine<C>, Choice)| (identity.bit() == 0).then(|| encoded(&p));
    for k in [b, minus_one, C::Scalar::ZERO] {
        assert_eq!(
            ours(C::mul(&k, &pa)),
            affine(&Point::from_affine(&pa).mul(&k))
        );
        assert_eq!(ours(C::mul_base(&k)), affine(&g.mul(&k)));
    }
    // ECDSA's `[a]G + [b]P`, which may take another route: each half the
    // identity, equal halves and opposite ones.
    let zero = C::Scalar::ZERO;
    for (u, v) in [
        (b, c),
        (zero, c),
        (b, zero),
        (c.mul(&a), c),
        (c.mul(&a).negate(), c),
    ] {
        assert_eq!(
            affine(&Point::vartime_mul_double_base(&u, &v, &pa)),
            affine(&g.mul(&u.add(&v.mul(&a))))
        );
    }
    // GOST points have no compressed form.
    if !C::SQRT_EXP.is_empty() {
        sec1_forms::<C>(&encoded(&pa));
    }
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

    // About half of all x have no point: such an x is rejected, never
    // completed with a y off the curve.
    let (mut on, mut off) = (0, 0);
    for _ in 0..64 {
        let mut x: Vec<u8> = (0..C::Fe::LEN).map(|_| rand::random()).collect();
        x[0] = 0;
        match Affine::<C>::decode_sec1(&[&[2][..], &x].concat()) {
            Some(point) => {
                assert!(Affine::<C>::decode(&encoded(&point)).is_some());
                on += 1;
            }
            None => off += 1,
        }
    }
    assert!(on > 0 && off > 0, "{on} on the curve, {off} off");
}

fn encoded<C: Curve>(p: &Affine<C>) -> Vec<u8> {
    let mut out = std::vec![0; point_len::<C>()];
    p.encode(&mut out).unwrap();
    out
}

/// The static comb is what `tools/comb-gen.py` documents, and `mul_base`
/// is right where every comb digit is `-1` (`s = 0`) or the top ones are
/// `+1` (`s = n - 1`).
fn comb_table<C: Curve>() {
    let spacing = C::N_BITS.div_ceil(6);
    let half = C::Scalar::ONE.add(&C::Scalar::ONE).invert();
    let mut teeth = std::vec![Point::from_affine(&C::G).mul(&half)];
    for _ in 1..6 {
        let tooth = (0..spacing).fold(teeth[teeth.len() - 1], |t, _| t.double());
        teeth.push(tooth);
    }
    for (m, expected) in C::COMB.table.iter().enumerate() {
        let entry = (0..5).fold(teeth[5], |e, j| {
            e.add(&if m >> j & 1 == 1 {
                teeth[j]
            } else {
                teeth[j].negate()
            })
        });
        assert_eq!(affine(&entry), Some(encoded(expected)));
    }
    let offset = C::COMB.offset;
    let two_pow = (0..6 * spacing).fold(C::Scalar::ONE, |x, _| x.add(&x));
    assert!(
        offset
            .add(&offset)
            .add(&C::Scalar::ONE)
            .vartime_eq(&two_pow)
    );

    let g = Point::from_affine(&C::G);
    for k in [offset.negate(), offset.negate().sub(&C::Scalar::ONE)] {
        assert_eq!(affine(&Point::<C>::mul_base(&k)), affine(&g.mul(&k)));
    }
}

/// The assembly's addition is wrong for equal addends: `vartime_asm_add`
/// doubles them instead, and cancels opposite ones.
fn asm_add_exceptions<C: Curve, O: JacobianOps<C>>(ops: O) {
    let (p, _) = C::mul_base(&random_scalar::<C>());
    let words = |y: &C::Fe| [&p.x, y, &C::Fe::ONE].map(O::to_words);
    let sum = point::vartime_asm_add(ops, Some(words(&p.y)), &words(&p.y)).unwrap();
    let [x, y, z] = sum.map(|w| O::from_words(&w));
    let (double, _) = Point::from_affine(&p).double().to_affine();
    let zz = z.square();
    assert!(x.vartime_eq(&double.x.mul(&zz)));
    assert!(y.vartime_eq(&double.y.mul(&zz).mul(&z)));
    assert!(point::vartime_asm_add(ops, Some(words(&p.y)), &words(&p.y.negate())).is_none());
}

#[test]
fn asm_addition_exceptions() {
    if let Some(ops) = P256::asm_ops() {
        asm_add_exceptions(ops);
    }
    if let Some(ops) = P384::asm_ops() {
        asm_add_exceptions(ops);
    }
    if let Some(ops) = P521::asm_ops() {
        asm_add_exceptions(ops);
    }
}

#[test]
fn comb_tables_match_their_definition() {
    comb_table::<P256>();
    comb_table::<P384>();
    comb_table::<P521>();
    comb_table::<Secp256k1>();
    comb_table::<BrainpoolP256R1>();
    comb_table::<BrainpoolP384R1>();
    comb_table::<BrainpoolP512R1>();
    comb_table::<Sm2>();
    comb_table::<Gost256A>();
    comb_table::<Gost256B>();
    comb_table::<Gost256C>();
    comb_table::<Gost256D>();
    comb_table::<Gost512A>();
    comb_table::<Gost512B>();
    comb_table::<Gost512C>();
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
        group_laws::<Sm2>();
        group_laws::<Gost256A>();
        group_laws::<Gost256B>();
        group_laws::<Gost256C>();
        group_laws::<Gost256D>();
        group_laws::<Gost512A>();
        group_laws::<Gost512B>();
        group_laws::<Gost512C>();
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
        let ok = ecdh::<C>(&d, &public, &dit::enable(), |s| s.x.write_be(&mut shared)).is_ok();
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
