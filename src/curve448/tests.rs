use super::ed448::{DOM4, ExpandedSecret, shake256, verify};
use super::edwards::Point;
use super::scalar::{Scalar, from_le_mod_order, from_wide_le, to_le};
use super::{field::Fe, x448, x448_base};
use crate::field::Field;
use crate::platform::dit;
use crate::test_vectors::{hex, hex_array, wycheproof};

fn random_scalar() -> Scalar {
    from_le_mod_order(&core::array::from_fn(|_| rand::random()))
}

/// `B` round-trips through RFC 8032's encoding, and the group laws hold on
/// random multiples of `B`: `[a]B + [b]B = [a + b]B`, `2P = P + P`, `[0]B`
/// is the identity, `[L - 1]B = -B`, and the variable-time double
/// multiplication agrees with the comb.
#[test]
fn group_laws() {
    let eq = |p: Point, q: Point| assert_eq!(p.encode(), q.encode());
    let base = Point::BASE.encode();
    eq(Point::decode(&base).unwrap(), Point::BASE);
    eq(Point::mul_base(&Scalar::ZERO), Point::IDENTITY);
    eq(
        Point::mul_base(&Scalar::ZERO.sub(&Scalar::ONE)),
        Point::BASE.negate(),
    );
    for _ in 0..8 {
        let (a, b) = (random_scalar(), random_scalar());
        let (pa, pb) = (Point::mul_base(&a), Point::mul_base(&b));
        eq(pa.add(&pb), Point::mul_base(&a.add(&b)));
        eq(pa.double(), pa.add(&pa));
        eq(pa.add(&pa.negate()), Point::IDENTITY);
        eq(
            Point::vartime_mul_double_base(&a, &b, &pb),
            Point::mul_base(&a.add(&b.mul(&b))),
        );
    }
}

/// Fixed-base X448, through edwards448, matches the ladder on `u = 5`, for
/// random scalars and for `4L`, whose result is the identity's 0.
#[test]
fn x448_base_matches_ladder() {
    let mut five = [0; 56];
    five[0] = 5;
    let four_l = hex_array::<56>(
        "cc1361ad4a0ae38d543d1637ca09b38540da58bb266d3b11a78f28f3fdffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    for k in (0..8).map(|_| rand::random()).chain([four_l]) {
        let dit = dit::enable();
        assert_eq!(x448_base(&k, &dit), x448(&k, &five, &dit));
    }
}

/// Every Wycheproof case of the right length: X448 is defined for every
/// u-coordinate, so "acceptable" ones (twist points, non-canonical u, low
/// order) must give the listed output too. The all-zero check is the
/// agreement API's.
#[test]
fn x448_wycheproof() {
    let json = wycheproof("x448_test");
    for t in json["testGroups"][0]["tests"].as_array().unwrap() {
        let public = hex(t["public"].as_str().unwrap());
        let Ok(public) = <[u8; 56]>::try_from(public) else {
            assert_eq!(t["result"], "invalid", "tcId {}", t["tcId"]);
            continue;
        };
        let private: [u8; 56] = hex_array(t["private"].as_str().unwrap());
        assert_eq!(
            x448(&private, &public, &dit::enable()).to_vec(),
            hex(t["shared"].as_str().unwrap()),
            "tcId {}",
            t["tcId"]
        );
    }
}

/// RFC 7748 §5.2: `k = X448(k, u)`, `u = old k`, from `k = u = 5`.
#[test]
fn x448_iterated() {
    let (mut k, mut u) = ([0; 56], [0; 56]);
    k[0] = 5;
    u[0] = 5;
    let iterations = 1000;
    for i in 1..=iterations {
        (k, u) = (x448(&k, &u, &dit::enable()), k);
        if i == 1 {
            assert_eq!(
                k,
                hex_array::<56>(
                    "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113"
                )
            );
        }
    }
    if iterations == 1000 {
        assert_eq!(
            k,
            hex_array::<56>(
                "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38"
            )
        );
    }
}

/// RFC 8032 §7.4 "Blank" and "1 octet": the public keys and deterministic
/// signatures, which verify; hedged signatures differ and verify too.
#[test]
fn rfc8032_ed448() {
    for (secret, public, msg, expected) in [
        (
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            &[][..],
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
        ),
        (
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            &[0x03],
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
        ),
    ] {
        let secret = ExpandedSecret::from_seed(&hex_array(secret), &dit::enable());
        let public: [u8; 57] = hex_array(public);
        assert_eq!(secret.public_key(&dit::enable()), public);
        let signature = secret.sign(&public, msg, &dit::enable());
        assert_eq!(signature.to_vec(), hex(expected));
        assert!(verify(&public, msg, &signature));
        let hedged = secret.sign_hedged(
            &public,
            msg,
            &core::array::from_fn(|_| rand::random()),
            &dit::enable(),
        );
        assert_ne!(hedged, signature);
        assert!(verify(&public, msg, &hedged));
    }
}

/// Every Wycheproof Ed448 case: valid signatures verify, invalid ones
/// (wrong lengths included) do not.
#[test]
fn ed448_wycheproof() {
    let json = wycheproof("ed448_test");
    for group in json["testGroups"].as_array().unwrap() {
        let public: [u8; 57] = hex_array(group["publicKey"]["pk"].as_str().unwrap());
        for t in group["tests"].as_array().unwrap() {
            let msg = hex(t["msg"].as_str().unwrap());
            let ok = <[u8; 114]>::try_from(hex(t["sig"].as_str().unwrap()))
                .is_ok_and(|sig| verify(&public, &msg, &sig));
            assert_eq!(ok, t["result"] == "valid", "tcId {}", t["tcId"]);
        }
    }
}

/// All four points of small order, as key and as `R`: `(0, 1)`, `(0, -1)`
/// and `(±1, 0)`. Under the identity as key `(identity, 0)` would verify for
/// every message, and the owner of a real key could sign without a nonce.
#[test]
fn rejects_small_order_key_and_r() {
    let msg: [u8; 16] = rand::random();
    let mut identity = [0; 57];
    identity[0] = 1;
    let mut minus_one = [0xff; 57];
    minus_one[0] = 0xfe;
    minus_one[28] = 0xfe;
    minus_one[56] = 0;
    let order_4 = [0; 57];
    let mut other_4 = order_4;
    other_4[56] = 0x80;
    let points = [identity, minus_one, order_4, other_4];

    let signature = |r: &[u8; 57], s: &[u8; 57]| -> [u8; 114] {
        core::array::from_fn(|i| if i < 57 { r[i] } else { s[i - 57] })
    };
    for a in points {
        assert!(Point::decode(&a).is_some_and(|p| p.has_small_order()));
        for r in points {
            assert!(!verify(&a, &msg, &signature(&r, &[0; 57])));
        }
    }

    let secret =
        ExpandedSecret::from_seed(&core::array::from_fn(|_| rand::random()), &dit::enable());
    let public = secret.public_key(&dit::enable());
    let k = from_wide_le(&shake256(&[&DOM4, &identity, &public, &msg]));
    let s = to_le(&k.mul(&secret.scalar));
    assert!(!verify(&public, &msg, &signature(&identity, &s)));
}

#[test]
fn d_is_minus_39081() {
    let mut le = [0; 56];
    le[..2].copy_from_slice(&39081u16.to_le_bytes());
    assert_eq!(super::edwards::D.add(&Fe::from_le(&le)).to_le(), [0; 56]);
}
