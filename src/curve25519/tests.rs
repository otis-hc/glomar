use super::edwards::{self, D, Point, SQRT_M1, decode_affine};
use super::field::Fe;
use super::scalar::Scalar;
use super::{base_via_edwards, ladder, x25519, x25519_base};
use crate::test_vectors::{hex_array as hex, wycheproof};

fn small(n: u32) -> Fe {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    Fe::from_bytes(&bytes)
}

fn random_scalar() -> Scalar {
    Scalar::from_bytes_wide(&core::array::from_fn(|_| rand::random()))
}

/// The hard-coded curve constants are what their definitions say.
#[test]
fn curve_constants() {
    assert!(
        (D * small(121_666)).vartime_eq(small(121_665).negate()),
        "d"
    );
    assert!(SQRT_M1.square().vartime_eq(Fe::ONE.negate()), "sqrt(-1)");
    let base = hex("5866666666666666666666666666666666666666666666666666666666666666");
    assert_eq!(Point::BASE.encode(), base);
    assert_eq!(
        Point::from_affine(decode_affine(&base).unwrap()).encode(),
        base
    );
}

/// The hand-written group code against the group laws, on random multiples
/// of B: `[a]B + [b]B = [a + b]B`, `[a]([b]B) = [ab]B`, `2P = P + P`, and
/// the variable-time double multiplication against the constant-time base
/// multiplication, two independent algorithms.
#[test]
fn group_laws() {
    let eq = |p: Point, q: Point| assert_eq!(p.encode(), q.encode());
    let zero = Scalar::from_bytes_mod_order(&[0; 32]);
    for _ in 0..16 {
        let (a, b) = (random_scalar(), random_scalar());
        let (pa, pb) = (Point::mul_base(a), Point::mul_base(b));
        eq(pa + pb, Point::mul_base(a + b));
        eq(
            Point::vartime_mul_double_base(zero, a, &pb),
            Point::mul_base(a * b),
        );
        eq(
            Point::vartime_mul_double_base(a, b, &pb),
            Point::mul_base(a + b * b),
        );
        eq(pa.double(), pa + pa);
        eq(pa + pa.negate(), Point::IDENTITY);
    }
}

/// Every non-canonical encoding of `y` (the 19 values in [p, 2^255), with
/// either sign bit) is rejected.
#[test]
fn decode_rejects_non_canonical_y() {
    for low in 0xedu8..=0xff {
        for sign in [0, 0x80] {
            let mut encoded = [0xff; 32];
            encoded[0] = low;
            encoded[31] = 0x7f | sign;
            assert!(decode_affine(&encoded).is_none(), "{low:02x} {sign:02x}");
        }
    }
}

/// Wycheproof `x25519_test.json`: all 518 cases, raw output (including the
/// all-zero outputs the public API rejects).
#[test]
fn wycheproof_vectors() {
    let json = wycheproof("x25519_test");
    let tests = json["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["tests"].as_array().unwrap());

    let mut count = 0;
    for t in tests {
        let scalar = hex::<32>(t["private"].as_str().unwrap());
        let u = hex::<32>(t["public"].as_str().unwrap());
        let shared = hex::<32>(t["shared"].as_str().unwrap());
        assert_eq!(x25519(&scalar, &u), shared, "tcId {}", t["tcId"]);
        count += 1;
    }
    assert_eq!(count, 518);
}

/// RFC 7748 §5.2: `k <- X25519(k, u), u <- old k`, starting from `k = u = 9`.
fn iterate(rounds: usize) -> [u8; 32] {
    let (mut k, mut u) = ([0; 32], [0; 32]);
    k[0] = 9;
    u[0] = 9;
    for _ in 0..rounds {
        let next = x25519(&k, &u);
        u = k;
        k = next;
    }
    k
}

#[test]
fn rfc7748_iterated() {
    let after_1 = hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    let after_1000 = hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    assert_eq!(iterate(1), after_1);
    assert_eq!(iterate(1000), after_1000);
}

#[test]
#[ignore = "about a minute in release"]
fn rfc7748_iterated_million() {
    let after_1m = hex("7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424");
    assert_eq!(iterate(1_000_000), after_1m);
}

/// Agrees with x25519-dalek, an independent implementation, on random inputs.
#[test]
fn matches_x25519_dalek() {
    for _ in 0..64 {
        let (scalar, u): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
        assert_eq!(x25519(&scalar, &u), x25519_dalek::x25519(scalar, u));
        assert_eq!(
            x25519_base(&scalar),
            x25519_dalek::x25519(scalar, x25519_dalek::X25519_BASEPOINT_BYTES)
        );
    }
}

/// What runs (s2n-bignum's assembly, where linked) agrees with the Rust code
/// that runs everywhere else.
#[test]
fn dispatch_matches_rust() {
    for _ in 0..64 {
        let (scalar, u) = (rand::random(), rand::random());
        assert_eq!(x25519(&scalar, &u), ladder(&scalar, &u));
        assert_eq!(x25519_base(&scalar), base_via_edwards(&scalar));

        let (a, b) = (random_scalar(), random_scalar());
        let q = decode_affine(&Point::mul_base(random_scalar()).encode()).unwrap();
        assert_eq!(edwards::mul_base_encoded(a), Point::mul_base(a).encode());
        assert_eq!(
            edwards::mul_double_base_encoded(a, b, q),
            Point::vartime_mul_double_base(a, b, &Point::from_affine(q)).encode()
        );
    }
}
