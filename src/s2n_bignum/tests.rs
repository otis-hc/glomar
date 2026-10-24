use super::{Affine, p256, p384, p521};
use crate::test_vectors::{hex, wycheproof};

/// Big-endian hex as little-endian words; leading zero bytes may overflow.
fn words<const N: usize>(be: &str) -> [u64; N] {
    let mut le = hex(be);
    le.reverse();
    while le.len() > 8 * N {
        assert_eq!(le.pop(), Some(0), "{be} exceeds {N} words");
    }
    le.resize(8 * N, 0);
    let mut out = [0; N];
    for (word, chunk) in out.iter_mut().zip(le.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*chunk);
    }
    out
}

/// Every valid case of Wycheproof's `ecdh_<curve>_ecpoint_test.json` (the
/// shared secret is the x-coordinate of `[d]Q`), then `[a]([b]Q) = [b]([a]Q)`
/// for random `a`, `b`.
fn check<const N: usize>(curve: &str, mul: fn(&[u64; N], &Affine<N>) -> Affine<N>) {
    let json = wycheproof(&std::format!("ecdh_{curve}_ecpoint_test"));
    let mut cases = 0;
    let mut q = [[0; N]; 2];
    for t in json["testGroups"][0]["tests"].as_array().unwrap() {
        if t["result"] != "valid" {
            continue;
        }
        let public = t["public"].as_str().unwrap();
        let (tag, xy) = public.split_at(2);
        assert_eq!(tag, "04", "tcId {}", t["tcId"]);
        let (x, y) = xy.split_at(xy.len() >> 1);
        q = [words(x), words(y)];
        let d = words(t["private"].as_str().unwrap());
        let shared = words(t["shared"].as_str().unwrap());
        assert_eq!(mul(&d, &q)[0], shared, "tcId {}", t["tcId"]);
        cases += 1;
    }
    assert!(cases > 100, "{curve}: {cases} cases");

    for _ in 0..16 {
        let (a, b) = (rand::random(), rand::random());
        assert_eq!(
            mul(&a, &mul(&b, &q)),
            mul(&b, &mul(&a, &q)),
            "{a:x?} {b:x?}"
        );
    }
}

#[test]
fn nist_curves() {
    check("secp256r1", p256::mul);
    check("secp384r1", p384::mul);
    check("secp521r1", p521::mul);
}
