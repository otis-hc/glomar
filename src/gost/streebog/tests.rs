use super::*;
use crate::digest::{STREEBOG_256, STREEBOG_512, digest};
use crate::gost::pi::VALUES;
use crate::test_vectors::hex;

/// RFC 6986 §10, byte-reversed as the RFC prints both messages and digests.
#[test]
fn rfc6986_examples() {
    let reversed = |s: &str| {
        let mut bytes = hex(s);
        bytes.reverse();
        bytes
    };
    let m1 = reversed(
        "323130393837363534333231303938373635343332313039383736353433323130\
         393837363534333231303938373635343332313039383736353433323130",
    );
    let m2 = reversed(
        "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f1\
         20fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0\
         f2e5e220e5d1",
    );
    for (message, wide, narrow) in [
        (
            m1,
            "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00\
             fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b",
            "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
        ),
        (
            m2,
            "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f03\
             7613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e",
            "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
        ),
    ] {
        assert_eq!(digest(&STREEBOG_512, &message).as_ref(), reversed(wide));
        assert_eq!(digest(&STREEBOG_256, &message).as_ref(), reversed(narrow));
    }
}

/// `LPS` as §7 writes it, over the 64x64-bit matrix.
fn reference_g(h: &Words, n: &Words, m: &Words) -> Words {
    let lps = |x: Words| -> Words {
        let bytes: std::vec::Vec<u8> = x.iter().flat_map(|w| w.to_le_bytes()).collect();
        core::array::from_fn(|k| {
            (0..8).fold(0, |word, m| {
                let s = VALUES[usize::from(bytes[8 * m + k])];
                let row = core::array::from_fn(|b| mul(matrix(m, b), s));
                word ^ u64::from_le_bytes(row)
            })
        })
    };
    let xor = |a: &Words, b: &Words| -> Words { core::array::from_fn(|i| a[i] ^ b[i]) };
    let (mut key, mut state) = (lps(xor(h, n)), *m);
    for c in &C {
        state = lps(xor(&state, &key));
        key = lps(xor(&key, c));
    }
    xor(&xor(&state, &key), &xor(h, m))
}

#[test]
fn every_tier_matches_the_standard() {
    for tier in StreebogTier::available() {
        for _ in 0..16 {
            let [h, n, m]: [Words; 3] = rand::random();
            let mut got = h;
            g(tier, &mut got, &n, &m);
            assert_eq!(got, reference_g(&h, &n, &m), "{:?}", tier.backend());
        }
    }
}
