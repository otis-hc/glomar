use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};

fn key(raw: &[u8]) -> Key {
    let algorithm = match raw.len() {
        16 => AES_128,
        24 => AES_192,
        _ => AES_256,
    };
    Key::new(algorithm, raw).unwrap()
}

fn nonce(iv: &[u8]) -> Nonce {
    Nonce::try_assume_unique_for_key(iv).unwrap()
}

/// NIST ACVP and Wycheproof, for 96-bit IVs (the only ones accepted).
/// ACVP's 32-bit tags are prefixes of the full tag.
#[test]
fn vectors() {
    let mut checked = 0;
    for case in Acvp::load("ACVP-AES-GMAC-1.0").cases() {
        let (g, t, e) = (case.group, case.test, case.expected);
        if g["ivLen"] != 96 {
            continue;
        }
        let field = |name: &str| hex(t[name].as_str().unwrap());
        let k = key(&field("key"));
        if g["direction"] == "encrypt" {
            let tag = sign(&k, nonce(&field("iv")), &field("aad")).unwrap();
            let expected = hex(e["tag"].as_str().unwrap());
            assert_eq!(
                &tag.as_ref()[..expected.len()],
                expected,
                "tcId {}",
                t["tcId"]
            );
        } else {
            let ok = verify(&k, nonce(&field("iv")), &field("aad"), &field("tag")).is_ok();
            assert_eq!(Some(ok), e["testPassed"].as_bool(), "tcId {}", t["tcId"]);
        }
        checked += 1;
    }
    for group in wycheproof("aes_gmac_test")["testGroups"]
        .as_array()
        .unwrap()
    {
        if group["ivSize"] != 96 || group["tagSize"] != 128 {
            continue;
        }
        for t in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex(t[name].as_str().unwrap());
            let k = key(&field("key"));
            let ok = verify(&k, nonce(&field("iv")), &field("msg"), &field("tag")).is_ok();
            assert_eq!(ok, t["result"] == "valid", "tcId {}", t["tcId"]);
            checked += 1;
        }
    }
    assert!(checked > 50, "only {checked} cases checked");
}

/// GMAC is GCM's tag over AAD alone, and refuses other nonce lengths.
#[test]
fn is_gcm_without_payload() {
    use crate::aead::{AES_256_GCM, Aad, LessSafeKey, UnboundKey};
    let raw: [u8; 32] = rand::random();
    let (iv, data): ([u8; 12], [u8; 40]) = (rand::random(), rand::random());
    let gcm = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw).unwrap());
    let gcm_tag = gcm
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(iv), Aad::from(data), &mut [])
        .unwrap();
    let k = key(&raw);
    assert_eq!(
        sign(&k, nonce(&iv), &data).unwrap().as_ref(),
        gcm_tag.as_ref()
    );
    assert!(sign(&k, nonce(&[1; 16]), &data).is_err());
}

/// Signing charges GCM's data budget; a spent key signs nothing more but
/// still verifies.
#[cfg(target_pointer_width = "64")]
#[test]
fn signing_stops_at_the_usage_limit() {
    let k = key(&rand::random::<[u8; 16]>());
    let iv: [u8; 12] = rand::random();
    let tag = sign(&k, nonce(&iv), b"before").unwrap();
    // The first tag spent 2 of `2^36` blocks; `L + 1` more spends the rest.
    assert!(k.usage.seal(&LIMITS, ((1 << 36) - 3) * 16, 0));
    assert!(sign(&k, nonce(&rand::random::<[u8; 12]>()), b"after").is_err());
    assert!(verify(&k, nonce(&iv), b"before", tag.as_ref()).is_ok());
}
