use super::poly::{self, GAMMA2_32, GAMMA2_88, Q};
use super::*;
use crate::keccak::sponge::shake256_into;
use crate::platform::dit;
use crate::test_vectors::{Acvp, AcvpCase, hex, wycheproof};
use std::vec::Vec;

fn parameter_set(name: &str) -> ParameterSet {
    match name {
        "ML-DSA-44" => ParameterSet::MlDsa44,
        "ML-DSA-65" => ParameterSet::MlDsa65,
        "ML-DSA-87" => ParameterSet::MlDsa87,
        _ => panic!("{name}"),
    }
}

/// FIPS 204 Appendix B's twiddles, from their definition.
#[test]
fn zetas_match_fips204() {
    let q = i64::from(Q);
    let mut power = 1i64;
    let mut powers = [0i64; 256];
    for p in &mut powers {
        *p = power;
        power = (power * 1753).rem_euclid(q);
    }
    for (k, &zeta) in ZETAS_TABLE.iter().enumerate().skip(1) {
        let expected =
            (powers[usize::from(u8::try_from(k).unwrap().reverse_bits())] << 32).rem_euclid(q);
        assert_eq!(i64::from(zeta).rem_euclid(q), expected, "zeta {k}");
    }
}
use poly::ZETAS as ZETAS_TABLE;

/// The division-free `Decompose` against Algorithm 36, on every input.
#[test]
fn decompose_matches_algorithm_36() {
    for gamma2 in [GAMMA2_32, GAMMA2_88] {
        for r in 0..Q {
            let mut r0 = r.rem_euclid(2 * gamma2);
            if r0 > gamma2 {
                r0 -= 2 * gamma2;
            }
            let expected = if r - r0 == Q - 1 {
                (0, r0 - 1)
            } else {
                ((r - r0).div_euclid(2 * gamma2), r0)
            };
            assert_eq!(poly::decompose(r, gamma2), expected, "r {r}");
        }
    }
}

#[test]
fn coeff_from_half_byte_matches_algorithm_15() {
    for b in 0..16u8 {
        let expected2 = (b < 15).then(|| 2 - i32::from(b).rem_euclid(5));
        let expected4 = (b < 9).then(|| 4 - i32::from(b));
        for (eta, expected) in [(2, expected2), (4, expected4)] {
            let (c, valid) = poly::coeff_from_half_byte(b, eta);
            assert_eq!((valid.bit() == 1).then_some(c), expected);
        }
    }
}

/// `μ` for an ACVP case: given (`externalMu`), from `M'` (`internal`), or
/// from `M` and the context (pure `external`). `None` for HashML-DSA, which
/// this crate does not implement.
fn mu(case: &AcvpCase<'_>, tr: &[u8]) -> Option<[u8; 64]> {
    let (group, t) = (case.group, case.test);
    let field = |name: &str| hex(t[name].as_str().unwrap());
    match (
        group["signatureInterface"].as_str(),
        group["preHash"].as_str(),
    ) {
        (Some("internal"), _) if group["externalMu"] == true => {
            Some(field("mu").try_into().unwrap())
        }
        (Some("internal"), _) => {
            let mut mu = [0; 64];
            shake256_into(&[tr, &field("message")], &mut mu);
            Some(mu)
        }
        (Some("external"), Some("pure")) => {
            message_representative(tr, &field("context"), &field("message"))
        }
        _ => None,
    }
}

#[test]
fn acvp_keygen() {
    let acvp = Acvp::load("ML-DSA-keyGen-FIPS204");
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        let xi = hex(case.test["seed"].as_str().unwrap());
        let (mut pk, mut sk) = (std::vec![0; set.pk_len()], std::vec![0; set.sk_len()]);
        set.keygen(&xi.try_into().unwrap(), &mut pk, &mut sk, &dit::enable());
        let id = &case.test["tcId"];
        assert_eq!(pk, hex(case.expected["pk"].as_str().unwrap()), "tcId {id}");
        assert_eq!(sk, hex(case.expected["sk"].as_str().unwrap()), "tcId {id}");

        // The public key, recomputed from the expanded private key alone.
        let mut derived = std::vec![0; set.pk_len()];
        assert!(
            set.public_key(&sk, &mut derived, &dit::enable()),
            "tcId {id}"
        );
        assert_eq!(derived, pk, "tcId {id}");
        sk[200] ^= 1;
        assert!(
            !set.public_key(&sk, &mut derived, &dit::enable()),
            "tcId {id}"
        );
    }
}

#[test]
fn acvp_sign() {
    let acvp = Acvp::load("ML-DSA-sigGen-FIPS204");
    let mut checked = 0;
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        let sk = hex(case.test["sk"].as_str().unwrap());
        let Some(mu) = mu(&case, secret_key_hash(&sk)) else {
            continue;
        };
        let rnd = if case.group["deterministic"] == true {
            [0; 32]
        } else {
            hex(case.test["rnd"].as_str().unwrap()).try_into().unwrap()
        };
        let mut sig = std::vec![0; set.sig_len()];
        assert!(set.sign(&sk, &mu, &rnd, &mut sig, &dit::enable()));
        let expected = hex(case.expected["signature"].as_str().unwrap());
        assert_eq!(sig, expected, "tcId {}", case.test["tcId"]);
        checked += 1;
    }
    assert!(checked >= 240, "{checked}");
}

#[test]
fn acvp_verify() {
    let acvp = Acvp::load("ML-DSA-sigVer-FIPS204");
    let mut checked = 0;
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        let pk = hex(case.test["pk"].as_str().unwrap());
        let Some(mu) = mu(&case, &public_key_hash(&pk)) else {
            continue;
        };
        let sig = hex(case.test["signature"].as_str().unwrap());
        let passed = case.expected["testPassed"].as_bool().unwrap();
        assert_eq!(
            set.verify(&pk, &mu, &sig),
            passed,
            "tcId {}",
            case.test["tcId"]
        );
        checked += 1;
    }
    assert!(checked >= 120, "{checked}");
}

/// Wycheproof's verification cases: hint encodings, norm boundaries,
/// contexts, wrong lengths. Raw public keys only; the SPKI path is tested
/// with the public API.
#[test]
fn wycheproof_verify() {
    for (file, set) in [
        ("mldsa_44_verify_test", ParameterSet::MlDsa44),
        ("mldsa_65_verify_test", ParameterSet::MlDsa65),
        ("mldsa_87_verify_test", ParameterSet::MlDsa87),
    ] {
        for group in wycheproof(file)["testGroups"].as_array().unwrap() {
            let pk = hex(group["publicKey"].as_str().unwrap());
            for t in group["tests"].as_array().unwrap() {
                let msg = hex(t["msg"].as_str().unwrap());
                let ctx = t["ctx"].as_str().map(hex).unwrap_or_default();
                let sig = hex(t["sig"].as_str().unwrap());
                let ok = message_representative(&public_key_hash(&pk), &ctx, &msg)
                    .is_some_and(|mu| set.verify(&pk, &mu, &sig));
                assert_eq!(ok, t["result"] == "valid", "{file} tcId {}", t["tcId"]);
            }
        }
    }
}

/// Signing with random keys and messages verifies, and rejects a changed
/// message.
#[test]
fn sign_verify_round_trip() {
    for set in [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ] {
        let (mut pk, mut sk) = (std::vec![0; set.pk_len()], std::vec![0; set.sk_len()]);
        set.keygen(&rand::random(), &mut pk, &mut sk, &dit::enable());
        let msg: Vec<u8> = (0..rand::random_range(0..100))
            .map(|_| rand::random())
            .collect();
        let mu = message_representative(&public_key_hash(&pk), b"", &msg).unwrap();
        let mut sig = std::vec![0; set.sig_len()];
        assert!(set.sign(&sk, &mu, &rand::random(), &mut sig, &dit::enable()));
        assert!(set.verify(&pk, &mu, &sig));
        let other = message_representative(&public_key_hash(&pk), b"x", &msg).unwrap();
        assert!(!set.verify(&pk, &other, &sig));
    }
}
