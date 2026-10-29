use super::*;
use crate::platform::dit;
use crate::test_vectors::{Acvp, AcvpCase, hex};
use std::vec::Vec;

fn parameter_set(name: &str) -> ParameterSet {
    match name {
        "SLH-DSA-SHA2-128s" => ParameterSet::Sha2_128s,
        "SLH-DSA-SHA2-128f" => ParameterSet::Sha2_128f,
        "SLH-DSA-SHA2-192s" => ParameterSet::Sha2_192s,
        "SLH-DSA-SHA2-192f" => ParameterSet::Sha2_192f,
        "SLH-DSA-SHA2-256s" => ParameterSet::Sha2_256s,
        "SLH-DSA-SHA2-256f" => ParameterSet::Sha2_256f,
        "SLH-DSA-SHAKE-128s" => ParameterSet::Shake128s,
        "SLH-DSA-SHAKE-128f" => ParameterSet::Shake128f,
        "SLH-DSA-SHAKE-192s" => ParameterSet::Shake192s,
        "SLH-DSA-SHAKE-192f" => ParameterSet::Shake192f,
        "SLH-DSA-SHAKE-256s" => ParameterSet::Shake256s,
        "SLH-DSA-SHAKE-256f" => ParameterSet::Shake256f,
        _ => panic!("{name}"),
    }
}

/// Whether a case is HashSLH-DSA, which this crate does not implement.
fn is_prehash(case: &AcvpCase<'_>) -> bool {
    case.group["preHash"] == "preHash"
}

/// The message parts a case signs: `M'` itself (`internal`), or pure
/// SLH-DSA's `0 || |ctx| || ctx || M` (`external`).
fn message(case: &AcvpCase<'_>) -> [Vec<u8>; 2] {
    let t = case.test;
    let msg = hex(t["message"].as_str().unwrap());
    if case.group["signatureInterface"] == "internal" {
        return [Vec::new(), msg];
    }
    let ctx = hex(t["context"].as_str().unwrap());
    let mut prefix = std::vec![0, u8::try_from(ctx.len()).unwrap()];
    prefix.extend(ctx);
    [prefix, msg]
}

/// Whether `set` is a fast (`f`) one; key generation and signing for the
/// small (`s`) ones take minutes in debug builds.
const fn is_fast(set: ParameterSet) -> bool {
    set.params().hp <= 4
}

/// ACVP key generation for the fast sets, and one signing case each;
/// [`acvp_all`] runs every case.
#[test]
fn acvp_keygen_sign() {
    acvp_keygen_cases(is_fast);
    acvp_sign_cases(|set, first_of_set| is_fast(set) && first_of_set);
}

/// Every ACVP key generation and signing case: run with
/// `cargo test --release -- --ignored`.
#[test]
#[ignore = "slow: SLH-DSA-*s key generation and signing"]
fn acvp_all() {
    acvp_keygen_cases(|_| true);
    acvp_sign_cases(|_, _| true);
}

fn acvp_keygen_cases(select: impl Fn(ParameterSet) -> bool) {
    let acvp = Acvp::load("SLH-DSA-keyGen-FIPS205");
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        if !select(set) {
            continue;
        }
        let field = |name: &str| hex(case.test[name].as_str().unwrap());
        let seed = [field("skSeed"), field("skPrf"), field("pkSeed")].concat();
        let mut sk = std::vec![0; set.sk_len()];
        set.keygen(&seed, &mut sk, &dit::enable());
        let id = &case.test["tcId"];
        assert_eq!(sk, hex(case.expected["sk"].as_str().unwrap()), "tcId {id}");
        assert_eq!(
            sk[set.pk_len()..],
            hex(case.expected["pk"].as_str().unwrap()),
            "tcId {id}"
        );
    }
}

fn acvp_sign_cases(select: impl Fn(ParameterSet, bool) -> bool) {
    let acvp = Acvp::load("SLH-DSA-sigGen-FIPS205");
    let mut seen = Vec::new();
    let mut checked = 0;
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        if is_prehash(&case) || !select(set, !seen.contains(&set)) {
            continue;
        }
        seen.push(set);
        let msg = message(&case);
        let sk = hex(case.test["sk"].as_str().unwrap());
        let addrnd = if case.group["deterministic"] == true {
            sk[2 * set.n()..3 * set.n()].to_vec()
        } else {
            hex(case.test["additionalRandomness"].as_str().unwrap())
        };
        let mut sig = std::vec![0; set.sig_len()];
        set.sign(&sk, &[&msg[0], &msg[1]], &addrnd, &mut sig, &dit::enable());
        let expected = hex(case.expected["signature"].as_str().unwrap());
        assert!(sig == expected, "tcId {}", case.test["tcId"]);
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn acvp_verify() {
    let acvp = Acvp::load("SLH-DSA-sigVer-FIPS205");
    let mut checked = 0;
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        if is_prehash(&case) {
            continue;
        }
        let msg = message(&case);
        let pk = hex(case.test["pk"].as_str().unwrap());
        let sig = hex(case.test["signature"].as_str().unwrap());
        let passed = case.expected["testPassed"].as_bool().unwrap();
        assert_eq!(
            set.verify(&pk, &[&msg[0], &msg[1]], &sig),
            passed,
            "tcId {}",
            case.test["tcId"]
        );
        checked += 1;
    }
    assert!(checked >= 300, "{checked}");
}
