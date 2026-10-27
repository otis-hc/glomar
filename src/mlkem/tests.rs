use super::poly::{self, Q};
use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

fn parameter_set(name: &str) -> ParameterSet {
    match name {
        "ML-KEM-512" => ParameterSet::MlKem512,
        "ML-KEM-768" => ParameterSet::MlKem768,
        "ML-KEM-1024" => ParameterSet::MlKem1024,
        _ => panic!("{name}"),
    }
}

fn keygen_vec(set: ParameterSet, d: &[u8], z: &[u8]) -> Vec<u8> {
    let mut dk = std::vec![0; set.dk_len()];
    set.keygen(d.try_into().unwrap(), z.try_into().unwrap(), &mut dk);
    dk
}

fn encaps_vec(set: ParameterSet, ek: &[u8], m: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut c = std::vec![0; set.ct_len()];
    let k = set.encaps(ek, m.try_into().unwrap(), &mut c);
    (c, k)
}

/// FIPS 203 Appendix A's tables, from their definitions.
#[test]
fn tables_match_fips203() {
    let pow = |e: u32| (0..e).fold(1u32, |acc, _| (acc * 17).rem_euclid(Q));
    let bitrev7 = |i: u32| i.reverse_bits() >> 25;
    for (i, (&zeta, &gamma)) in (0..).zip(poly::ZETAS.iter().zip(&poly::GAMMAS)) {
        assert_eq!(zeta, pow(bitrev7(i)), "zeta {i}");
        assert_eq!(gamma, pow(2 * bitrev7(i) + 1), "gamma {i}");
    }
}

/// `Compress_d` against its definition, `round(2^d x / q) mod 2^d`, on every
/// input: its division-free form is exact only on a bounded range.
#[test]
fn compress_is_exact() {
    for d in [1, 4, 5, 10, 11] {
        for x in 0..Q {
            let expected = (2 * (x << d) + Q).div_euclid(2 * Q) & ((1 << d) - 1);
            assert_eq!(poly::compress(x, d), expected, "x {x}, d {d}");
        }
    }
}

#[test]
fn acvp_keygen() {
    let acvp = Acvp::load("ML-KEM-keyGen-FIPS203");
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        let t = case.test;
        let dk = keygen_vec(
            set,
            &hex(t["d"].as_str().unwrap()),
            &hex(t["z"].as_str().unwrap()),
        );
        let ek = set.ek_and_hash(&dk).unwrap().0;
        assert_eq!(
            ek,
            hex(case.expected["ek"].as_str().unwrap()),
            "tcId {}",
            t["tcId"]
        );
        assert_eq!(
            dk,
            hex(case.expected["dk"].as_str().unwrap()),
            "tcId {}",
            t["tcId"]
        );
    }
}

/// Encapsulation, decapsulation (including implicit rejection), and both
/// key checks.
#[test]
fn acvp_encap_decap() {
    let acvp = Acvp::load("ML-KEM-encapDecap-FIPS203");
    for case in acvp.cases() {
        let set = parameter_set(case.group["parameterSet"].as_str().unwrap());
        let (t, expected) = (case.test, case.expected);
        let field = |name: &str| hex(t[name].as_str().unwrap());
        let id = &t["tcId"];
        match case.group["function"].as_str().unwrap() {
            "encapsulation" => {
                let (c, k) = encaps_vec(set, &field("ek"), &field("m"));
                assert_eq!(c, hex(expected["c"].as_str().unwrap()), "tcId {id}");
                assert_eq!(
                    k.as_slice(),
                    hex(expected["k"].as_str().unwrap()),
                    "tcId {id}"
                );
            }
            "decapsulation" => {
                let k = set.decaps(&field("dk"), &field("c"));
                assert_eq!(
                    k.as_slice(),
                    hex(expected["k"].as_str().unwrap()),
                    "tcId {id}"
                );
            }
            "encapsulationKeyCheck" => {
                let passed = expected["testPassed"].as_bool().unwrap();
                assert_eq!(set.check_ek(&field("ek")), passed, "tcId {id}");
            }
            "decapsulationKeyCheck" => {
                let passed = expected["testPassed"].as_bool().unwrap();
                assert_eq!(set.check_dk(&field("dk")), passed, "tcId {id}");
            }
            other => panic!("{other}"),
        }
    }
}

/// Wycheproof's (and C2SP CCTV's) cases: keys from seeds, decapsulation of
/// valid, malleated and wrong-length ciphertexts, and encapsulation to keys
/// failing the modulus check.
#[test]
fn wycheproof_mlkem() {
    for bits in ["512", "768", "1024"] {
        let file = std::format!("mlkem_{bits}_test");
        for group in wycheproof(&file)["testGroups"].as_array().unwrap() {
            let set = parameter_set(group["parameterSet"].as_str().unwrap());
            for t in group["tests"].as_array().unwrap() {
                let seed = hex(t["seed"].as_str().unwrap());
                let c = hex(t["c"].as_str().unwrap());
                let valid = seed.len() == 64 && c.len() == set.ct_len();
                assert_eq!(valid, t["result"] == "valid", "{file} tcId {}", t["tcId"]);
                if valid {
                    let dk = keygen_vec(set, &seed[..32], &seed[32..]);
                    let k = set.decaps(&dk, &c);
                    assert_eq!(
                        k.as_slice(),
                        hex(t["K"].as_str().unwrap()),
                        "{file} tcId {}",
                        t["tcId"]
                    );
                }
            }
        }

        let file = std::format!("mlkem_{bits}_encaps_test");
        for group in wycheproof(&file)["testGroups"].as_array().unwrap() {
            let set = parameter_set(group["parameterSet"].as_str().unwrap());
            for t in group["tests"].as_array().unwrap() {
                let (ek, m) = (
                    hex(t["ek"].as_str().unwrap()),
                    hex(t["m"].as_str().unwrap()),
                );
                let valid = set.check_ek(&ek) && m.len() == 32;
                assert_eq!(valid, t["result"] == "valid", "{file} tcId {}", t["tcId"]);
                if valid {
                    let (c, k) = encaps_vec(set, &ek, &m);
                    assert_eq!(
                        c,
                        hex(t["c"].as_str().unwrap()),
                        "{file} tcId {}",
                        t["tcId"]
                    );
                    assert_eq!(
                        k.as_slice(),
                        hex(t["K"].as_str().unwrap()),
                        "{file} tcId {}",
                        t["tcId"]
                    );
                }
            }
        }
    }
}
