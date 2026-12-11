use super::poly::{self, Q};
use super::*;
use crate::platform::dit;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec;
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
    set.keygen(
        d.try_into().unwrap(),
        z.try_into().unwrap(),
        &mut dk,
        &mut PublicKey::new(),
        &dit::enable(),
    );
    dk
}

fn public_key(set: ParameterSet, ek: &[u8]) -> PublicKey {
    let mut pk = PublicKey::new();
    set.public_key(ek, &mut pk);
    pk
}

fn encaps_vec(set: ParameterSet, ek: &[u8], m: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut c = std::vec![0; set.ct_len()];
    let k = set.encaps(
        &public_key(set, ek),
        m.try_into().unwrap(),
        &mut c,
        &dit::enable(),
    );
    (c, k)
}

fn decaps(set: ParameterSet, dk: &[u8], c: &[u8]) -> [u8; 32] {
    let ek = public_key(set, set.ek_and_hash(dk).unwrap().0);
    set.decaps(dk, &ek, c, &dit::enable()).unwrap()
}

/// An empty `c` would otherwise pass re-encryption, and yield a secret that
/// anyone with `ek` can compute.
#[test]
fn decaps_rejects_wrong_lengths() {
    let set = ParameterSet::MlKem768;
    let (d, z): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
    let dk = keygen_vec(set, &d, &z);
    let ek = public_key(set, set.ek_and_hash(&dk).unwrap().0);
    let c = vec![0; set.ct_len()];
    let dit = dit::enable();
    assert!(set.decaps(&dk, &ek, &c, &dit).is_ok());
    assert!(set.decaps(&dk, &ek, &[], &dit).is_err());
    assert!(set.decaps(&dk, &ek, &c[1..], &dit).is_err());
    assert!(set.decaps(&dk[1..], &ek, &c, &dit).is_err());
}

/// A bit flipped in any byte of `c` gives `K̄ = J(z || c)`: the re-encryption
/// check spans the whole ciphertext (wolfSSL's SIMD compare skipped its tail,
/// CVE-2026-10097 / CVE-2026-6330).
#[test]
fn every_ciphertext_byte_is_checked() {
    for set in [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ] {
        let (d, z): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
        let dk = keygen_vec(set, &d, &z);
        let (c, k) = encaps_vec(
            set,
            set.ek_and_hash(&dk).unwrap().0,
            &rand::random::<[u8; 32]>(),
        );
        assert_eq!(decaps(set, &dk, &c), k);
        for i in 0..c.len() {
            let mut forged = c.clone();
            forged[i] ^= 1 << rand::random_range(0..8);
            let mut rejected = [0; 32];
            shake256_into(&[&z, &forged], &mut rejected);
            assert_eq!(decaps(set, &dk, &forged), rejected, "{set:?} byte {i}");
        }
    }
}

/// FIPS 203 Appendix A's tables, from their definitions, times `R = 2^16`
/// and centred, and in the rows the transposed NTT takes them.
#[test]
fn tables_match_fips203() {
    let q = i64::from(Q);
    let pow = |e: u32| (0..e).fold(1i64, |acc, _| (acc * 17).rem_euclid(q));
    let montgomery = |x: i64| {
        let x = (x << 16).rem_euclid(q);
        if x > q >> 1 { x - q } else { x }
    };
    let bitrev7 = |i: usize| u32::try_from(i).unwrap().reverse_bits() >> 25;
    let zeta = |i: usize| montgomery(pow(bitrev7(i)));
    for (i, &z) in poly::ZETAS.iter().enumerate() {
        assert_eq!(i64::from(z), zeta(i), "zeta {i}");
    }
    let rows =
        |table: &[poly::Row], blocks: &[usize], index: &dyn Fn(usize, usize, usize) -> i64| {
            let mut rows = table.iter();
            for &blocks in blocks {
                for b in 0..blocks {
                    let row = rows.next().unwrap();
                    for (r, &z) in row.iter().enumerate() {
                        assert_eq!(
                            i64::from(z),
                            index(blocks, r, b),
                            "{blocks} blocks, row {b}, lane {r}"
                        );
                    }
                }
            }
        };
    rows(&poly::NTT_LANE_ZETAS, &[1, 2, 4], &|blocks, r, b| {
        zeta(16 * blocks + r * blocks + b)
    });
    rows(&poly::INVERSE_LANE_ZETAS, &[4, 2, 1], &|blocks, r, b| {
        zeta(32 * blocks - 1 - r * blocks - b)
    });
    rows(&poly::GAMMA_ROWS, &[8], &|_, r, j| {
        montgomery(pow(2 * bitrev7(8 * r + j) + 1))
    });
}

/// Barrett reduction on every 16-bit input, and Montgomery reduction on
/// random inputs within its bound, `|a| < q 2^15`.
#[test]
fn reductions_are_exact() {
    let q = i32::from(Q);
    for a in i16::MIN..=i16::MAX {
        let r = i32::from(poly::barrett_reduce(a));
        assert_eq!((i32::from(a) - r).rem_euclid(q), 0, "a {a}");
        assert!(r.abs() <= q >> 1, "a {a}");
    }
    for _ in 0..1 << 16 {
        let a = rand::random_range(-(q << 15) + 1..q << 15);
        let r = i64::from(poly::montgomery_reduce(a));
        assert_eq!(
            ((r << 16) - i64::from(a)).rem_euclid(i64::from(q)),
            0,
            "a {a}"
        );
        assert!(r.abs() < i64::from(q), "a {a}");
    }
}

/// `Compress_d` against its definition, `round(2^d x / q) mod 2^d`, on every
/// input: its division-free form is exact only on a bounded range.
#[test]
fn compress_is_exact() {
    let q = u32::from(Q.cast_unsigned());
    for d in [1, 4, 5, 10, 11] {
        for x in 0..q {
            let expected = (2 * (x << d) + q).div_euclid(2 * q) & ((1 << d) - 1);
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
                let k = decaps(set, &field("dk"), &field("c"));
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
                assert_eq!(
                    set.check_dk(&field("dk"), &dit::enable()),
                    passed,
                    "tcId {id}"
                );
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
                    let k = decaps(set, &dk, &c);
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

/// The AVX2 kernels agree with the portable ones on random inputs within
/// their bounds.
#[cfg(target_feature = "sse2")]
#[test]
fn avx2_matches_portable() {
    use super::poly::Poly;
    use super::{soft, x86};
    use crate::platform::cpu::MlKemAvx2;
    type Portable = fn(&mut Poly);
    type Avx2 = fn(MlKemAvx2, &mut Poly);
    let Some(token) = MlKemAvx2::get() else {
        return;
    };
    let poly =
        |low: i16, high: i16| -> Poly { core::array::from_fn(|_| rand::random_range(low..high)) };
    for _ in 0..64 {
        let f = poly(-Q + 1, Q);
        let kernels: [(Portable, Avx2); 3] = [
            (soft::ntt, x86::ntt),
            (soft::inverse_ntt, x86::inverse_ntt),
            (soft::transpose, x86::transpose),
        ];
        for (portable, avx2) in kernels {
            let (mut a, mut b) = (f, f);
            portable(&mut a);
            avx2(token, &mut b);
            assert_eq!(a, b);
        }
        let a: [Poly; 4] = core::array::from_fn(|_| poly(0, Q));
        let b: [Poly; 4] = core::array::from_fn(|_| poly(-(Q >> 1), (Q >> 1) + 1));
        assert_eq!(
            soft::inner_product(&a, &b),
            x86::inner_product(token, &a, &b)
        );
        // Past `N`, the counts differ by where each stops; only `< N` matters.
        let block = core::array::from_fn(|_| rand::random());
        let start = rand::random_range(0..N);
        let (mut a, mut b) = (f, f);
        let filled = soft::sample_ntt(&mut a, start, &block).min(N);
        assert_eq!(filled, x86::sample_ntt(token, &mut b, start, &block).min(N));
        assert_eq!(a[..filled], b[..filled]);
    }
}
