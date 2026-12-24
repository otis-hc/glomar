use super::*;
use crate::digest::{SHA256, digest};
use crate::ntruprime::Randomness;
use crate::ntruprime::tests::{Drbg, upper_hex};
use crate::test_vectors::damaged;
use core::fmt::Write;
use std::{string::String, vec, vec::Vec};

/// liboqs's `tests/KATs/sig/kats.json` at 4c8c4d5 (2026-11-18), for its
/// round-3 UOV (pqov 7409e03): SHA-256 of `kat_sig`'s output for the
/// `pkc-skc` variants, its first entry (`single`) and all 100 (`all`).
const SETS: [(ParameterSet, &str, &str, &str); 4] = [
    (
        ParameterSet::Ip,
        "OV-Ip-pkc-skc",
        "d7cb3b169a4b5170da8836721adc18ac146e5f504356552d800e7d8cc0d7fc8a",
        "02a23b8febb8feaf629cd85bd629a2dff6f0da5fd40e29c3765faa963eb6eee8",
    ),
    (
        ParameterSet::Is,
        "OV-Is-pkc-skc",
        "6fe28b2d1a7186c9d826a33f770eea02976b429219a21f812e5db599f5b71a80",
        "9b5351ed9d4423b1cc1746bdcf9ac19db8f367afb6ef57e963fff35e3031e316",
    ),
    (
        ParameterSet::Three,
        "OV-III-pkc-skc",
        "d3614478d2c5fc991e84e1e6aa4b7732e83be9c8cae61d7b8abd0ee7dd59a6f4",
        "366c037d8285c1d7913f0db363cf3cd57afdacc7d64de8b506a17dce96b95d38",
    ),
    (
        ParameterSet::Five,
        "OV-V-pkc-skc",
        "38c8e18ffe94cdc331294cb05b0e28b8b0cc7903db5331cee4c88cb84e61450a",
        "31aebc803483ef47be9e0249e9105a08a8f1660bf0d6eca5051221fc04477e05",
    ),
];

fn keygen(set: ParameterSet, seed: &[u8; SEED_LEN], tier: UovTier) -> Vec<u8> {
    let mut pk = vec![0; set.pk_len()];
    set.keygen(seed, &mut pk, tier);
    pk
}

fn sign(
    set: ParameterSet,
    seed: &[u8; SEED_LEN],
    msg: &[u8],
    salt: &[u8; 16],
    tier: UovTier,
) -> Vec<u8> {
    let mut sig = vec![0; set.sig_len()];
    assert!(set.sign(seed, msg, salt, &mut sig, tier));
    sig
}

/// liboqs's `kat_sig` output: the NIST `CTR_DRBG` seeded with `0..48`
/// draws each entry's seed and message, and the seed's own `CTR_DRBG` the
/// key's `seed_sk` and the signature's salt; `sm` is `msg || sig`.
fn kat_sig(set: ParameterSet, entries: usize) -> String {
    let tier = UovTier::get();
    let entropy = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let mut top = Drbg::new(&entropy);
    let mut out = String::new();
    for count in 0..entries {
        let mut seed = [0; 48];
        top.fill(&mut seed);
        let mut msg = vec![0; 33 * (count + 1)];
        top.fill(&mut msg);
        let mut rng = Drbg::new(&seed);
        let mut seed_sk = [0; SEED_LEN];
        rng.fill(&mut seed_sk);
        let pk = keygen(set, &seed_sk, tier);
        let mut salt = [0; 16];
        rng.fill(&mut salt);
        let sig = sign(set, &seed_sk, &msg, &salt, tier);
        assert!(set.verify(&pk, &msg, &sig, tier), "{set:?} {count}");
        let sm = [&msg[..], &sig].concat();
        write!(
            out,
            "count = {count}\nseed = {}\nmlen = {}\nmsg = {}\npk = {}\nsk = {}\nsmlen = {}\nsm = {}\n",
            upper_hex(&seed),
            msg.len(),
            upper_hex(&msg),
            upper_hex(&pk),
            upper_hex(&seed_sk),
            sm.len(),
            upper_hex(&sm),
        )
        .unwrap();
        if count + 1 != entries {
            out.push('\n');
        }
    }
    out
}

fn sha256_hex(text: &str) -> String {
    upper_hex(digest(&SHA256, text.as_bytes()).as_ref()).to_lowercase()
}

#[test]
fn known_answer_first_entry() {
    for (set, name, single, _) in SETS {
        assert_eq!(sha256_hex(&kat_sig(set, 1)), single, "{name}");
    }
}

/// All 100 entries: a few seconds in release.
#[test]
#[ignore = "slow"]
fn known_answers_all() {
    for (set, name, _, all) in SETS {
        assert_eq!(sha256_hex(&kat_sig(set, 100)), all, "{name}");
    }
}

/// Every tier makes the same keys and signatures as the portable one.
#[test]
fn tiers_agree() {
    let tiers = UovTier::available();
    let soft = tiers
        .iter()
        .copied()
        .find(|t| matches!(t, UovTier::SoftUov(_)))
        .unwrap();
    for (set, name, ..) in SETS {
        let seed: [u8; SEED_LEN] = rand::random();
        let msg: Vec<u8> = (0..rand::random_range(0..200))
            .map(|_| rand::random())
            .collect();
        let salt = rand::random();
        let pk = keygen(set, &seed, soft);
        let sig = sign(set, &seed, &msg, &salt, soft);
        for &tier in &tiers {
            assert_eq!(keygen(set, &seed, tier), pk, "{name} {}", tier.backend());
            assert_eq!(
                sign(set, &seed, &msg, &salt, tier),
                sig,
                "{name} {}",
                tier.backend()
            );
            assert!(
                set.verify(&pk, &msg, &sig, tier),
                "{name} {}",
                tier.backend()
            );
        }
    }
}

/// A damaged signature, message or public key fails to verify. Of the
/// public key, only its length and seed: a `P3` entry whose coefficient
/// `s_i s_j` is zero leaves `P(s)` as it was.
#[test]
fn rejects_damage() {
    let tier = UovTier::get();
    for (set, name, ..) in SETS {
        let seed: [u8; SEED_LEN] = rand::random();
        let msg: [u8; 32] = rand::random();
        let pk = keygen(set, &seed, tier);
        let sig = sign(set, &seed, &msg, &rand::random(), tier);
        for bad in damaged(&sig, 4) {
            assert!(!set.verify(&pk, &msg, &bad, tier), "{name} sig");
        }
        for bad in damaged(&msg, 2) {
            assert!(!set.verify(&pk, &bad, &sig, tier), "{name} msg");
        }
        let mut bad_seed = pk.clone();
        let bit = rand::random_range(0..SEED_PK_LEN * 8);
        bad_seed[bit >> 3] ^= 1 << (bit & 7);
        for bad in damaged(&pk, 2).into_iter().chain([bad_seed]) {
            assert!(!set.verify(&bad, &msg, &sig, tier), "{name} pk");
        }
    }
}

#[test]
fn inverses() {
    for (field, size) in [(Field::Gf16, 16), (Field::Gf256, 256)] {
        assert_eq!(field.inv(0), 0);
        for a in 1..size {
            let a = u8::try_from(a).unwrap();
            assert_eq!(field.mul(a, field.inv(a)), 1, "{field:?} {a}");
        }
    }
}

/// Each tier's kernels match element-wise products, at every length up to
/// the longest vector they take.
#[test]
fn kernels_match_scalar_products() {
    for (field, size) in [(Field::Gf16, 16u8), (Field::Gf256, 0)] {
        let element = || -> u8 {
            let x: u8 = rand::random();
            if size == 0 { x } else { x & (size - 1) }
        };
        let scaled = |y: &mut [u8], x: &[u8], c: u8| {
            let len = match field {
                Field::Gf16 => y.len() * 2,
                Field::Gf256 => y.len(),
            };
            for i in 0..len {
                let sum = get(field, y, i) ^ field.mul(c, get(field, x, i));
                set(field, y, i, sum);
            }
        };
        for tier in UovTier::available() {
            for len in 1..=MAX_ITEM {
                let random = |n: usize| -> Vec<u8> { (0..n).map(|_| rand::random()).collect() };
                let count = rand::random_range(1..8);
                let cs: Vec<u8> = (0..count).map(|_| element()).collect();
                let (x, y) = (random(len), random(len));
                let mut got = y.clone();
                let mut want = y.clone();
                axpy(tier, field, &mut got, &x, cs[0]);
                scaled(&mut want, &x, cs[0]);
                assert_eq!(got, want, "{field:?} axpy {len} {}", tier.backend());

                let ys = random(len * count);
                let (mut got, mut want) = (ys.clone(), ys);
                outer(tier, field, &mut got, &x, &cs);
                for (y, &c) in want.chunks_exact_mut(len).zip(&cs) {
                    scaled(y, &x, c);
                }
                assert_eq!(got, want, "{field:?} outer {len} {}", tier.backend());

                let xs = random(len * count);
                let (mut got, mut want) = (y.clone(), y);
                combine(tier, field, &mut got, &xs, &cs);
                for (x, &c) in xs.chunks_exact(len).zip(&cs) {
                    scaled(&mut want, x, c);
                }
                assert_eq!(got, want, "{field:?} combine {len} {}", tier.backend());
            }
        }
    }
}
