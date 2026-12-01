use super::*;
use crate::ntruprime::Randomness;
use crate::ntruprime::tests::{Drbg, upper_hex};
use core::fmt::Write;
use std::{format, vec, vec::Vec};

const SETS: [(ParameterSet, &str); 3] = [
    (ParameterSet::Hqc1, "hqc-1"),
    (ParameterSet::Hqc3, "hqc-3"),
    (ParameterSet::Hqc5, "hqc-5"),
];

fn keygen(p: &Params, seed: &[u8; SEED_LEN]) -> (Vec<u8>, Secret) {
    let mut ek = vec![0; p.ek_len()];
    let mut secret = Secret::EMPTY;
    p.keygen(seed, &mut ek, &mut secret);
    (ek, secret)
}

/// The reference's `PQCkemKAT_32.rsp`, regenerated as its `main_kat.c` does
/// for as many entries as `vectors/hqc` keeps.
#[test]
fn known_answers() {
    for (set, name) in SETS {
        let path = format!("{}/vectors/hqc/{name}.rsp", env!("CARGO_MANIFEST_DIR"));
        let expected = std::fs::read_to_string(&path).unwrap();
        let p = set.params();
        let entropy = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let mut seeds = Drbg::new(&entropy);
        let mut regenerated = format!("# {}\n\n", name.to_uppercase());
        for count in 0..expected.matches("count = ").count() {
            let mut seed = [0; 48];
            seeds.fill(&mut seed);
            let mut rng = Drbg::new(&seed);
            let mut dk = [0; SEED_LEN];
            rng.fill(&mut dk);
            let (ek, secret) = keygen(&p, &dk);
            let (mut m, mut salt) = (vec![0; p.k()], [0; SALT_LEN]);
            rng.fill(&mut m);
            rng.fill(&mut salt);
            let mut ct = vec![0; p.ct_len()];
            let ek_hash = hash_ek(&ek);
            let ss = p.encaps(&ek, &ek_hash, &m, &salt, &mut ct);
            assert_eq!(p.decaps(&ek, &ek_hash, &secret, &ct), ss, "{name} {count}");
            write!(
                regenerated,
                "count = {count}\nseed = {}\npk = {}\nsk = {}\nct = {}\nss = {}\n\n",
                upper_hex(&seed),
                upper_hex(&ek),
                upper_hex(&dk),
                upper_hex(&ct),
                upper_hex(&ss),
            )
            .unwrap();
        }
        for (line, (got, want)) in regenerated.lines().zip(expected.lines()).enumerate() {
            assert_eq!(got, want, "{name}.rsp line {}", line + 1);
        }
        assert_eq!(regenerated.len(), expected.len(), "{name}");
    }
}

/// Any changed bit, those past `n` in `u` included, gets the implicit
/// rejection key; and `ek` must leave `s`'s bits past `n` clear.
#[test]
fn rejects_modified_ciphertexts() {
    for (set, name) in SETS {
        let p = set.params();
        let (ek, secret) = keygen(&p, &rand::random());
        let ek_hash = hash_ek(&ek);
        let m: Vec<u8> = (0..p.k()).map(|_| rand::random()).collect();
        let mut ct = vec![0; p.ct_len()];
        let ss = p.encaps(
            &ek,
            &ek_hash,
            &m,
            &rand::random::<[u8; SALT_LEN]>(),
            &mut ct,
        );
        assert_eq!(p.decaps(&ek, &ek_hash, &secret, &ct), ss, "{name}");

        let padding = p.n_bytes() * 8 - 1;
        for bit in [rand::random_range(0..ct.len() * 8), padding] {
            let mut forged = ct.clone();
            forged[bit >> 3] ^= 1 << (bit & 7);
            let rejection = sha3_256(&[&ek_hash, &secret.sigma[..p.k()], &forged, &[3]]);
            assert_eq!(
                p.decaps(&ek, &ek_hash, &secret, &forged),
                rejection,
                "{name} bit {bit}"
            );
        }

        assert!(p.check_ek(&ek), "{name}");
        let mut bad = ek;
        *bad.last_mut().unwrap() |= 0x80;
        assert!(!p.check_ek(&bad), "{name}");
    }
}

/// Up to `t` corrupted symbols anywhere in the codeword are corrected.
#[test]
fn reed_solomon_corrects_t_errors() {
    for (set, name) in SETS {
        let p = set.params();
        for _ in 0..50 {
            let msg: Vec<u8> = (0..p.k()).map(|_| rand::random()).collect();
            let mut cdw = rs::encode(&p, &msg);
            let mut positions: Vec<usize> = (0..p.n1).collect();
            for _ in 0..rand::random_range(0..=p.t()) {
                let at = positions.swap_remove(rand::random_range(0..positions.len()));
                cdw[at] ^= rand::random_range(1..=u8::MAX);
            }
            assert_eq!(&rs::decode(&p, &cdw)[..p.k()], &msg[..], "{name}");
        }
    }
}

/// Products against a sparse factor match the sum of `a`'s rotations, on
/// every tier.
#[test]
fn multiplication_by_sparse_vectors() {
    for ((set, name), tier) in SETS
        .into_iter()
        .flat_map(|s| HqcTier::available().into_iter().map(move |t| (s, t)))
    {
        let p = set.params();
        let mut a = [0; MAX_WORDS];
        for word in &mut a {
            *word = rand::random();
        }
        p.mask_top(&mut a);
        // Distinct, as every support HQC samples.
        let mut support: Vec<u32> = (0..p.omega_r)
            .map(|_| rand::random_range(0..u32::try_from(p.n).unwrap()))
            .collect();
        support.sort_unstable();
        support.dedup();
        let mut product = [0; MAX_WORDS];
        p.mul(tier, &mut product, &a, &p.dense(tier, &support));

        let bit = |v: &Poly, i: usize| (v[i >> 6] >> (i & 63)) & 1;
        let mut expected = [0; MAX_WORDS];
        for &s in &support {
            for i in 0..p.n {
                let from = (i + p.n - usize::try_from(s).unwrap()).checked_rem(p.n);
                expected[i >> 6] ^= bit(&a, from.unwrap()) << (i & 63);
            }
        }
        assert_eq!(product, expected, "{name} {}", tier.backend());
    }
}

/// Reed-Muller decoding agrees across tiers on random words, ties included,
/// and recovers symbols under a few flipped bits per copy.
#[test]
fn reed_muller_tiers_agree() {
    for (set, name) in SETS {
        let p = set.params();
        let len = p.n1 * p.multiplicity * 2;
        let noise: Vec<u64> = (0..len).map(|_| rand::random()).collect();
        let msg: Vec<u8> = (0..p.n1).map(|_| rand::random()).collect();
        let mut corrupted = vec![0; len];
        rm::add_encoding(&msg, p.multiplicity, &mut corrupted);
        for _ in 0..len {
            corrupted[rand::random_range(0..len)] ^= 1 << rand::random_range(0..64);
        }
        let tiers = HqcTier::available();
        let soft = tiers
            .iter()
            .copied()
            .find(|t| matches!(t, HqcTier::SoftHqc(_)))
            .unwrap();
        for tier in tiers {
            assert_eq!(
                rm::decode(tier, &noise, &p),
                rm::decode(soft, &noise, &p),
                "{name}"
            );
            assert_eq!(
                &rm::decode(tier, &corrupted, &p)[..p.n1],
                &msg[..],
                "{name}"
            );
        }
    }
}
