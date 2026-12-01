use super::matrix::{self, BLOCK_ROWS, Block, empty_block};
use super::*;
use crate::ntruprime::Randomness;
use crate::ntruprime::tests::{Drbg, upper_hex};
use core::fmt::Write;
use std::{boxed::Box, format, string::String, vec, vec::Vec};

fn file_name(set: ParameterSet) -> String {
    let p = set.params();
    let prefix = if p.ephemeral { "efrodokem" } else { "frodokem" };
    let expander = match p.expander {
        Expander::Aes => "aes",
        Expander::Shake => "shake",
    };
    format!("{prefix}-{}-{expander}", p.n)
}

/// A zero [`Rows`] on the heap.
fn rows() -> Box<Rows> {
    vec![[0; MAX_N]; NBAR]
        .into_boxed_slice()
        .try_into()
        .unwrap()
}

/// The reference's secret key, `s || pk || S^T || pkh`.
fn reference_sk(p: &Params, randomness: &[u8], pk: &[u8], pkh: &[u8]) -> Vec<u8> {
    let (s, seed_se, _) = p.split_randomness(randomness).unwrap();
    let mut st = rows();
    p.secret_matrix(seed_se, &mut st);
    let st = st
        .iter()
        .flat_map(|row| &row[..p.n])
        .flat_map(|x| x.to_le_bytes());
    s.iter()
        .chain(pk)
        .copied()
        .chain(st)
        .chain(pkh[..p.sec()].iter().copied())
        .collect()
}

/// The reference's `PQCkemKAT_*.rsp`, regenerated as its `PQCgenKAT_kem.c`
/// does for as many entries as `vectors/frodokem` keeps.
#[test]
fn known_answers() {
    for set in ParameterSet::ALL {
        let name = file_name(set);
        let path = format!("{}/vectors/frodokem/{name}.rsp", env!("CARGO_MANIFEST_DIR"));
        let expected = std::fs::read_to_string(&path).unwrap();
        let p = set.params();
        let entropy = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let mut seeds = Drbg::new(&entropy);
        let mut regenerated = format!("{}\n\n", expected.lines().next().unwrap());
        for count in 0..expected.matches("count = ").count() {
            let mut seed = [0; 48];
            seeds.fill(&mut seed);
            let mut rng = Drbg::new(&seed);
            let mut randomness = vec![0; p.keygen_len()];
            rng.fill(&mut randomness);
            let mut pk = vec![0; p.pk_len()];
            let pkh = p.keygen_into(&randomness, &mut pk);
            let sk = reference_sk(&p, &randomness, &pk, &pkh);
            let mut mu_salt = vec![0; p.sec() + p.salt_len()];
            rng.fill(&mut mu_salt);
            let mut ct = vec![0; p.ct_len()];
            let ss = p.encaps(&pk, &pkh, &mu_salt, &mut ct);
            assert_eq!(p.decaps(&randomness, &pkh, &ct), ss, "{name} {count}");
            write!(
                regenerated,
                "count = {count}\nseed = {}\npk = {}\nsk = {}\nct = {}\nss = {}\n\n",
                upper_hex(&seed),
                upper_hex(&pk),
                upper_hex(&sk),
                upper_hex(&ct),
                upper_hex(&ss[..p.sec()]),
            )
            .unwrap();
        }
        for (line, (got, want)) in regenerated.lines().zip(expected.lines()).enumerate() {
            assert_eq!(got, want, "{name}.rsp line {}", line + 1);
        }
        assert_eq!(regenerated.len(), expected.len(), "{name}");
    }
}

/// A flipped bit anywhere, salt included, gets the secret of `s`.
#[test]
fn rejects_modified_ciphertexts() {
    for set in ParameterSet::ALL {
        let p = set.params();
        let randomness: Vec<u8> = (0..p.keygen_len()).map(|_| rand::random()).collect();
        let mut pk = vec![0; p.pk_len()];
        let pkh = p.keygen_into(&randomness, &mut pk);
        let mu_salt: Vec<u8> = (0..p.sec() + p.salt_len())
            .map(|_| rand::random())
            .collect();
        let mut ct = vec![0; p.ct_len()];
        let ss = p.encaps(&pk, &pkh, &mu_salt, &mut ct);
        assert_eq!(p.decaps(&randomness, &pkh, &ct), ss, "{set:?}");

        let bit = rand::random_range(0..ct.len() * 8);
        ct[bit >> 3] ^= 1 << (bit & 7);
        assert_eq!(
            p.decaps(&randomness, &pkh, &ct),
            p.shared_secret(&ct, &randomness[..p.sec()]),
            "{set:?} bit {bit}"
        );
    }
}

/// Every available tier's products match the portable ones on random rows.
#[test]
fn tiers_agree() {
    let n = [640, 976, MAX_N][rand::random_range(0..3)];
    let mut block: Box<Block> = Box::new(empty_block());
    block.iter_mut().flatten().for_each(|b| *b = rand::random());
    let mut s = rows();
    s.iter_mut().flatten().for_each(|x| *x = rand::random());
    let s4: [[i16; BLOCK_ROWS]; NBAR] = rand::random();
    let acc: Box<Rows> = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| rand::random())
    }));
    let (mut want_as, mut want_sa) = (None, None);
    for (i, tier) in FrodoTier::available().into_iter().enumerate() {
        let got_as = matrix::mul_as(tier, &block, &s, n);
        let mut got_sa = acc.clone();
        matrix::mul_sa(tier, &block, &s4, &mut got_sa, n);
        assert_eq!(*want_as.get_or_insert(got_as), got_as, "tier {i}");
        assert!(
            *want_sa.get_or_insert_with(|| got_sa.clone()) == got_sa,
            "tier {i}"
        );
    }
}
