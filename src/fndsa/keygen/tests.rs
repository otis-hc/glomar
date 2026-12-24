use super::gm_tab::GM_TAB;
use super::primes::PRIMES;
use super::*;
use crate::digest::{SHA256, digest};
use crate::test_vectors::{hex, text};
use std::vec;
use std::vec::Vec;

fn sha256(data: &[u8]) -> Vec<u8> {
    digest(&SHA256, data).as_ref().to_vec()
}

fn keygen(logn: u32, seed: &[u8]) -> [Vec<i8>; 4] {
    let n = 1 << logn;
    let [mut f, mut g, mut big_f, mut big_g] = [(); 4].map(|()| vec![0i8; n]);
    generate(logn, seed, &mut f, &mut g, &mut big_f, &mut big_g);
    [f, g, big_f, big_g]
}

/// The reference's own table hashes (`check_small_primes`, `check_gmtab`).
#[test]
fn tables_match_reference() {
    let primes: Vec<u8> = PRIMES.iter().flat_map(|p| p.p.to_le_bytes()).collect();
    let gm: Vec<u8> = GM_TAB
        .iter()
        .flatten()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    assert_eq!(
        sha256(&primes),
        hex("383babc06a50dafbc446cecc9043ee30ac56d598e3ef057f4ab88e0ef0368f54")
    );
    assert_eq!(
        sha256(&gm),
        hex("e0746da83816f05bd5a3bbe0867bba11ee2bab9cd781780ce4d205d6c51b03d9")
    );
}

#[test]
fn matches_reference_keygen() {
    for line in text("fn-dsa/keygen.txt").lines() {
        let [logn, seed, want] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let keys = keygen(logn.parse().unwrap(), seed.as_bytes());
        let bytes: Vec<u8> = keys.iter().flatten().map(|&x| x.cast_unsigned()).collect();
        assert_eq!(sha256(&bytes), hex(want), "{line}");
    }
}

/// `f G - g F = q` modulo `X^n + 1`, from random seeds.
#[test]
fn solves_ntru_equation() {
    for logn in [9, 10] {
        let n = 1usize << logn;
        let seed: [u8; 32] = rand::random();
        let [f, g, big_f, big_g] = keygen(logn, &seed);
        let mut r = vec![0i64; 2 * n];
        for i in 0..n {
            for j in 0..n {
                r[i + j] +=
                    i64::from(f[i]) * i64::from(big_g[j]) - i64::from(g[i]) * i64::from(big_f[j]);
            }
        }
        let reduced: Vec<i64> = (0..n).map(|i| r[i] - r[i + n]).collect();
        assert_eq!(reduced[0], 12_289, "seed {seed:02x?}");
        assert!(reduced[1..].iter().all(|&x| x == 0), "seed {seed:02x?}");
    }
}
