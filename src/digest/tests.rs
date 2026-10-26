use super::*;
use crate::test_vectors::{Acvp, hex};
use std::vec::Vec;

const ALGORITHMS: [(&str, &Algorithm); 10] = [
    ("SHA2-224-1.0", &SHA224),
    ("SHA2-256-1.0", &SHA256),
    ("SHA2-384-1.0", &SHA384),
    ("SHA2-512-1.0", &SHA512),
    ("SHA2-512-224-1.0", &SHA512_224),
    ("SHA2-512-256-1.0", &SHA512_256),
    ("SHA3-224-2.0", &SHA3_224),
    ("SHA3-256-2.0", &SHA3_256),
    ("SHA3-384-2.0", &SHA3_384),
    ("SHA3-512-2.0", &SHA3_512),
];

fn hash(algorithm: &'static Algorithm, msg: &[u8]) -> Vec<u8> {
    digest(algorithm, msg).as_ref().to_vec()
}

fn shake(algorithm: &'static XofAlgorithm, msg: &[u8], out_len: usize) -> Vec<u8> {
    let mut xof = XofContext::new(algorithm);
    xof.update(msg);
    let mut out = std::vec![0; out_len];
    xof.finish().squeeze(&mut out);
    out
}

fn bits_to_bytes(value: &serde_json::Value) -> Option<usize> {
    let bits = usize::try_from(value.as_u64()?).ok()?;
    (bits.trailing_zeros() >= 3).then_some(bits >> 3)
}

/// NIST ACVP SHA-2 and SHA-3: every byte-aligned AFT message (the API is
/// byte-oriented, like `ring`'s) and the Monte Carlo test. The multi-GiB LDT
/// group is skipped.
#[test]
fn acvp_hashes() {
    for (dir, algorithm) in ALGORITHMS {
        let mut checked = 0;
        let set = Acvp::load(dir);
        for case in set.cases() {
            let md = |e: &serde_json::Value| hex(e["md"].as_str().unwrap());
            match case.group["testType"].as_str().unwrap() {
                "AFT" => {
                    let Some(len) = bits_to_bytes(&case.test["len"]) else {
                        continue;
                    };
                    let msg = hex(case.test["msg"].as_str().unwrap());
                    assert_eq!(
                        hash(algorithm, &msg[..len]),
                        md(case.expected),
                        "{dir} tcId {}",
                        case.test["tcId"]
                    );
                }
                "MCT" => {
                    let seed = hex(case.test["msg"].as_str().unwrap());
                    let expected: Vec<Vec<u8>> = case.expected["resultsArray"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(md)
                        .collect();
                    let actual = match case.group["mctVersion"].as_str().unwrap() {
                        "standard" if dir.starts_with("SHA3") => sha3_mct(algorithm, seed),
                        "standard" => sha2_mct(algorithm, seed),
                        "alternate" => sha2_mct_alternate(algorithm, seed),
                        other => panic!("{dir}: unknown MCT version {other}"),
                    };
                    assert_eq!(actual, expected, "{dir} MCT");
                }
                _ => continue,
            }
            checked += 1;
        }
        assert!(checked > 50, "{dir}: only {checked} cases checked");
    }
}

/// ACVP SHA-2 standard MCT: `MD_i = H(MD_{i-3} || MD_{i-2} || MD_{i-1})`.
fn sha2_mct(algorithm: &'static Algorithm, mut seed: Vec<u8>) -> Vec<Vec<u8>> {
    (0..100)
        .map(|_| {
            let (mut a, mut b, mut c) = (seed.clone(), seed.clone(), seed.clone());
            for _ in 0..1000 {
                let md = hash(algorithm, &[a, b.clone(), c.clone()].concat());
                (a, b, c) = (b, c, md);
            }
            seed = c;
            seed.clone()
        })
        .collect()
}

/// ACVP SHA-2 alternate MCT: as the standard one, with each message cut or
/// zero-extended to the seed's length.
fn sha2_mct_alternate(algorithm: &'static Algorithm, mut seed: Vec<u8>) -> Vec<Vec<u8>> {
    let len = seed.len();
    (0..100)
        .map(|_| {
            let (mut a, mut b, mut c) = (seed.clone(), seed.clone(), seed.clone());
            for _ in 0..1000 {
                let mut msg = [a, b.clone(), c.clone()].concat();
                msg.resize(len, 0);
                let md = hash(algorithm, &msg);
                (a, b, c) = (b, c, md);
            }
            seed = c;
            seed.clone()
        })
        .collect()
}

/// ACVP SHA-3 MCT: 1000 chained hashes per output.
fn sha3_mct(algorithm: &'static Algorithm, mut md: Vec<u8>) -> Vec<Vec<u8>> {
    (0..100)
        .map(|_| {
            for _ in 0..1000 {
                md = hash(algorithm, &md);
            }
            md.clone()
        })
        .collect()
}

/// NIST ACVP SHAKE: byte-aligned AFT and VOT (variable output) cases, and
/// the Monte Carlo test.
#[test]
fn acvp_shake() {
    for (dir, algorithm) in [("SHAKE-128-1.0", &SHAKE128), ("SHAKE-256-1.0", &SHAKE256)] {
        let mut checked = 0;
        let set = Acvp::load(dir);
        for case in set.cases() {
            let md = |e: &serde_json::Value| hex(e["md"].as_str().unwrap());
            if case.group["testType"] == "MCT" {
                let min = case.group["minOutLen"].as_u64().unwrap() >> 3;
                let max = case.group["maxOutLen"].as_u64().unwrap() >> 3;
                let seed = hex(case.test["msg"].as_str().unwrap());
                let expected: Vec<Vec<u8>> = case.expected["resultsArray"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(md)
                    .collect();
                assert_eq!(shake_mct(algorithm, seed, min, max), expected, "{dir} MCT");
            } else {
                let (Some(len), Some(out_len)) = (
                    bits_to_bytes(&case.test["len"]),
                    bits_to_bytes(&case.test["outLen"]),
                ) else {
                    continue;
                };
                let msg = hex(case.test["msg"].as_str().unwrap());
                assert_eq!(
                    shake(algorithm, &msg[..len], out_len),
                    md(case.expected),
                    "{dir} tcId {}",
                    case.test["tcId"]
                );
            }
            checked += 1;
        }
        assert!(checked > 50, "{dir}: only {checked} cases checked");
    }
}

/// ACVP SHAKE MCT: each message is the first 16 bytes of the last output, and
/// the last two output bytes choose the next output length.
fn shake_mct(algorithm: &'static XofAlgorithm, seed: Vec<u8>, min: u64, max: u64) -> Vec<Vec<u8>> {
    let range = max - min + 1;
    let mut out_len = max;
    let mut output = seed;
    (0..100)
        .map(|_| {
            for _ in 0..1000 {
                let mut msg = output.clone();
                msg.resize(16, 0);
                output = shake(algorithm, &msg, usize::try_from(out_len).unwrap());
                let tail = u64::from(u16::from_be_bytes([
                    output[output.len() - 2],
                    output[output.len() - 1],
                ]));
                out_len = min + tail.checked_rem(range).unwrap();
            }
            output.clone()
        })
        .collect()
}

/// Agrees with `RustCrypto`'s `sha2` and `sha3` on random messages fed in
/// random pieces.
#[test]
fn matches_rustcrypto_incrementally() {
    use ::sha2::Digest as _;
    use ::shake::digest::{ExtendableOutput, Update, XofReader as _};

    // Miri interprets every step: a few runs still cross every block boundary.
    for _ in 0..if cfg!(miri) { 3 } else { 64 } {
        let len = rand::random_range(0..600);
        let msg: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        let cut = rand::random_range(0..=len);
        let incremental = |algorithm: &'static Algorithm| {
            let mut ctx = Context::new(algorithm);
            ctx.update(&msg[..cut]);
            ctx.update(&msg[cut..]);
            ctx.finish().as_ref().to_vec()
        };
        assert_eq!(incremental(&SHA224), ::sha2::Sha224::digest(&msg).to_vec());
        assert_eq!(incremental(&SHA256), ::sha2::Sha256::digest(&msg).to_vec());
        assert_eq!(incremental(&SHA384), ::sha2::Sha384::digest(&msg).to_vec());
        assert_eq!(incremental(&SHA512), ::sha2::Sha512::digest(&msg).to_vec());
        assert_eq!(
            incremental(&SHA512_224),
            ::sha2::Sha512_224::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&SHA512_256),
            ::sha2::Sha512_256::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&SHA3_224),
            ::sha3::Sha3_224::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&SHA3_256),
            ::sha3::Sha3_256::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&SHA3_384),
            ::sha3::Sha3_384::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&SHA3_512),
            ::sha3::Sha3_512::digest(&msg).to_vec()
        );

        // SHAKE output read in two random pieces crosses block boundaries.
        let out_len = rand::random_range(0..500);
        let split = rand::random_range(0..=out_len);
        let mut reader = {
            let mut xof = XofContext::new(&SHAKE128);
            xof.update(&msg);
            xof.finish()
        };
        let mut ours = std::vec![0; out_len];
        reader.squeeze(&mut ours[..split]);
        reader.squeeze(&mut ours[split..]);
        let mut theirs = std::vec![0; out_len];
        let mut oracle = ::shake::Shake128::default();
        oracle.update(&msg);
        oracle.finalize_xof().read(&mut theirs);
        assert_eq!(ours, theirs);
    }
}

/// SHAKE absorbs and squeezes in any pieces as in one: the stream does not
/// depend on how calls split it.
#[test]
fn xof_streams_split_anywhere() {
    for algorithm in [&SHAKE128, &SHAKE256] {
        let msg: Vec<u8> = (0..rand::random_range(0..400))
            .map(|_| rand::random())
            .collect();
        let len = rand::random_range(0..600);
        let mut xof = XofContext::new(algorithm);
        let mut rest = &msg[..];
        while !rest.is_empty() {
            let (piece, tail) = rest.split_at(rand::random_range(1..=rest.len()));
            xof.update(piece);
            rest = tail;
        }
        let mut reader = xof.finish();
        let mut pieces = std::vec![0; len];
        let mut out = &mut pieces[..];
        while !out.is_empty() {
            let (piece, tail) = out.split_at_mut(rand::random_range(1..=out.len()));
            reader.squeeze(piece);
            out = tail;
        }
        assert_eq!(pieces, shake(algorithm, &msg, len), "{algorithm:?}");
    }
}
