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

/// Agrees with `RustCrypto`'s `sha2` and `sha3` (Keccak too) on random messages fed in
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
        assert_eq!(
            incremental(&KECCAK224),
            ::sha3::Keccak224::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&KECCAK256),
            ::sha3::Keccak256::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&KECCAK384),
            ::sha3::Keccak384::digest(&msg).to_vec()
        );
        assert_eq!(
            incremental(&KECCAK512),
            ::sha3::Keccak512::digest(&msg).to_vec()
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

fn cshake(algorithm: &'static XofAlgorithm, n: &[u8], s: &[u8], msg: &[u8], len: usize) -> Vec<u8> {
    let mut xof = XofContext::new_cshake(algorithm, n, s);
    xof.update(msg);
    let mut out = std::vec![0; len];
    xof.finish().squeeze(&mut out);
    out
}

/// SP 800-185's cSHAKE samples (NIST CSRC, `cSHAKE_samples.pdf`), NIST
/// ACVP's byte-aligned cases, and cSHAKE without name or customization
/// being SHAKE.
#[test]
fn cshake_vectors() {
    let (short, long): (Vec<u8>, Vec<u8>) = ((0..4).collect(), (0..200).collect());
    let s = b"Email Signature".as_slice();
    for (algorithm, msg, out) in [
        (
            &SHAKE128,
            &short,
            "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5",
        ),
        (
            &SHAKE128,
            &long,
            "c5221d50e4f822d96a2e8881a961420f294b7b24fe3d2094baed2c6524cc166b",
        ),
        (
            &SHAKE256,
            &short,
            "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd164020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c",
        ),
        (
            &SHAKE256,
            &long,
            "07dc27b11e51fbac75bc7b3c1d983e8b4b85fb1defaf218912ac864302730917 27f42b17ed1df63e8ec118f04b23633c1dfb1574c8fb55cb45da8e25afb092bb",
        ),
    ] {
        let out = hex(&out.replace(' ', ""));
        assert_eq!(
            cshake(algorithm, b"", s, msg, out.len()),
            out,
            "{algorithm:?}"
        );
    }
    let mut checked = 0;
    for (dir, algorithm) in [("cSHAKE-128-1.0", &SHAKE128), ("cSHAKE-256-1.0", &SHAKE256)] {
        for case in Acvp::load(dir).cases() {
            let (g, t, e) = (case.group, case.test, case.expected);
            let bits = |n: &str| t[n].as_u64().unwrap();
            if g["testType"] != "AFT" || bits("len") & 7 != 0 || bits("outLen") & 7 != 0 {
                continue;
            }
            let custom = |n: &str| t[n].as_str().unwrap().as_bytes().to_vec();
            let s = t["customizationHex"]
                .as_str()
                .map_or_else(|| custom("customization"), hex);
            let len = usize::try_from(bits("outLen") >> 3).unwrap();
            let md = cshake(
                algorithm,
                &custom("functionName"),
                &s,
                &hex(t["msg"].as_str().unwrap()),
                len,
            );
            assert_eq!(
                md,
                hex(e["md"].as_str().unwrap()),
                "{dir} tcId {}",
                t["tcId"]
            );
            checked += 1;
        }
    }
    assert!(checked >= 2, "only {checked} ACVP cases checked");
    let msg: [u8; 50] = rand::random();
    let mut shake = XofContext::new(&SHAKE256);
    shake.update(&msg);
    let mut expected = [0; 40];
    shake.finish().squeeze(&mut expected);
    assert_eq!(cshake(&SHAKE256, b"", b"", &msg, 40), expected);
}

/// The lengths agree with `ring`'s, and an imported digest is the computed
/// one.
/// RFC 9861 §5: every `TurboSHAKE` vector, with messages of up to 17^6 bytes
/// absorbed in random pieces, and every domain-byte example.
#[test]
fn turboshake_known_answers() {
    let cases = crate::test_vectors::turboshake();
    assert_eq!(cases.len(), 31);
    for case in cases {
        let algorithm = if case.strength == 128 {
            &SHAKE128
        } else {
            &SHAKE256
        };
        let mut xof = XofContext::new_turboshake(algorithm, case.domain).unwrap();
        let mut rest = &case.message[..];
        while !rest.is_empty() {
            let (piece, tail) = rest.split_at(rand::random_range(1..=rest.len()));
            xof.update(piece);
            rest = tail;
        }
        let mut out = std::vec![0; case.len];
        xof.finish().squeeze(&mut out);
        assert_eq!(out[case.len - case.expected.len()..], case.expected);
    }
    for domain in [0x00, 0x80, 0xff] {
        assert!(XofContext::new_turboshake(&SHAKE128, domain).is_err());
    }
}

#[test]
fn lengths_match_ring_and_digests_import() {
    use ring::digest as theirs;
    assert_eq!(MAX_CHAINING_LEN, theirs::MAX_CHAINING_LEN);
    for (ours, ring_alg, output_len) in [
        (
            &SHA1_FOR_LEGACY_USE_ONLY,
            &theirs::SHA1_FOR_LEGACY_USE_ONLY,
            SHA1_OUTPUT_LEN,
        ),
        (&SHA256, &theirs::SHA256, SHA256_OUTPUT_LEN),
        (&SHA384, &theirs::SHA384, SHA384_OUTPUT_LEN),
        (&SHA512, &theirs::SHA512, SHA512_OUTPUT_LEN),
        (&SHA512_256, &theirs::SHA512_256, SHA512_256_OUTPUT_LEN),
    ] {
        assert_eq!(ours.output_len(), output_len);
        assert_eq!(ours.output_len(), ring_alg.output_len());
        assert_eq!(ours.chaining_len(), ring_alg.chaining_len());

        let msg: Vec<u8> = (0..rand::random_range(0..200))
            .map(|_| rand::random())
            .collect();
        let computed = digest(ours, &msg);
        let imported = Digest::import_less_safe(computed.as_ref(), ours).unwrap();
        assert_eq!(imported.as_ref(), computed.as_ref());
        assert!(Digest::import_less_safe(&computed.as_ref()[1..], ours).is_err());
    }
}

/// Every byte of a hash state is initialised, so a move carries no stale
/// stack into it. Only Miri can tell: reading an uninitialised byte is UB
/// there.
#[test]
fn states_have_no_uninit_bytes() {
    fn read_all<T>(value: &T) {
        let base = core::ptr::from_ref(value).cast::<u8>();
        for i in 0..size_of::<T>() {
            #[allow(unsafe_code, reason = "reads padding and tails too")]
            // SAFETY: `i < size_of::<T>()`, so the byte lies within `value`.
            core::hint::black_box(unsafe { base.wrapping_add(i).read() });
        }
    }

    let msg: Vec<u8> = (0..rand::random_range(0..300))
        .map(|_| rand::random())
        .collect();
    for algorithm in [
        &SHA1_FOR_LEGACY_USE_ONLY,
        &SHA224,
        &SHA256,
        &SHA384,
        &SHA512,
        &SHA512_224,
        &SHA512_256,
        &SHA3_224,
        &SHA3_256,
        &SHA3_384,
        &SHA3_512,
        &KECCAK224,
        &KECCAK256,
        &KECCAK384,
        &KECCAK512,
    ] {
        let mut ctx = Context::new(algorithm);
        ctx.update(&msg);
        read_all(&ctx.clone());
    }
    for algorithm in [&crate::kmac::KMAC128, &crate::kmac::KMAC256] {
        read_all(&crate::kmac::Key::new(algorithm, &msg, b""));
    }
}
