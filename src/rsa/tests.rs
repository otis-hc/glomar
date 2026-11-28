use super::*;
use crate::platform::dit;
use crate::rand::SystemRandom;
use crate::signature::{KeyPair as _, ParsedPublicKey, UnparsedPublicKey};
use crate::test_vectors::{Acvp, checked_spki, damaged, hex, wycheproof};
use serde_json::Value;
use std::vec::Vec;

const SIG_GEN: [&str; 3] = [
    "rsa_pkcs1_2048_sig_gen_test",
    "rsa_pkcs1_3072_sig_gen_test",
    "rsa_pkcs1_4096_sig_gen_test",
];

fn groups(json: &Value) -> &Vec<Value> {
    json["testGroups"].as_array().unwrap()
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    hex(value[name].as_str().unwrap())
}

/// Every Wycheproof PKCS#1 v1.5 and PSS verification case: valid
/// signatures verify, invalid ones (bad padding, BER `DigestInfo`, wrong
/// hash, `s >= n`, ...) do not.
#[test]
fn wycheproof_verify() {
    for (file, algorithm) in [
        (
            "rsa_signature_2048_sha256_test",
            &RSA_PKCS1_2048_8192_SHA256,
        ),
        (
            "rsa_signature_2048_sha512_test",
            &RSA_PKCS1_2048_8192_SHA512,
        ),
        (
            "rsa_signature_2048_sha224_test",
            &RSA_PKCS1_2048_8192_SHA224,
        ),
        (
            "rsa_signature_2048_sha3_256_test",
            &RSA_PKCS1_2048_8192_SHA3_256,
        ),
        (
            "rsa_signature_2048_sha3_512_test",
            &RSA_PKCS1_2048_8192_SHA3_512,
        ),
        (
            "rsa_signature_3072_sha384_test",
            &RSA_PKCS1_3072_8192_SHA384,
        ),
        (
            "rsa_signature_4096_sha512_test",
            &RSA_PKCS1_2048_8192_SHA512,
        ),
        (
            "rsa_signature_8192_sha256_test",
            &RSA_PKCS1_2048_8192_SHA256,
        ),
        (
            "rsa_pss_2048_sha256_mgf1_32_test",
            &RSA_PSS_2048_8192_SHA256,
        ),
        (
            "rsa_pss_2048_sha384_mgf1_48_test",
            &RSA_PSS_2048_8192_SHA384,
        ),
        (
            "rsa_pss_4096_sha512_mgf1_64_test",
            &RSA_PSS_2048_8192_SHA512,
        ),
    ] {
        let json = wycheproof(file);
        let mut valid = 0;
        for group in groups(&json) {
            let key = field(group, "publicKeyAsn");
            let parsed = ParsedPublicKey::new(algorithm, checked_spki(algorithm, &key, group)).ok();
            let key = UnparsedPublicKey::new(algorithm, &key);
            for t in group["tests"].as_array().unwrap() {
                let (msg, sig) = (field(t, "msg"), field(t, "sig"));
                let ok = key.verify(&msg, &sig).is_ok();
                let parsed_ok = parsed
                    .as_ref()
                    .is_some_and(|k| k.verify_sig(&msg, &sig).is_ok());
                assert_eq!(ok, parsed_ok, "{file} tcId {}", t["tcId"]);
                match t["result"].as_str().unwrap() {
                    "valid" => {
                        assert!(ok, "{file} tcId {}", t["tcId"]);
                        valid += 1;
                    }
                    "invalid" => assert!(!ok, "{file} tcId {}", t["tcId"]),
                    _ => {}
                }
            }
        }
        assert!(valid >= 5, "{file}: {valid} valid cases");
    }
}

/// Wycheproof's private keys: accepted or rejected exactly as `ring` does
/// (e = 3 keys are rejected), and the accepted ones sign Wycheproof's
/// PKCS#1 v1.5 signatures byte for byte.
#[test]
fn wycheproof_sign() {
    let rng = SystemRandom::new();
    let mut signed = 0;
    for file in SIG_GEN {
        let json = wycheproof(file);
        for group in groups(&json) {
            let pkcs8 = field(group, "privateKeyPkcs8");
            let ours = KeyPair::from_pkcs8(&pkcs8);
            match (&ours, ring::rsa::KeyPair::from_pkcs8(&pkcs8)) {
                (Ok(_), Ok(_)) => {}
                (Err(a), Err(b)) => assert_eq!(std::format!("{a}"), std::format!("{b}")),
                (a, b) => panic!("{file}: ours {a:?}, ring's {b:?}"),
            }
            let encoding = match group["sha"].as_str().unwrap() {
                "SHA-256" => &RSA_PKCS1_SHA256,
                "SHA-384" => &RSA_PKCS1_SHA384,
                "SHA-512" => &RSA_PKCS1_SHA512,
                _ => continue,
            };
            let Ok(key) = ours else { continue };
            for t in group["tests"].as_array().unwrap() {
                if t["result"] == "valid" {
                    let mut sig = std::vec![0; key.public_modulus_len()];
                    key.sign(encoding, &rng, &field(t, "msg"), &mut sig)
                        .unwrap();
                    assert_eq!(sig, field(t, "sig"), "{file} tcId {}", t["tcId"]);
                    signed += 1;
                }
            }
        }
    }
    assert!(signed >= 60, "{signed} signatures");
}

/// With `ring`, on one key of each size and a random message per encoding:
/// the same public key, identical PKCS#1 v1.5 signatures, and each side's
/// PSS signatures verified by the other.
#[test]
fn matches_ring() {
    use ring::signature as theirs;
    let rng = SystemRandom::new();
    let ring_rng = ring::rand::SystemRandom::new();
    for file in SIG_GEN {
        let json = wycheproof(file);
        let pkcs8 = field(&groups(&json)[0], "privateKeyPkcs8");
        let (ours, ring_key) = (
            KeyPair::from_pkcs8(&pkcs8).unwrap(),
            theirs::RsaKeyPair::from_pkcs8(&pkcs8).unwrap(),
        );
        let public_key = ours.public_key().as_ref();
        assert_eq!(public_key, ring_key.public().as_ref());
        let components = PublicKeyComponents::<Vec<u8>>::from(ours.public_key());
        let spki = ours.public_key().as_der().unwrap();
        assert_eq!(components.as_der().unwrap().as_ref(), spki.as_ref());
        let encrypting: PublicEncryptingKey = components.clone().try_into().unwrap();
        assert_eq!(encrypting.as_der().unwrap().as_ref(), spki.as_ref());
        for der in [public_key, spki.as_ref()] {
            let parsed = PublicKey::from_der(der).unwrap();
            assert_eq!(parsed.as_ref(), public_key);
            assert_eq!(
                parsed.modulus().big_endian_without_leading_zero(),
                components.n
            );
            assert_eq!(
                parsed.exponent().big_endian_without_leading_zero(),
                components.e
            );
        }
        let n_bits =
            components.n.len() * 8 - usize::try_from(components.n[0].leading_zeros()).unwrap();
        let reported = RsaParameters::public_modulus_len(public_key).unwrap();
        assert_eq!(usize::try_from(reported).unwrap(), n_bits);
        let cases: [(_, &'static dyn theirs::RsaEncoding, _, _); 4] = [
            (
                &RSA_PKCS1_SHA256,
                &theirs::RSA_PKCS1_SHA256,
                &RSA_PKCS1_2048_8192_SHA256,
                &theirs::RSA_PKCS1_2048_8192_SHA256,
            ),
            (
                &RSA_PKCS1_SHA512,
                &theirs::RSA_PKCS1_SHA512,
                &RSA_PKCS1_2048_8192_SHA512,
                &theirs::RSA_PKCS1_2048_8192_SHA512,
            ),
            (
                &RSA_PSS_SHA256,
                &theirs::RSA_PSS_SHA256,
                &RSA_PSS_2048_8192_SHA256,
                &theirs::RSA_PSS_2048_8192_SHA256,
            ),
            (
                &RSA_PSS_SHA384,
                &theirs::RSA_PSS_SHA384,
                &RSA_PSS_2048_8192_SHA384,
                &theirs::RSA_PSS_2048_8192_SHA384,
            ),
        ];
        for (encoding, ring_encoding, verify, ring_verify) in cases {
            let msg: Vec<u8> = (0..rand::random_range(0..200))
                .map(|_| rand::random())
                .collect();
            let (mut sig, mut ring_sig) = (
                std::vec![0; ours.public_modulus_len()],
                std::vec![0; ours.public_modulus_len()],
            );
            ours.sign(encoding, &rng, &msg, &mut sig).unwrap();
            ring_key
                .sign(ring_encoding, &ring_rng, &msg, &mut ring_sig)
                .unwrap();
            if verify.name.starts_with("RSA_PKCS1") {
                assert_eq!(sig, ring_sig, "{file} {encoding:?}");
            }
            theirs::UnparsedPublicKey::new(ring_verify, public_key)
                .verify(&msg, &sig)
                .unwrap();
            UnparsedPublicKey::new(verify, public_key)
                .verify(&msg, &ring_sig)
                .unwrap();
            components.verify(verify, &msg, &ring_sig).unwrap();
            components
                .to_parsed_public_key(verify)
                .unwrap()
                .verify_digest_sig(&digest::digest(verify.encoding.digest(), &msg), &ring_sig)
                .unwrap();
        }
    }
}

/// Every PSS salt length interoperates with `aws-lc-rs` both ways, a
/// signature verifies only under the length it was made with, and a salt too
/// long for the key is refused.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn pss_salt_lengths_match_aws_lc_rs() {
    use aws_lc_rs::signature as theirs;
    use std::boxed::Box;
    let json = wycheproof(SIG_GEN[0]);
    let pkcs8 = field(&groups(&json)[0], "privateKeyPkcs8");
    let ours = KeyPair::from_pkcs8(&pkcs8).unwrap();
    let aws_key = theirs::RsaKeyPair::from_pkcs8(&pkcs8).unwrap();
    let public_key = ours.public_key().as_ref();
    // 2048 bits: `emLen = 256`, so `Max` is `256 - 32 - 2`.
    let max = 222;
    let custom = rand::random_range(0..=max);
    for (salt, aws_salt, len) in [
        (
            RsaPssSaltLength::Digest,
            theirs::RsaPssSaltLength::Digest,
            32,
        ),
        (RsaPssSaltLength::Max, theirs::RsaPssSaltLength::Max, max),
        (
            RsaPssSaltLength::Custom(custom),
            theirs::RsaPssSaltLength::Custom(custom),
            custom,
        ),
    ] {
        let encoding = Box::leak(Box::new(RSA_PSS_SHA256.with_pss_salt_length(salt)));
        let params = Box::leak(Box::new(
            RSA_PSS_2048_8192_SHA256.with_pss_salt_length(salt),
        ));
        let aws_encoding = Box::leak(Box::new(
            theirs::RSA_PSS_SHA256.with_pss_salt_length(aws_salt),
        ));
        let aws_params = Box::leak(Box::new(
            theirs::RSA_PSS_2048_8192_SHA256.with_pss_salt_length(aws_salt),
        ));
        let msg: [u8; 32] = rand::random();
        let (mut sig, mut aws_sig) = (std::vec![0; 256], std::vec![0; 256]);
        ours.sign(encoding, &SystemRandom::new(), &msg, &mut sig)
            .unwrap();
        aws_key
            .sign(
                aws_encoding,
                &aws_lc_rs::rand::SystemRandom::new(),
                &msg,
                &mut aws_sig,
            )
            .unwrap();
        theirs::UnparsedPublicKey::new(aws_params, public_key)
            .verify(&msg, &sig)
            .unwrap();
        UnparsedPublicKey::new(params, public_key)
            .verify(&msg, &aws_sig)
            .unwrap();
        let as_default = UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA256, public_key);
        assert_eq!(as_default.verify(&msg, &sig).is_ok(), len == 32, "{salt:?}");
    }
    let too_long = Box::leak(Box::new(
        RSA_PSS_SHA256.with_pss_salt_length(RsaPssSaltLength::Custom(max + 1)),
    ));
    let mut sig = std::vec![0; 256];
    assert!(
        ours.sign(too_long, &SystemRandom::new(), b"", &mut sig)
            .is_err()
    );
}

/// The integers of a PKCS#8 document's `RSAPrivateKey`, version first.
fn integers(pkcs8: &[u8]) -> Vec<Vec<u8>> {
    let der = crate::pkcs8::unwrap_v1(pkcs8, &keypair::RSA_ENCRYPTION).unwrap();
    let mut key = Reader::new(Reader::new(der).read(der::SEQUENCE).unwrap());
    (0..9)
        .map(|_| key.read_unsigned().unwrap().to_vec())
        .collect()
}

/// Truncated documents are rejected, and so is a key whose `dP` passes
/// the construction checks but is wrong: the signature's self-check fails,
/// and the output buffer is zeroed.
#[test]
fn rejects_bad_keys() {
    let json = wycheproof(SIG_GEN[0]);
    let group = &groups(&json)[1];
    let pkcs8 = field(group, "privateKeyPkcs8");
    for cut in 0..pkcs8.len() {
        assert!(KeyPair::from_pkcs8(&pkcs8[..cut]).is_err(), "len {cut}");
    }

    // Version, n, e, d, p, q, dP, dQ, qInv.
    let mut parts = integers(&pkcs8);
    *parts[6].last_mut().unwrap() ^= 2;
    let part = |i: usize| parts[i].clone();
    let components = KeyPairComponents {
        public_key: PublicKeyComponents {
            n: part(1),
            e: part(2),
        },
        d: part(3),
        p: part(4),
        q: part(5),
        dP: part(6),
        dQ: part(7),
        qInv: part(8),
    };
    assert_eq!(
        KeyPair::from_components(&components).unwrap_err(),
        KeyRejected::inconsistent_components()
    );
    let (public, parts) = KeyPair::parse_components(&components).unwrap();
    let faulty = KeyPair::without_trial(public, parts, &dit::enable()).unwrap();
    let mut sig = std::vec![0xaa; faulty.public_modulus_len()];
    assert!(
        faulty
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), b"msg", &mut sig)
            .is_err()
    );
    assert!(sig.iter().all(|&b| b == 0));

    let swapped = KeyPairComponents {
        p: components.q.clone(),
        q: components.p.clone(),
        ..components
    };
    assert_eq!(
        KeyPair::from_components(&swapped).unwrap_err(),
        KeyRejected::inconsistent_components()
    );
}

/// `from_primes` rebuilds Wycheproof's keys from `p` and `q` alone: the
/// same modulus and the same (deterministic) PKCS#1 v1.5 signatures.
#[test]
fn from_primes_rebuilds_keys() {
    let json = wycheproof(SIG_GEN[0]);
    for group in groups(&json) {
        let pkcs8 = field(group, "privateKeyPkcs8");
        let parts = integers(&pkcs8);
        if parts[2] != [1, 0, 1] {
            assert!(KeyPair::from_primes(&parts[4], &parts[5]).is_err());
            continue;
        }
        let rebuilt = KeyPair::from_primes(&parts[4], &parts[5]).unwrap();
        let original = KeyPair::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(
            rebuilt.public().modulus().big_endian_without_leading_zero(),
            &parts[1][..]
        );
        let msg: Vec<u8> = (0..64).map(|_| rand::random()).collect();
        let mut sigs = [
            std::vec![0; rebuilt.public_modulus_len()],
            std::vec![0; rebuilt.public_modulus_len()],
        ];
        for (key, sig) in [&rebuilt, &original].into_iter().zip(&mut sigs) {
            key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), &msg, sig)
                .unwrap();
        }
        assert_eq!(sigs[0], sigs[1]);
        let mut even = parts[4].clone();
        *even.last_mut().unwrap() ^= 1;
        assert!(KeyPair::from_primes(&even, &parts[5]).is_err());
    }
}

/// NIST ACVP's PKCS#1 v1.5 SHA-256 signatures (FIPS 186-5 `SigVer`, and the
/// server's own `SigGen` results): NIST's verdicts, except that exponents of
/// `2^33` or more are rejected, as in `ring`. NIST's PSS sets use SHA-3,
/// SHAKE or salts shorter than the digest, which neither supports.
#[test]
fn acvp_verify() {
    let mut verified = 0;
    for dir in ["RSA-SigVer-FIPS186-5", "RSA-SigGen-FIPS186-5"] {
        let set = Acvp::load(dir);
        for case in set.cases() {
            let group = case.group;
            if group["sigType"] != "pkcs1v1.5"
                || group["hashAlg"] != "SHA2-256"
                || group.get("conformance").is_some()
            {
                continue;
            }
            let (key, sig) = if group.get("n").is_some() {
                (group, case.test)
            } else {
                (case.expected_group, case.expected)
            };
            let e = field(key, "e");
            let e_supported = e.iter().fold(0u128, |acc, &b| acc << 8 | u128::from(b)) < 1 << 33;
            let expected = case.expected["testPassed"].as_bool().unwrap_or(true) && e_supported;
            let components = PublicKeyComponents {
                n: field(key, "n"),
                e,
            };
            let ok = components
                .verify(
                    &RSA_PKCS1_2048_8192_SHA256,
                    &field(case.test, "message"),
                    &field(sig, "signature"),
                )
                .is_ok();
            assert_eq!(ok, expected, "{dir} tcId {}", case.test["tcId"]);
            verified += usize::from(ok);
        }
    }
    assert!(verified >= 5, "{verified} verified");
}

/// NIST ACVP's RSASP1 and RSADP cases with CRT keys, on the secret core:
/// each key passes [`crt::Crt::check`] and `x^d mod n` matches. NIST's
/// failures are exactly the inputs refused before it: `x >= n`, and for
/// decryption also `c` outside `1 < c < n - 1`.
#[test]
fn acvp_primitives() {
    use crate::bignum::Modulus;
    use crate::field::words_from_be;
    use crt::{N_LIMBS, PRIME_LIMBS};
    for (dir, input, output) in [
        ("RSA-SignaturePrimitive-2.0", "message", "signature"),
        ("RSA-DecryptionPrimitive-Sp800-56Br2", "ct", "pt"),
    ] {
        let set = Acvp::load(dir);
        let mut computed = 0;
        for case in set.cases() {
            if case.group["keyMode"] != "crt" {
                continue;
            }
            let test = case.test;
            let prime = |name| words_from_be::<PRIME_LIMBS>(&field(test, name));
            let n_bytes = field(test, "n");
            let bits = bit_len(n_bytes.len(), n_bytes[0]);
            let n = Modulus::new(&words_from_be::<N_LIMBS>(&n_bytes), bits);
            let crt = crt::Crt::new(
                [&prime("p"), &prime("q")],
                [&prime("dmp1"), &prime("dmq1")],
                &prime("iqmp"),
                bits >> 1,
            );
            crt.check(&dit::enable()).unwrap();

            let base = words_from_be::<N_LIMBS>(&field(test, input));
            let accepted = if output == "pt" {
                keypair::ciphertext_in_range(&n, &base)
            } else {
                n.contains(&base).bit() == 1
            };
            let expected = &case.expected;
            assert_eq!(
                accepted,
                expected["testPassed"].as_bool().unwrap(),
                "{dir} tcId {}",
                test["tcId"]
            );
            if accepted {
                let result = crt.private_op(&base, &dit::enable());
                let want = words_from_be::<N_LIMBS>(&field(expected, output));
                assert_eq!(result.0, want, "{dir} tcId {}", test["tcId"]);
                computed += 1;
            }
        }
        assert!(computed >= 30, "{dir}: {computed} computed");
    }
}

/// Tor's netdoc and I2P's su3 signatures, made as the `rsa` crate's
/// unprefixed PKCS#1 v1.5 over the digest, verify only without `DigestInfo`.
#[test]
fn raw_digest_matches_unprefixed_pkcs1() {
    use ::rsa::pkcs8::DecodePrivateKey as _;
    use ::rsa::{Pkcs1v15Sign, PrivateKey};
    let json = wycheproof(SIG_GEN[2]);
    let pkcs8 = field(&groups(&json)[0], "privateKeyPkcs8");
    let theirs = PrivateKey::from_pkcs8_der(&pkcs8).unwrap();
    let ours = KeyPair::from_pkcs8(&pkcs8).unwrap();
    let public_key = ours.public_key().as_ref();
    for (raw, standard, encoding, digest) in [
        (
            &RSA_PKCS1_1024_8192_SHA1_RAW_DIGEST_FOR_LEGACY_USE_ONLY,
            &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            &padding::RSA_PKCS1_SHA1,
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
        ),
        (
            &RSA_PKCS1_2048_8192_SHA256_RAW_DIGEST,
            &RSA_PKCS1_2048_8192_SHA256,
            &RSA_PKCS1_SHA256,
            &digest::SHA256,
        ),
        (
            &RSA_PKCS1_2048_8192_SHA384_RAW_DIGEST,
            &RSA_PKCS1_2048_8192_SHA384,
            &RSA_PKCS1_SHA384,
            &digest::SHA384,
        ),
        (
            &RSA_PKCS1_2048_8192_SHA512_RAW_DIGEST,
            &RSA_PKCS1_2048_8192_SHA512,
            &RSA_PKCS1_SHA512,
            &digest::SHA512,
        ),
    ] {
        let msg: Vec<u8> = (0..rand::random_range(1..2000))
            .map(|_| rand::random())
            .collect();
        let hash = digest::digest(digest, &msg);
        let sig = theirs
            .sign(Pkcs1v15Sign::new_unprefixed(), hash.as_ref())
            .unwrap();

        let raw = UnparsedPublicKey::new(raw, public_key);
        assert!(raw.verify(&msg, &sig).is_ok(), "{digest:?}");
        assert!(raw.verify_digest(&hash, &sig).is_ok(), "{digest:?}");
        assert!(raw.verify(&msg[1..], &sig).is_err(), "{digest:?}");
        assert!(
            UnparsedPublicKey::new(standard, public_key)
                .verify(&msg, &sig)
                .is_err()
        );

        let mut standard_sig = std::vec![0; ours.public_modulus_len()];
        ours.sign(encoding, &SystemRandom::new(), &msg, &mut standard_sig)
            .unwrap();
        assert!(raw.verify(&msg, &standard_sig).is_err(), "{digest:?}");
    }
}

/// MD5 and RIPEMD-160 signatures, made by `rsa` over the `DigestInfo`
/// prefixes as RFC 4880 §5.2.2 lists them, verify.
#[test]
fn legacy_openpgp_digests_verify() {
    use ::rsa::pkcs8::DecodePrivateKey as _;
    use ::rsa::{Pkcs1v15Sign, PrivateKey};
    let json = wycheproof(SIG_GEN[0]);
    let pkcs8 = field(&groups(&json)[0], "privateKeyPkcs8");
    let theirs = PrivateKey::from_pkcs8_der(&pkcs8).unwrap();
    let ours = KeyPair::from_pkcs8(&pkcs8).unwrap();
    for (params, digest, prefix) in [
        (
            &RSA_PKCS1_2048_8192_MD5_FOR_LEGACY_USE_ONLY,
            &digest::MD5_FOR_LEGACY_USE_ONLY,
            "3020300C06082A864886F70D020505000410",
        ),
        (
            &RSA_PKCS1_2048_8192_RIPEMD160,
            &digest::RIPEMD160,
            "3021300906052B2403020105000414",
        ),
    ] {
        let msg: [u8; 64] = rand::random();
        let signed = [hex(prefix), digest::digest(digest, &msg).as_ref().to_vec()].concat();
        let sig = theirs
            .sign(Pkcs1v15Sign::new_unprefixed(), &signed)
            .unwrap();
        let key = UnparsedPublicKey::new(params, ours.public_key().as_ref());
        assert!(key.verify(&msg, &sig).is_ok(), "{params:?}");
        assert!(key.verify(b"other", &sig).is_err(), "{params:?}");
    }
}

/// A public key's bounds, each with its reason: the modulus' length, leading
/// zero and parity, then the exponent's; and the 2048-bit minimum through a
/// parsed key, which only the legacy parameters waive.
#[test]
fn public_key_bounds() {
    let odd = |len: usize| -> Vec<u8> {
        let mut n: Vec<u8> = (0..len).map(|_| rand::random()).collect();
        n[0] |= 0x80;
        n[len - 1] |= 1;
        n
    };
    let modulus = |n: &[u8]| parse_modulus::<MAX_LIMBS>(n, 2048, 4096).map(|(_, bits)| bits);
    assert_eq!(modulus(&odd(256)), Ok(2048));
    assert_eq!(modulus(&odd(512)), Ok(4096));
    assert_eq!(modulus(&odd(255)), Err(KeyRejected::too_small()));
    assert_eq!(modulus(&odd(513)), Err(KeyRejected::too_large()));
    assert_eq!(modulus(&odd(MAX_LEN + 1)), Err(KeyRejected::too_large()));
    assert_eq!(modulus(&[]), Err(KeyRejected::invalid_encoding()));
    assert_eq!(
        modulus(&[&[0][..], &odd(256)].concat()),
        Err(KeyRejected::invalid_encoding())
    );
    let mut even = odd(256);
    even[255] ^= 1;
    assert_eq!(modulus(&even), Err(KeyRejected::invalid_component()));

    assert_eq!(parse_exponent(&[3], 3), Ok(3));
    assert_eq!(parse_exponent(&[1, 0, 1], 65537), Ok(65537));
    assert_eq!(
        parse_exponent(&[1, 0xff, 0xff, 0xff, 0xff], 3),
        Ok((1 << 33) - 1)
    );
    assert_eq!(parse_exponent(&[1], 3), Err(KeyRejected::too_small()));
    assert_eq!(parse_exponent(&[3], 65537), Err(KeyRejected::too_small()));
    assert_eq!(
        parse_exponent(&[2, 0, 0, 0, 1], 3),
        Err(KeyRejected::too_large())
    );
    assert_eq!(
        parse_exponent(&[1, 0, 0, 0, 0, 1], 3),
        Err(KeyRejected::too_large())
    );
    assert_eq!(parse_exponent(&[], 3), Err(KeyRejected::invalid_encoding()));
    assert_eq!(
        parse_exponent(&[0, 3], 3),
        Err(KeyRejected::invalid_encoding())
    );
    assert_eq!(
        parse_exponent(&[4], 3),
        Err(KeyRejected::invalid_component())
    );

    let mut der = [0; MAX_PUBLIC_KEY_LEN];
    let len = encode_public_key(&odd(128), &[1, 0, 1], &mut der).unwrap();
    assert_eq!(
        ParsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der[..len]).unwrap_err(),
        KeyRejected::too_small()
    );
    ParsedPublicKey::new(&RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, &der[..len]).unwrap();
}

/// No damaged signature, public key or message verifies, PKCS#1 v1.5 or PSS;
/// and a damaged PKCS#8 document is rejected, or loads the same key.
#[test]
fn damaged_inputs_fail() {
    let json = wycheproof(SIG_GEN[0]);
    let pkcs8 = field(&groups(&json)[1], "privateKeyPkcs8");
    let key = KeyPair::from_pkcs8(&pkcs8).unwrap();
    let public = key.public_key().as_ref().to_vec();
    let rng = SystemRandom::new();
    let msg: [u8; 32] = rand::random();
    let encodings: [(&'static dyn RsaEncoding, &'static RsaParameters); 2] = [
        (&RSA_PKCS1_SHA256, &RSA_PKCS1_2048_8192_SHA256),
        (&RSA_PSS_SHA384, &RSA_PSS_2048_8192_SHA384),
    ];
    for (encoding, alg) in encodings {
        let verify = |public: &[u8], msg: &[u8], sig: &[u8]| {
            UnparsedPublicKey::new(alg, public).verify(msg, sig).is_ok()
        };
        let mut sig = std::vec![0; key.public_modulus_len()];
        key.sign(encoding, &rng, &msg, &mut sig).unwrap();
        assert!(verify(&public, &msg, &sig), "{alg:?}");
        for bad in damaged(&sig, 100) {
            assert!(
                !verify(&public, &msg, &bad),
                "{alg:?}: signature {bad:02x?}"
            );
        }
        for bad in damaged(&public, 100) {
            assert!(!verify(&bad, &msg, &sig), "{alg:?}: public key {bad:02x?}");
        }
        for bad in damaged(&msg, 30) {
            assert!(!verify(&public, &bad, &sig), "{alg:?}: message {bad:02x?}");
        }
    }

    for bad in damaged(&pkcs8, 80) {
        if let Ok(loaded) = KeyPair::from_pkcs8(&bad) {
            let mut sig = std::vec![0; loaded.public_modulus_len()];
            loaded
                .sign(&RSA_PKCS1_SHA256, &rng, &msg, &mut sig)
                .unwrap();
            let verified =
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public).verify(&msg, &sig);
            assert!(verified.is_ok(), "{bad:02x?} loaded as another key");
        }
    }
}
