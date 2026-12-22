use super::*;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn random(len: usize) -> std::vec::Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// AWS-LC's PRF self-test answer, through both seed forms.
#[test]
fn known_answer() {
    let hex = crate::test_vectors::hex;
    let secret = hex("abc3657b094c7628a0b282996fe75a75f4984fd94d4ecc2fcf53a2c469a3f731");
    let (seed1, seed2) = (
        hex("8f0de8b6908fb1d26d51f47918635165"),
        hex("7d241a9d3c59bf3c311e2b21418d3281"),
    );
    let expected = hex("e21dd6c268c757032c2cebbbb8a97de9eee6c947830abd11605dd52c47b60588");
    let label = b"FIPS self test\0";
    let split = Secret::new(&P_SHA256, &secret)
        .unwrap()
        .derive_with_seed_concatination(label, &seed1, &seed2, 32)
        .unwrap();
    let joined = Secret::new(&P_SHA256, &secret)
        .unwrap()
        .derive(label, &[seed1, seed2].concat(), 32)
        .unwrap();
    assert_eq!(split.as_ref(), expected);
    assert_eq!(<[u8; 32]>::try_from(joined).unwrap()[..], expected);
}

/// Random secrets, labels, seeds and lengths derive what `aws-lc-rs`
/// derives, for every `P_hash`; empty and oversized inputs fail.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn matches_aws_lc_rs() {
    use aws_lc_rs::tls_prf as theirs;
    for (ours, aws) in [
        (&P_SHA256, &theirs::P_SHA256),
        (&P_SHA384, &theirs::P_SHA384),
        (&P_SHA512, &theirs::P_SHA512),
    ] {
        let secret = random(rand::random_range(1..300));
        let (label, seed1, seed2) = (random(13), random(32), random(32));
        let len = rand::random_range(1..300);
        let derived = Secret::new(ours, &secret)
            .unwrap()
            .derive_with_seed_concatination(&label, &seed1, &seed2, len)
            .unwrap();
        let aws_derived = theirs::Secret::new(aws, &secret)
            .unwrap()
            .derive_with_seed_concatination(&label, &seed1, &seed2, len)
            .unwrap();
        assert_eq!(derived.as_ref(), aws_derived.as_ref(), "{ours:?}");
        assert!(Secret::new(ours, &[]).is_err());
        assert!(Secret::new(ours, &[0; MAX_SECRET_LEN + 1]).is_err());
        assert!(derived.derive(&label, &seed1, 0).is_err());
    }
}

/// RFC 7836 Appendix B, examples 3 and 4.
#[test]
fn streebog_vectors() {
    let hex = crate::test_vectors::hex;
    let secret = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let seed = hex("18471d622dc655c4d2d2269691ca4a560b50aba663553af241f1ada882c9f29a");
    for (algorithm, expected) in [
        (
            &P_STREEBOG_256,
            "ff09664a44745865944f839ebb48965f1544ff1cc8e8f16f247ee5f8a9ebe97fc4e3c7900e46cad3db6a01643063040ec67fc0fd5cd9f90465235237bdff2c02",
        ),
        (
            &P_STREEBOG_512,
            "f35187a3dc9655113a0e84d06fd7526c5fc1fbdec1a0e4673dd6d79d0b920e65ad1bc47bb083b3851cb7cd8e7e6a911a626cf02b29e9e4a58ed766a449a7296de61a7a26c4d1caeecfd80cca65c71f0f88c1f822c0e8c0ad949d03fee139579f72ba0c3d32c5f954f1cccd54081fc7440278cba1fe7b7a17a986fdff5bd15d1f",
        ),
    ] {
        let expected = hex(expected);
        let derived = Secret::new(algorithm, &secret)
            .unwrap()
            .derive(&hex("1122334455"), &seed, expected.len())
            .unwrap();
        assert_eq!(derived.as_ref(), expected);
    }
}
