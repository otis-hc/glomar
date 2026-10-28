use super::*;
use std::vec::Vec;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn random(len: usize) -> Vec<u8> {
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
