use super::*;
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// `aws-lc-rs`'s documented answers for KBKDF and the hash one-step KDF.
#[test]
fn known_answers() {
    let hex = crate::test_vectors::hex;
    let mut out = [0; 16];
    let kbkdf = get_kbkdf_ctr_hmac_algorithm(KbkdfCtrHmacAlgorithmId::Sha256).unwrap();
    kbkdf_ctr_hmac(
        kbkdf,
        &hex("0185fb7661f6dd408d982f810fcd5004"),
        &hex("c3f1712a82613643e0f763a7a0a31588b6aed95056dfc512550cf2d00d68a32d"),
        &mut out,
    )
    .unwrap();
    assert_eq!(out[..], hex("c63f747b67be71f57ba4562117dd2904"));
    let sskdf = get_sskdf_digest_algorithm(SskdfDigestAlgorithmId::Sha256).unwrap();
    sskdf_digest(
        sskdf,
        &hex("59096b7bb72b94c5555c36c9768fd8e4ed8f395e78485eb9f9dd43655500ed7a"),
        &hex("9bcad7e8eef7b21a98ff18605c6816bd"),
        &mut out,
    )
    .unwrap();
    assert_eq!(out[..], hex("2179356cdc3001e63f91b3c81007ba31"));
}

/// Random secrets, info, salts and output lengths derive what `aws-lc-rs`
/// derives, for every hash; empty secrets and outputs fail in both.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn matches_aws_lc_rs() {
    use aws_lc_rs::kdf as theirs;
    let ids = [
        (
            KbkdfCtrHmacAlgorithmId::Sha224,
            theirs::KbkdfCtrHmacAlgorithmId::Sha224,
        ),
        (
            KbkdfCtrHmacAlgorithmId::Sha256,
            theirs::KbkdfCtrHmacAlgorithmId::Sha256,
        ),
        (
            KbkdfCtrHmacAlgorithmId::Sha384,
            theirs::KbkdfCtrHmacAlgorithmId::Sha384,
        ),
        (
            KbkdfCtrHmacAlgorithmId::Sha512,
            theirs::KbkdfCtrHmacAlgorithmId::Sha512,
        ),
    ];
    let digests = [
        (
            SskdfDigestAlgorithmId::Sha224,
            theirs::SskdfDigestAlgorithmId::Sha224,
        ),
        (
            SskdfDigestAlgorithmId::Sha256,
            theirs::SskdfDigestAlgorithmId::Sha256,
        ),
        (
            SskdfDigestAlgorithmId::Sha384,
            theirs::SskdfDigestAlgorithmId::Sha384,
        ),
        (
            SskdfDigestAlgorithmId::Sha512,
            theirs::SskdfDigestAlgorithmId::Sha512,
        ),
    ];
    let hmacs = [
        (
            SskdfHmacAlgorithmId::Sha224,
            theirs::SskdfHmacAlgorithmId::Sha224,
        ),
        (
            SskdfHmacAlgorithmId::Sha256,
            theirs::SskdfHmacAlgorithmId::Sha256,
        ),
        (
            SskdfHmacAlgorithmId::Sha384,
            theirs::SskdfHmacAlgorithmId::Sha384,
        ),
        (
            SskdfHmacAlgorithmId::Sha512,
            theirs::SskdfHmacAlgorithmId::Sha512,
        ),
    ];
    for (((kb, aws_kb), (sd, aws_sd)), (sh, aws_sh)) in ids.into_iter().zip(digests).zip(hmacs) {
        let secret = random(rand::random_range(1..200));
        let info = random(rand::random_range(0..100));
        let salt = random(rand::random_range(0..200));
        let len = rand::random_range(1..300);
        let (mut ours, mut aws) = (std::vec![0; len], std::vec![0; len]);

        let kbkdf = get_kbkdf_ctr_hmac_algorithm(kb).unwrap();
        kbkdf_ctr_hmac(kbkdf, &secret, &info, &mut ours).unwrap();
        let aws_kbkdf = theirs::get_kbkdf_ctr_hmac_algorithm(aws_kb).unwrap();
        theirs::kbkdf_ctr_hmac(aws_kbkdf, &secret, &info, &mut aws).unwrap();
        assert_eq!(ours, aws, "{kb:?}");

        let sskdf = get_sskdf_digest_algorithm(sd).unwrap();
        sskdf_digest(sskdf, &secret, &info, &mut ours).unwrap();
        let aws_sskdf = theirs::get_sskdf_digest_algorithm(aws_sd).unwrap();
        theirs::sskdf_digest(aws_sskdf, &secret, &info, &mut aws).unwrap();
        assert_eq!(ours, aws, "{sd:?}");

        let sskdf_hmac_alg = get_sskdf_hmac_algorithm(sh).unwrap();
        sskdf_hmac(sskdf_hmac_alg, &secret, &info, &salt, &mut ours).unwrap();
        let aws_hmac = theirs::get_sskdf_hmac_algorithm(aws_sh).unwrap();
        theirs::sskdf_hmac(aws_hmac, &secret, &info, &salt, &mut aws).unwrap();
        assert_eq!(ours, aws, "{sh:?}");

        assert_eq!(kbkdf.id(), kb);
        assert!(kbkdf_ctr_hmac(kbkdf, &[], &info, &mut ours).is_err());
        assert!(sskdf_digest(sskdf, &secret, &info, &mut []).is_err());
        assert!(sskdf_hmac(sskdf_hmac_alg, &[], &info, &salt, &mut ours).is_err());
    }
}

/// The SP 800-108 and SP 800-56C definitions over `RustCrypto`'s hashes and
/// HMAC, for each hash `aws-lc-rs` lacks: `K(i)` over `[i]_32` and the
/// inputs, concatenated and truncated.
#[test]
fn beyond_aws_lc_rs_match_definitions() {
    use ::hmac::digest::{Digest, KeyInit, common::BlockSizeUser};
    use ::hmac::{Mac, SimpleHmac};
    type Prf = fn(&[u8], &[&[u8]]) -> Vec<u8>;
    fn mac<D: Digest + BlockSizeUser>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut mac = <SimpleHmac<D> as KeyInit>::new_from_slice(key).unwrap();
        for p in parts {
            mac.update(p);
        }
        mac.finalize().into_bytes().to_vec()
    }
    fn hash<D: Digest>(_: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    fn expand(len: usize, k: impl Fn(&[u8; 4]) -> Vec<u8>) -> Vec<u8> {
        let blocks = (1u32..).flat_map(|i| k(&i.to_be_bytes()));
        blocks.take(len).collect()
    }
    macro_rules! case {
        ($id:ident, $hash:ty) => {
            (
                KbkdfCtrHmacAlgorithmId::$id,
                SskdfDigestAlgorithmId::$id,
                SskdfHmacAlgorithmId::$id,
                mac::<$hash>,
                hash::<$hash>,
            )
        };
    }
    let cases: [(_, _, _, Prf, Prf); 6] = [
        case!(Sha512_224, ::sha2::Sha512_224),
        case!(Sha512_256, ::sha2::Sha512_256),
        case!(Sha3_224, ::sha3::Sha3_224),
        case!(Sha3_256, ::sha3::Sha3_256),
        case!(Sha3_384, ::sha3::Sha3_384),
        case!(Sha3_512, ::sha3::Sha3_512),
    ];
    for (id, digest_id, hmac_id, mac, hash) in cases {
        let (secret, info, salt) = (
            random(rand::random_range(1..200)),
            random(rand::random_range(0..100)),
            random(rand::random_range(0..200)),
        );
        let len = rand::random_range(1..300);
        let mut out = std::vec![0; len];

        kbkdf_ctr_hmac(
            get_kbkdf_ctr_hmac_algorithm(id).unwrap(),
            &secret,
            &info,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, expand(len, |i| mac(&secret, &[i, &info])), "{id:?}");
        sskdf_digest(
            get_sskdf_digest_algorithm(digest_id).unwrap(),
            &secret,
            &info,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            expand(len, |i| hash(&[], &[i, &secret, &info])),
            "{digest_id:?}"
        );
        let hmac_alg = get_sskdf_hmac_algorithm(hmac_id).unwrap();
        sskdf_hmac(hmac_alg, &secret, &info, &salt, &mut out).unwrap();
        assert_eq!(
            out,
            expand(len, |i| mac(&salt, &[i, &secret, &info])),
            "{hmac_id:?}"
        );
    }
}
