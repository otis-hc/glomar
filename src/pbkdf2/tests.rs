use super::*;
use crate::test_vectors::hex;
use std::vec::Vec;

/// RFC 6070 §2 (SHA-1), RFC 7914 §11 (SHA-256) and RFC 9337 Appendix A
/// (Streebog-512), including a partial last block and a multi-block output.
#[test]
fn rfc_vectors() {
    for (algorithm, secret, salt, iterations, expected) in [
        (
            PBKDF2_HMAC_SHA1,
            "password",
            "salt",
            4096,
            "4b007901b765489abead49d926f721d065a429c1",
        ),
        (
            PBKDF2_HMAC_SHA1,
            "passwordPASSWORDpassword",
            "saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
        (
            PBKDF2_HMAC_SHA256,
            "Password",
            "NaCl",
            80000,
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56\
             a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
        ),
        (
            PBKDF2_HMAC_STREEBOG_512,
            "password",
            "salt",
            1,
            "64770af7f748c3b1c9ac831dbcfd85c26111b30a8a657ddc3056b80ca73e040d2854fd36811f6d825cc4ab66ec0a68a490a9e5cf5156b3a2b7eecddbf9a16b47",
        ),
        (
            PBKDF2_HMAC_STREEBOG_512,
            "passwordPASSWORDpassword",
            "saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            "b2d8f1245fc4d29274802057e4b54e0a0753aa22fc53760b301cf008679e58fe4bee9addcae99ba2b0b20f431a9c5e50f395c89387d0945aedeca6eb4015dfc2bd2421ee9bb71183ba882ceebfef259f33f9e27dc6178cb89dc37428cf9cc52a2baa2d3a",
        ),
    ] {
        let iterations = NonZeroU32::new(iterations).unwrap();
        let expected = hex(expected);
        let mut out = std::vec![0; expected.len()];
        derive(
            algorithm,
            iterations,
            salt.as_bytes(),
            secret.as_bytes(),
            &mut out,
        );
        assert_eq!(out, expected);
        verify(
            algorithm,
            iterations,
            salt.as_bytes(),
            secret.as_bytes(),
            &out,
        )
        .unwrap();
    }
}

type Oracle = fn(NonZeroU32, &[u8], &[u8], &mut [u8]);

macro_rules! ring {
    ($alg:ident) => {
        |iterations, salt, secret, out| {
            ring::pbkdf2::derive(ring::pbkdf2::$alg, iterations, salt, secret, out);
        }
    };
}

/// RFC 8018 §5.2 by hand over `RustCrypto`'s HMAC, for what `ring` lacks.
fn rustcrypto<D>(iterations: NonZeroU32, salt: &[u8], secret: &[u8], out: &mut [u8])
where
    D: ::hmac::digest::Digest + ::hmac::digest::common::BlockSizeUser,
{
    use ::hmac::Mac as _;
    let prf = |msg: &[u8]| -> Vec<u8> {
        let mut mac =
            <::hmac::SimpleHmac<D> as ::hmac::digest::KeyInit>::new_from_slice(secret).unwrap();
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    };
    for (i, chunk) in out
        .chunks_mut(<D as ::hmac::digest::Digest>::output_size())
        .enumerate()
    {
        let index = u32::try_from(i + 1).unwrap().to_be_bytes();
        let mut u = prf(&[salt, &index].concat());
        let mut t = u.clone();
        for _ in 1..iterations.get() {
            u = prf(&u);
            t.iter_mut().zip(&u).for_each(|(t, u)| *t ^= u);
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

/// Random inputs derive as in `ring`, or `RustCrypto` where `ring` has no
/// such hash; `verify`
/// accepts that output and rejects a flipped bit or an empty key.
#[test]
fn matches_references() {
    let oracles: [(Algorithm, Oracle); 11] = [
        (PBKDF2_HMAC_SHA1, ring!(PBKDF2_HMAC_SHA1)),
        (PBKDF2_HMAC_SHA224, rustcrypto::<::sha2::Sha224>),
        (PBKDF2_HMAC_SHA512_224, rustcrypto::<::sha2::Sha512_224>),
        (PBKDF2_HMAC_SHA512_256, rustcrypto::<::sha2::Sha512_256>),
        (PBKDF2_HMAC_SHA256, ring!(PBKDF2_HMAC_SHA256)),
        (PBKDF2_HMAC_SHA384, ring!(PBKDF2_HMAC_SHA384)),
        (PBKDF2_HMAC_SHA512, ring!(PBKDF2_HMAC_SHA512)),
        (PBKDF2_HMAC_SHA3_224, rustcrypto::<::sha3::Sha3_224>),
        (PBKDF2_HMAC_SHA3_256, rustcrypto::<::sha3::Sha3_256>),
        (PBKDF2_HMAC_SHA3_384, rustcrypto::<::sha3::Sha3_384>),
        (PBKDF2_HMAC_SHA3_512, rustcrypto::<::sha3::Sha3_512>),
    ];
    let bytes = |max| -> Vec<u8> {
        (0..rand::random_range(0..max))
            .map(|_| rand::random())
            .collect()
    };
    for (ours, theirs) in oracles {
        for _ in 0..16 {
            let (secret, salt) = (bytes(200), bytes(100));
            let iterations = NonZeroU32::new(rand::random_range(1..50)).unwrap();
            let len = rand::random_range(1..200);
            let mut out = std::vec![0; len];
            let mut expected = std::vec![0; len];
            derive(ours, iterations, &salt, &secret, &mut out);
            theirs(iterations, &salt, &secret, &mut expected);
            assert_eq!(out, expected, "{ours:?}");

            verify(ours, iterations, &salt, &secret, &out).unwrap();
            assert!(verify(ours, iterations, &salt, &secret, &[]).is_err());
            out[rand::random_range(0..len)] ^= 1 << rand::random_range(0..8);
            assert!(verify(ours, iterations, &salt, &secret, &out).is_err());
        }
    }
}
