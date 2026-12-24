use super::*;
use crate::test_vectors::{hex, text};
use std::collections::HashMap;
use std::vec;
use std::vec::Vec;

/// `vectors/fn-dsa/verify.txt`, by `(n, field)`.
fn verify_vectors() -> HashMap<(usize, std::string::String), Vec<u8>> {
    text("fn-dsa/verify.txt")
        .lines()
        .map(|line| {
            let mut fields = line.split(' ');
            let n = fields.next().unwrap().parse().unwrap();
            let field = fields.next().unwrap().into();
            ((n, field), hex(fields.next().unwrap()))
        })
        .collect()
}

#[test]
fn verifies_reference_signatures() {
    let vectors = verify_vectors();
    for set in [ParameterSet::FnDsa512, ParameterSet::FnDsa1024] {
        let get = |field: &str| &vectors[&(set.n(), field.into())];
        let (pk, sig) = (get("vk"), get("sig"));
        assert!(set.verify(pk, b"context", b"message", sig), "{set:?}");
        assert!(!set.verify(pk, b"context", b"messagf", sig), "{set:?}");
        assert!(!set.verify(pk, b"", b"message", sig), "{set:?}");
    }
}

/// The reference's KATs: `SHAKE256(logn || j)` gives the key generation
/// seed and the signing randomness; odd `j` sign SHA3-256 of the message
/// (pre-hashed, OID 2.16.840.1.101.3.4.2.8), even `j` the message.
#[test]
fn matches_reference_kats() {
    use crate::keccak::sponge::sha3_256;
    const SHA3_256_OID: [u8; 11] = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
    ];
    for line in text("fn-dsa/kat.txt").lines() {
        let [logn, j, want] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let (logn, j): (u8, u32) = (logn.parse().unwrap(), j.parse().unwrap());
        let set = if logn == 9 {
            ParameterSet::FnDsa512
        } else {
            ParameterSet::FnDsa1024
        };
        let mut seeds = [0; SEED_LEN + RND_LEN];
        shake256_into(&[&[logn], &j.to_le_bytes()], &mut seeds);
        let (seed, rnd) = seeds.split_at(SEED_LEN);
        let (mut sk, mut pk, mut sig) = (
            vec![0; set.sk_len()],
            vec![0; set.pk_len()],
            vec![0; set.sig_len()],
        );
        set.keygen(seed.try_into().unwrap(), &mut sk, &mut pk);
        let hashed_pk = hash_public_key(&pk);
        let mu = if j & 1 == 0 {
            message_representative(&hashed_pk, b"domain", b"message").unwrap()
        } else {
            let mut mu = [0; 64];
            let digest = sha3_256(&[b"message"]);
            shake256_into(
                &[&hashed_pk, &[1, 6], b"domain", &SHA3_256_OID, &digest],
                &mut mu,
            );
            mu
        };
        assert!(
            set.sign_mu(&sk, &mu, rnd.try_into().unwrap(), &mut sig),
            "{line}"
        );
        assert_eq!(sha3_256(&[&sk, &pk, &sig]).to_vec(), hex(want), "{line}");
        if j & 1 == 0 {
            assert!(set.verify(&pk, b"domain", b"message", &sig), "{line}");
        }
    }
}

#[test]
fn key_pair_round_trips() {
    use crate::encoding::AsRawBytes;
    use crate::signature::{
        FN_DSA_512, FN_DSA_512_SIGNING, FN_DSA_1024, FN_DSA_1024_SIGNING, FnDsaKeyPair, KeyPair,
        UnparsedPublicKey,
    };
    for (signing, verifying) in [
        (&FN_DSA_512_SIGNING, &FN_DSA_512),
        (&FN_DSA_1024_SIGNING, &FN_DSA_1024),
    ] {
        let key = FnDsaKeyPair::from_seed(signing, &rand::random::<[u8; SEED_LEN]>()).unwrap();
        let msg: Vec<u8> = (0..rand::random_range(0..200))
            .map(|_| rand::random())
            .collect();
        let ctx: Vec<u8> = (0..rand::random_range(1..=255))
            .map(|_| rand::random())
            .collect();
        let mut sig = vec![0; signing.signature_len()];
        key.sign_with_context(&msg, &ctx, &mut sig).unwrap();
        let pk = key.public_key().as_ref();
        assert!(verifying.verify_with_context(pk, &msg, &ctx, &sig).is_ok());
        assert!(verifying.verify_with_context(pk, &msg, &[], &sig).is_err());
        assert!(key.sign_with_context(&msg, &[0; 256], &mut sig).is_err());

        key.sign(&msg, &mut sig).unwrap();
        let public_key = UnparsedPublicKey::new(verifying, pk);
        assert!(public_key.verify(&msg, &sig).is_ok());
        let byte = rand::random_range(0..sig.len());
        sig[byte] ^= 1 << rand::random_range(0..8);
        assert!(public_key.verify(&msg, &sig).is_err());

        let mut sk = key.private_key().as_raw_bytes().unwrap().as_ref().to_vec();
        let reloaded = FnDsaKeyPair::from_private_key(signing, &sk).unwrap();
        assert_eq!(reloaded.public_key().as_ref(), pk);
        let byte = rand::random_range(1..sk.len());
        sk[byte] ^= 1 << rand::random_range(0..8);
        assert!(FnDsaKeyPair::from_private_key(signing, &sk).is_err());
    }
}

/// Every range of a short slice, overlapping and out of bounds ones too.
#[test]
fn moves_within_like_copy_within() {
    let data: [u8; 9] = rand::random();
    for (from, len, to) in
        (0..11).flat_map(|f| (0..11).flat_map(move |l| (0..11).map(move |t| (f, l, t))))
    {
        let (mut got, mut want) = (data, data);
        move_within(&mut got, from, len, to);
        if from + len <= 9 && to + len <= 9 {
            want.copy_within(from..from + len, to);
        }
        assert_eq!(got, want, "{from} {len} {to}");
    }
}
