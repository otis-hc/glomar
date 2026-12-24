//! The cases: every public call that handles a secret.

use super::{Scan, copy_out, random_bytes};
use crate::encoding::{
    AsBigEndian, AsDer, AsRawBytes, EcPrivateKeyBin, PqdsaPrivateKeyRaw, PqdsaSeedRaw,
};
use crate::error::Unspecified;
use crate::rand::SystemRandom;
use crate::rsa::{
    KeyPair as RsaKeyPair, KeySize, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey,
    OaepPublicEncryptingKey, PrivateDecryptingKey,
};
use crate::signature::{
    DsaKeyPair, DsaParameters, DsaPublicKey, DsaSignatureFormat, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_P521_SHA512_FIXED_SIGNING, EcdsaKeyPair, Ed448KeyPair,
    Ed25519ExpandedKeyPair, Ed25519KeyPair, FN_DSA_512_SIGNING, FN_DSA_1024_SIGNING, FnDsaKeyPair,
    KeyPair, ML_DSA_44_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair, RSA_PSS_SHA256,
    SLH_DSA_SHA2_128F_SIGNING, SM2_SM3_FIXED_SIGNING, UOV_III_SIGNING, UOV_IP_SIGNING,
    UOV_IS_SIGNING, UOV_V_SIGNING, UovKeyPair,
};
use crate::test_vectors::hex;
use crate::{
    aead, agreement, blake2, cipher, cmac, elgamal, gmac, hkdf, hmac, hpke, kem, key_wrap, kmac,
    tls_cbc, tls_prf,
};
use std::boxed::Box;
use std::hint::black_box;
use std::vec::Vec;
use std::{format, vec};

pub(super) fn kem_cases(scan: &mut Scan, alg: &'static kem::Algorithm) {
    let id = format!("{:?}", alg.id());
    let seed = random_bytes(alg.seed_len());
    let key = Box::new(kem::DecapsulationKey::from_seed(alg, &seed).unwrap());
    let stored = key.key_bytes().unwrap().as_ref().to_vec();
    let ek = Box::new(key.encapsulation_key().unwrap());
    let public_len = ek.key_bytes().unwrap().as_ref().len();
    let (ciphertext, secret) = ek.encapsulate().unwrap();
    let (ciphertext, secret) = (ciphertext.as_ref().to_vec(), secret.as_ref().to_vec());
    let mut forged = ciphertext.clone();
    forged[5] ^= 1;

    // A hybrid stores its seed; ML-KEM `dk_PKE || ek || H(ek) || z`; NTRU
    // Prime its secret then `pk || rho || Hash4(pk)`, where `rho` is half
    // the secret's length for sntrup and 32 bytes for ntrulpr.
    let (dk_pke, z) = if id.starts_with("Sntrup") || id.starts_with("Ntrulpr") {
        let secret_and_rho = stored.len() - public_len - 32;
        let secret = if id.starts_with("Sntrup") {
            secret_and_rho.checked_div(3).unwrap() * 2
        } else {
            secret_and_rho - 32
        };
        (
            &stored[..secret],
            &stored[secret + public_len..stored.len() - 32],
        )
    } else {
        stored
            .len()
            .checked_sub(public_len + 64)
            .map_or((&stored[..], &stored[..]), |len| {
                (&stored[..len], &stored[stored.len() - 32..])
            })
    };
    let keys = [("seed", &seed[..]), ("dk_PKE", dk_pke), ("z", z)];
    let with_secret = [("shared secret", &secret[..]), keys[0], keys[1], keys[2]];

    scan.check(&format!("{id} from_seed"), &keys, || {
        black_box(&kem::DecapsulationKey::from_seed(alg, &seed));
    });
    // At opt-level `s` this closure keeps a moved copy of the key, which
    // holds `dk` whole: the caller's to wipe, as SECURITY.md says.
    scan.check(&format!("{id} new"), &keys, || {
        crate::with_scrubbed_stack(|| {
            black_box(&kem::DecapsulationKey::new(alg, &stored));
        });
    });
    scan.check(&format!("{id} export"), &keys, || {
        black_box(&key.key_bytes());
        black_box(&key.seed_bytes());
    });
    // FrodoKEM's reruns key generation; the others' copy public bytes.
    if id.contains("FrodoKem") {
        scan.check(&format!("{id} encapsulation_key"), &keys, || {
            black_box(&key.encapsulation_key());
        });
    }
    scan.check(&format!("{id} decapsulate"), &with_secret, || {
        black_box(&key.decapsulate(kem::Ciphertext::from(&ciphertext[..])));
    });
    scan.check(&format!("{id} decapsulate forged"), &keys, || {
        black_box(&key.decapsulate(kem::Ciphertext::from(&forged[..])));
    });

    let mut fresh = Vec::new();
    let memory = scan.left_behind(|| {
        let key = kem::DecapsulationKey::generate(alg);
        let seed = black_box(&key).as_ref().unwrap().seed_bytes();
        fresh = copy_out(seed.as_ref().unwrap().as_ref());
    });
    scan.report(&format!("{id} generate"), &memory, &[("seed", &fresh)]);

    let mut fresh = Vec::new();
    let memory = scan.left_behind(|| {
        let encapsulated = ek.encapsulate();
        fresh = copy_out(black_box(&encapsulated).as_ref().unwrap().1.as_ref());
    });
    scan.report(
        &format!("{id} encapsulate"),
        &memory,
        &[("shared secret", &fresh)],
    );
}

pub(super) fn eddsa_cases(scan: &mut Scan) {
    let rng = SystemRandom::new();
    let msg = b"stack residue";

    let seed = random_bytes(32);
    let secrets = [("seed", &seed[..])];
    let key = Box::new(Ed25519KeyPair::from_seed_unchecked(&seed).unwrap());
    let public = key.public_key().as_ref().to_vec();
    let pkcs8 = key.to_pkcs8().unwrap();
    scan.check("Ed25519 from_seed_and_public_key", &secrets, || {
        black_box(&Ed25519KeyPair::from_seed_and_public_key(&seed, &public));
    });
    scan.check("Ed25519 from_pkcs8", &secrets, || {
        black_box(&Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()));
    });
    // Not `seed`: a `const fn`, inlined, so its copy is the caller's own.
    scan.check("Ed25519 export", &secrets, || {
        black_box(&key.to_pkcs8());
    });
    scan.check("Ed25519 sign", &secrets, || {
        black_box(&key.sign(msg));
    });
    let mut fresh = Vec::new();
    let memory = scan.left_behind(|| {
        let document = Ed25519KeyPair::generate_pkcs8(&rng);
        fresh = copy_out(black_box(&document).as_ref().unwrap().as_ref());
    });
    scan.report(
        "Ed25519 generate_pkcs8",
        &memory,
        &[("seed", &fresh[16..48])],
    );

    let expanded = random_bytes(64);
    let key = Box::new(Ed25519ExpandedKeyPair::from_expanded_secret(&expanded).unwrap());
    let param: [u8; 32] = rand::random();
    let blinded = Box::new(key.blind(&param));
    let (exported, blinded_secret) = (
        key.expanded_secret_bytes().unwrap(),
        blinded.expanded_secret_bytes().unwrap(),
    );
    let secrets = [
        ("expanded secret", &expanded[..]),
        ("reduced secret", exported.as_ref()),
        ("blinded secret", blinded_secret.as_ref()),
    ];
    scan.check("Ed25519 from_expanded_secret", &secrets, || {
        black_box(&Ed25519ExpandedKeyPair::from_expanded_secret(&expanded));
    });
    scan.check("Ed25519 expanded export", &secrets, || {
        black_box(&key.expanded_secret_bytes());
    });
    scan.check("Ed25519 blind", &secrets, || {
        black_box(&key.blind(&param));
    });
    scan.check("Ed25519 blinded sign", &secrets, || {
        black_box(&blinded.sign(msg));
    });
    let memory = scan.left_behind(|| {
        let key = Ed25519ExpandedKeyPair::generate();
        let bytes = black_box(&key).as_ref().unwrap().expanded_secret_bytes();
        fresh = copy_out(black_box(&bytes).as_ref().unwrap().as_ref());
    });
    scan.report(
        "Ed25519 expanded generate",
        &memory,
        &[("expanded secret", &fresh)],
    );

    let seed = random_bytes(57);
    let secrets = [("seed", &seed[..])];
    let key = Box::new(Ed448KeyPair::from_seed_unchecked(&seed).unwrap());
    scan.check("Ed448 from_seed_unchecked", &secrets, || {
        black_box(&Ed448KeyPair::from_seed_unchecked(&seed));
    });
    scan.check("Ed448 sign", &secrets, || {
        black_box(&key.sign(msg));
    });
}

pub(super) fn ecdsa_cases(scan: &mut Scan) {
    let rng = SystemRandom::new();
    for (name, alg) in [
        ("P-256", &ECDSA_P256_SHA256_FIXED_SIGNING),
        ("P-384", &ECDSA_P384_SHA384_FIXED_SIGNING),
        ("P-521", &ECDSA_P521_SHA512_FIXED_SIGNING),
        ("SM2", &SM2_SM3_FIXED_SIGNING),
    ] {
        let key = Box::new(EcdsaKeyPair::generate(alg).unwrap());
        let scalar: EcPrivateKeyBin<'_> = key.private_key().as_be_bytes().unwrap();
        let scalar = scalar.as_ref().to_vec();
        let pkcs8 = key.to_pkcs8v1().unwrap();
        let secrets = [("scalar", &scalar[..])];
        scan.check(&format!("{name} from_private_key"), &secrets, || {
            black_box(&EcdsaKeyPair::from_private_key(alg, &scalar));
        });
        scan.check(&format!("{name} from_pkcs8"), &secrets, || {
            black_box(&EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng));
        });
        scan.check(&format!("{name} export"), &secrets, || {
            black_box(&key.to_pkcs8v1());
            let exported: Result<EcPrivateKeyBin<'_>, Unspecified> =
                key.private_key().as_be_bytes();
            black_box(&exported);
        });
        scan.check(&format!("{name} sign"), &secrets, || {
            black_box(&key.sign(&rng, b"stack residue"));
        });
    }
}

pub(super) fn pq_signature_cases(scan: &mut Scan) {
    for (name, alg) in [
        ("ML-DSA-44", &ML_DSA_44_SIGNING),
        ("ML-DSA-87", &ML_DSA_87_SIGNING),
        ("SLH-DSA-SHA2-128f", &SLH_DSA_SHA2_128F_SIGNING),
    ] {
        let seed = random_bytes(alg.seed_len());
        let key = Box::new(PqdsaKeyPair::from_seed(alg, &seed).unwrap());
        let raw: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
        let raw = raw.as_ref().to_vec();
        // ML-DSA's `rho` and SLH-DSA's `PK.seed` and `PK.root` are public.
        let (seed_private, private) = if name.starts_with("SLH") {
            (&seed[..32], &raw[..32])
        } else {
            (&seed[..], &raw[32..])
        };
        let mut signature = vec![0; alg.signature_len()];
        let secrets = [("seed", seed_private), ("secret key", private)];
        scan.check(&format!("{name} from_seed"), &secrets, || {
            black_box(&PqdsaKeyPair::from_seed(alg, &seed));
        });
        scan.check(&format!("{name} from_raw_private_key"), &secrets, || {
            black_box(&PqdsaKeyPair::from_raw_private_key(alg, &raw));
        });
        scan.check(&format!("{name} sign"), &secrets, || {
            black_box(&key.sign(b"stack residue", &mut signature));
        });
    }
    for alg in [
        &UOV_IP_SIGNING,
        &UOV_IS_SIGNING,
        &UOV_III_SIGNING,
        &UOV_V_SIGNING,
    ] {
        let seed = random_bytes(alg.seed_len());
        // `seed_pk || O`: the first bytes of the secret matrix `O`.
        let mut expanded = [0; 48];
        crate::keccak::sponge::shake256(&[&seed]).squeeze(&mut expanded);
        let secrets = [("seed", &seed[..]), ("O", &expanded[16..])];
        let key = Box::new(UovKeyPair::from_seed(alg, &seed).unwrap());
        let mut public_key = vec![0; alg.public_key_len()];
        let mut signature = vec![0; alg.signature_len()];
        scan.check(&format!("{alg:?} from_seed"), &secrets, || {
            black_box(&UovKeyPair::from_seed(alg, &seed));
        });
        scan.check(&format!("{alg:?} as_raw_bytes"), &secrets, || {
            let raw: Result<PqdsaSeedRaw<'_>, _> = key.private_key().as_raw_bytes();
            black_box(&raw);
        });
        let mut fresh = Vec::new();
        let memory = scan.left_behind(|| {
            let key = UovKeyPair::generate(alg, &mut public_key);
            let raw = black_box(&key).as_ref().unwrap().private_key();
            let raw: Result<PqdsaSeedRaw<'_>, _> = raw.as_raw_bytes();
            fresh = copy_out(black_box(&raw).as_ref().unwrap().as_ref());
        });
        scan.report(&format!("{alg:?} generate"), &memory, &[("seed", &fresh)]);
        scan.check(&format!("{alg:?} public_key"), &secrets, || {
            black_box(&key.public_key(&mut public_key));
        });
        scan.check(&format!("{alg:?} sign"), &secrets, || {
            black_box(&key.sign(b"stack residue", &mut signature));
        });
    }
    for alg in [&FN_DSA_512_SIGNING, &FN_DSA_1024_SIGNING] {
        let seed = random_bytes(alg.seed_len());
        let key = Box::new(FnDsaKeyPair::from_seed(alg, &seed).unwrap());
        let raw: PqdsaPrivateKeyRaw<'_> = key.private_key().as_raw_bytes().unwrap();
        let raw = raw.as_ref().to_vec();
        // The header byte is public.
        let secrets = [("seed", &seed[..]), ("private key", &raw[1..])];
        let mut signature = vec![0; alg.signature_len()];
        scan.check(&format!("{alg:?} from_seed"), &secrets, || {
            black_box(&FnDsaKeyPair::from_seed(alg, &seed));
        });
        scan.check(&format!("{alg:?} from_private_key"), &secrets, || {
            black_box(&FnDsaKeyPair::from_private_key(alg, &raw));
        });
        scan.check(&format!("{alg:?} as_raw_bytes"), &secrets, || {
            let raw: Result<PqdsaPrivateKeyRaw<'_>, _> = key.private_key().as_raw_bytes();
            black_box(&raw);
        });
        let mut fresh = Vec::new();
        let memory = scan.left_behind(|| {
            let key = FnDsaKeyPair::generate(alg);
            let raw = black_box(&key).as_ref().unwrap().private_key();
            let raw: Result<PqdsaPrivateKeyRaw<'_>, _> = raw.as_raw_bytes();
            fresh = copy_out(black_box(&raw).as_ref().unwrap().as_ref());
        });
        scan.report(
            &format!("{alg:?} generate"),
            &memory,
            &[("private key", &fresh[1..])],
        );
        scan.check(&format!("{alg:?} sign"), &secrets, || {
            black_box(&key.sign(b"stack residue", &mut signature));
        });
    }
}

/// The `INTEGER`s of a PKCS#8 RSA key from `d` on.
fn rsa_private_parts(pkcs8: &[u8]) -> Vec<Vec<u8>> {
    fn read(der: &[u8]) -> (u8, &[u8], &[u8]) {
        let (tag, first) = (der[0], der[1]);
        let (header, len) = match first {
            0x81 => (3, usize::from(der[2])),
            0x82 => (4, usize::from(u16::from_be_bytes([der[2], der[3]]))),
            len => (2, usize::from(len)),
        };
        (tag, &der[header..header + len], &der[header + len..])
    }
    let (_, info, _) = read(pkcs8);
    let (_, _, rest) = read(info);
    let (_, _, rest) = read(rest);
    let (_, key, _) = read(rest);
    let (_, sequence, _) = read(key);
    let mut rest = sequence;
    let mut integers = Vec::new();
    while !rest.is_empty() {
        let (_, value, more) = read(rest);
        integers.push(value.to_vec());
        rest = more;
    }
    integers.split_off(3)
}

pub(super) fn rsa_cases(scan: &mut Scan) {
    let rng = SystemRandom::new();
    let key = Box::new(RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
    let pkcs8: crate::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
    let parts = rsa_private_parts(pkcs8.as_ref());
    let secrets: Vec<(&str, &[u8])> = parts.iter().map(|part| ("private", &part[..])).collect();
    let mut signature = vec![0; key.public_modulus_len()];
    scan.check("RSA from_pkcs8", &secrets, || {
        black_box(&RsaKeyPair::from_pkcs8(pkcs8.as_ref()));
    });
    let unsigned = |int: &[u8]| int.strip_prefix(&[0]).unwrap_or(int).to_vec();
    let (p, q) = (unsigned(&parts[1]), unsigned(&parts[2]));
    scan.check("RSA from_primes", &secrets, || {
        black_box(&RsaKeyPair::from_primes(&p, &q));
    });
    scan.check("RSA sign", &secrets, || {
        black_box(&key.sign(&RSA_PSS_SHA256, &rng, b"stack residue", &mut signature));
    });
    scan.check("RSA export", &secrets, || {
        let exported: Result<crate::encoding::Pkcs8V1Der<'_>, Unspecified> = key.as_der();
        black_box(&exported);
    });

    let private = Box::new(PrivateDecryptingKey::from_pkcs8(pkcs8.as_ref()).unwrap());
    let oaep = OaepPublicEncryptingKey::new(private.public_key()).unwrap();
    let message = random_bytes(32);
    let mut ciphertext = vec![0; private.key_size_bytes()];
    let ciphertext = oaep
        .encrypt(&OAEP_SHA256_MGF1SHA256, &message, &mut ciphertext, None)
        .unwrap()
        .to_vec();
    let mut plaintext = vec![0; private.key_size_bytes()];
    let oaep = Box::new(OaepPrivateDecryptingKey::new((*private).clone()).unwrap());
    let mut with_message = secrets.clone();
    with_message.push(("message", &message));
    scan.check("RSA-OAEP decrypt", &with_message, || {
        let result = oaep.decrypt(&OAEP_SHA256_MGF1SHA256, &ciphertext, &mut plaintext, None);
        black_box(&result);
    });
}

/// DSA and ElGamal, sharing RFC 6979's 2048-bit group and a fresh `x`.
pub(super) fn ffc_cases(scan: &mut Scan) {
    let group = &crate::signature::dsa::tests::DSA2048;
    let (p, q, g) = (hex(group.p), hex(group.q), hex(group.g));
    scan.check("DSA parameters", &[], || {
        black_box(&DsaParameters::new(&p, &q, &g));
    });
    let params = DsaParameters::new(&p, &q, &g).unwrap();
    let mut x = Vec::new();
    let memory = scan.left_behind(|| {
        let key = DsaKeyPair::generate(params.clone());
        x = copy_out(black_box(&key).as_ref().unwrap().private_key());
    });
    scan.report("DSA generate", &memory, &[("x", &x)]);

    let secrets = [("x", &x[..])];
    scan.check("DSA from_private_key", &secrets, || {
        black_box(&DsaKeyPair::from_private_key(params.clone(), &x, None));
    });
    let key = Box::new(DsaKeyPair::from_private_key(params.clone(), &x, None).unwrap());
    let digest = crate::digest::digest(&crate::digest::SHA256, b"stack residue");
    scan.check("DSA sign", &secrets, || {
        black_box(&key.sign_digest(&digest, DsaSignatureFormat::Fixed));
    });
    let signature = key.sign_digest(&digest, DsaSignatureFormat::Fixed).unwrap();
    let y = key.public_key().y().to_vec();
    scan.check("DSA public key and verify", &[], || {
        black_box(&DsaPublicKey::new(params.clone(), &y));
        let verdict =
            key.public_key()
                .verify_digest(&digest, DsaSignatureFormat::Fixed, signature.as_ref());
        black_box(&verdict);
    });

    let message = random_bytes(32);
    scan.check("ElGamal public key", &[], || {
        black_box(&elgamal::PublicKey::from_components(&p, &g, &y));
    });
    let public = Box::new(elgamal::PublicKey::from_components(&p, &g, &y).unwrap());
    let len = public.key_size_bytes();
    let (mut c1, mut c2) = (vec![0; len], vec![0; len]);
    scan.check("ElGamal encrypt", &[("message", &message)], || {
        black_box(&public.encrypt(&message, &mut c1, &mut c2));
    });
    scan.check("ElGamal private key", &secrets, || {
        black_box(&elgamal::PrivateKey::from_components(&p, &g, &y, &x));
    });
    let private = Box::new(elgamal::PrivateKey::from_components(&p, &g, &y, &x).unwrap());
    // The plaintext lands in `plaintext`, on the heap.
    let mut plaintext = vec![0; len];
    let with_message = [("x", &x[..]), ("message", &message[..])];
    scan.check("ElGamal decrypt", &with_message, || {
        black_box(&private.decrypt(&c1, &c2, &mut plaintext));
    });

    // The largest group, which reaches deepest.
    let group = &crate::dhe::FFDHE8192;
    let rng = SystemRandom::new();
    scan.check("DHE generate", &[], || {
        black_box(&crate::dhe::PrivateKey::generate(group, &rng));
    });
    let x = random_bytes(50);
    let secrets = [("x", &x[..])];
    scan.check("DHE from_private_key", &secrets, || {
        black_box(&crate::dhe::PrivateKey::from_private_key(group, &x));
    });
    let key = Box::new(crate::dhe::PrivateKey::from_private_key(group, &x).unwrap());
    scan.check("DHE public key", &secrets, || {
        black_box(&key.compute_public_key());
    });
    let peer = crate::dhe::PrivateKey::generate(group, &rng).unwrap();
    let peer_public = peer.compute_public_key().unwrap();
    let z = key.agree(peer_public.as_ref(), <[u8]>::to_vec).unwrap();
    scan.check("DHE agree", &[("x", &x[..]), ("z", &z[..])], || {
        black_box(&key.agree(peer_public.as_ref(), |z| z.len()));
    });

    let modulus = Box::new(crate::hazmat::modular::Modulus::new(&p).unwrap());
    let (a, b) = (random_bytes(255), random_bytes(255));
    let mut out = vec![0; modulus.byte_len()];
    scan.check("modular pow", &[("a", &a), ("b", &b)], || {
        black_box(&modulus.pow(&a, &b, &mut out));
    });
    scan.check("modular mul and sub", &[("a", &a), ("b", &b)], || {
        black_box(&modulus.mul(&a, &b, &mut out));
        black_box(&modulus.sub(&a, &b, &mut out));
    });
}

pub(super) fn sm2_cases(scan: &mut Scan) {
    use crate::sm2::{PrivateDecryptingKey, ciphertext_len};
    scan.check("SM2 encryption generate", &[], || {
        black_box(&PrivateDecryptingKey::generate());
    });
    let d = loop {
        let d = random_bytes(32);
        if PrivateDecryptingKey::from_private_key(&d).is_ok() {
            break d;
        }
    };
    let secrets = [("d", &d[..])];
    scan.check("SM2 encryption from_private_key", &secrets, || {
        black_box(&PrivateDecryptingKey::from_private_key(&d));
    });
    let key = Box::new(PrivateDecryptingKey::from_private_key(&d).unwrap());
    let pkcs8 = key.to_pkcs8v1().unwrap();
    scan.check("SM2 encryption export", &secrets, || {
        black_box(&key.to_pkcs8v1());
    });
    scan.check("SM2 encryption from_pkcs8", &secrets, || {
        black_box(&PrivateDecryptingKey::from_pkcs8(pkcs8.as_ref()));
    });
    let message = random_bytes(100);
    let rng = SystemRandom::new();
    let mut ciphertext = vec![0; ciphertext_len(message.len())];
    scan.check("SM2 encrypt", &[("message", &message)], || {
        black_box(&key.public_key().encrypt(&rng, &message, &mut ciphertext));
    });
    // The plaintext lands in `plaintext`, on the heap.
    let mut plaintext = vec![0; message.len()];
    let with_message = [("d", &d[..]), ("message", &message[..])];
    scan.check("SM2 decrypt", &with_message, || {
        black_box(&key.decrypt(&ciphertext, &mut plaintext));
    });
}

pub(super) fn agreement_cases(scan: &mut Scan) {
    for (name, alg) in [
        ("X25519", &agreement::X25519),
        ("X448", &agreement::X448),
        ("ECDH P-256", &agreement::ECDH_P256),
        ("ECDH P-384", &agreement::ECDH_P384),
        ("ECDH P-521", &agreement::ECDH_P521),
        ("ECDH SM2", &agreement::ECDH_SM2),
    ] {
        let peer = agreement::PrivateKey::generate(alg).unwrap();
        let peer = peer.compute_public_key().unwrap().as_ref().to_vec();
        let peer = agreement::UnparsedPublicKey::new(alg, peer);
        let key = Box::new(agreement::PrivateKey::generate(alg).unwrap());
        let kdf = |secret: &[u8]| Ok::<_, Unspecified>(secret.to_vec());
        let shared = agreement::agree(&key, &peer, Unspecified, kdf).unwrap();
        let mut scalar = None;
        for bytes in [
            AsBigEndian::<EcPrivateKeyBin<'_>>::as_be_bytes(&*key).map(|b| b.as_ref().to_vec()),
            AsBigEndian::<crate::encoding::Curve25519SeedBin<'_>>::as_be_bytes(&*key)
                .map(|b| b.as_ref().to_vec()),
            AsBigEndian::<crate::encoding::Curve448SeedBin<'_>>::as_be_bytes(&*key)
                .map(|b| b.as_ref().to_vec()),
        ] {
            scalar = scalar.or_else(|| bytes.ok());
        }
        let scalar = scalar.unwrap();
        let secrets = [("scalar", &scalar[..]), ("shared secret", &shared[..])];
        scan.check(&format!("{name} from_private_key"), &secrets, || {
            black_box(&agreement::PrivateKey::from_private_key(alg, &scalar));
        });
        scan.check(&format!("{name} agree"), &secrets, || {
            black_box(&agreement::agree(&key, &peer, Unspecified, |_| Ok(())));
        });
        if let Ok(point) = agreement::agree_point(&key, &peer, <[u8]>::to_vec) {
            let (x, y) = point[1..].split_at(shared.len());
            let secrets = [("scalar", &scalar[..]), ("x", x), ("y", y)];
            scan.check(&format!("{name} agree_point"), &secrets, || {
                black_box(&agreement::agree_point(&key, &peer, |_| ()));
            });
        }
        scan.check(&format!("{name} compute_public_key"), &secrets, || {
            black_box(&key.compute_public_key());
        });
    }
}

/// HMAC-SHA-256's key-equivalent state: `K ^ ipad` and `K ^ opad`, and
/// the hash state after each, its words either way round.
fn hmac_sha256_state(key: &[u8]) -> Vec<Vec<u8>> {
    const IV: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut out = vec![];
    for pad in [0x36, 0x5c] {
        let mut block = [pad; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        let mut state = IV;
        sha2::block_api::compress256(&mut state, &[block]);
        out.push(block[..key.len()].to_vec());
        out.push(state.iter().flat_map(|w| w.to_le_bytes()).collect());
        out.push(state.iter().flat_map(|w| w.to_be_bytes()).collect());
    }
    out
}

pub(super) fn symmetric_cases(scan: &mut Scan) {
    let key = random_bytes(32);
    let round_keys = aes_round_keys(&key);
    let hmac_state = hmac_sha256_state(&key);
    let mut secrets = vec![("key", &key[..]), ("round keys", &round_keys[..])];
    secrets.extend(hmac_state.iter().map(|s| ("HMAC state", &s[..])));
    let secrets = &secrets[..];
    for (name, alg) in [
        ("AES-256-GCM", &aead::AES_256_GCM),
        ("ChaCha20-Poly1305", &aead::CHACHA20_POLY1305),
    ] {
        scan.check(&format!("{name} key"), secrets, || {
            black_box(&aead::UnboundKey::new(alg, &key));
        });
    }
    scan.check("TLS record key", secrets, || {
        let protocol = aead::TlsProtocolId::TLS13;
        black_box(&aead::TlsRecordSealingKey::new(
            &aead::AES_256_GCM,
            protocol,
            &key,
        ));
    });
    scan.check("randomized-nonce key", secrets, || {
        black_box(&aead::RandomizedNonceKey::new(&aead::AES_256_GCM, &key));
    });
    scan.check("QUIC header protection key", secrets, || {
        black_box(&aead::quic::HeaderProtectionKey::new(
            &aead::quic::AES_256,
            &key,
        ));
    });
    scan.check("AES cipher key", secrets, || {
        black_box(&cipher::UnboundCipherKey::new(&cipher::AES_256, &key));
    });
    scan.check("AES-CMAC key", secrets, || {
        black_box(&cmac::Key::new(cmac::AES_256, &key));
    });
    scan.check("Camellia-CMAC key", secrets, || {
        black_box(&cmac::Key::new(cmac::CAMELLIA_256, &key));
    });
    scan.check("AES-GMAC key", secrets, || {
        black_box(&gmac::Key::new(gmac::AES_256, &key));
    });
    scan.check("AES key wrap key", secrets, || {
        black_box(&key_wrap::KeyEncryptionKey::new(&key_wrap::AES_256, &key));
    });
    scan.check("Camellia key wrap key", secrets, || {
        black_box(&key_wrap::KeyEncryptionKey::new(
            &key_wrap::CAMELLIA_256,
            &key,
        ));
    });
    scan.check("KMAC key", secrets, || {
        black_box(&kmac::Key::new(&kmac::KMAC256, &key, b""));
    });
    scan.check("BLAKE2 key", secrets, || {
        black_box(&blake2::Key::new(&blake2::BLAKE2B, &key, 64));
    });
    scan.check("TLS PRF", secrets, || {
        black_box(&tls_prf::Secret::new(&tls_prf::P_SHA256, &key));
    });
    scan.check("HMAC key", secrets, || {
        black_box(&hmac::Key::new(hmac::HMAC_SHA256, &key));
    });
    scan.check("HMAC-SHA1 key", secrets, || {
        black_box(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key));
    });
    let cbc = &tls_cbc::AES_256_CBC_SHA256;
    let header = tls_cbc::Header {
        seq: 1,
        content_type: 23,
        version: 0x0303,
    };
    scan.check("TLS CBC key", secrets, || {
        black_box(&tls_cbc::OpeningKey::new(cbc, &key, &key));
    });
    scan.check("TLS CBC sealing key", secrets, || {
        black_box(&tls_cbc::SealingKey::new(cbc, &key, &key));
    });
    let sealer = tls_cbc::SealingKey::new(cbc, &key, &key).unwrap();
    let opener = tls_cbc::OpeningKey::new(cbc, &key, &key).unwrap();
    let mut record = vec![0; sealer.sealed_len(100)];
    scan.check("TLS CBC seal", secrets, || {
        black_box(sealer.seal(&SystemRandom::new(), header, &[7; 100], &mut record)).unwrap();
    });
    scan.check("TLS CBC open", secrets, || {
        black_box(opener.open_in_place(header, &mut record)).unwrap();
    });
    // SHA-384's constant-time HMAC: 128-byte blocks and 64-bit words.
    let (cbc, mac_key) = (&tls_cbc::AES_256_CBC_SHA384, random_bytes(48));
    let sealer = tls_cbc::SealingKey::new(cbc, &mac_key, &key).unwrap();
    let opener = tls_cbc::OpeningKey::new(cbc, &mac_key, &key).unwrap();
    let mut record = vec![0; sealer.sealed_len(100)];
    sealer
        .seal(&SystemRandom::new(), header, &[7; 100], &mut record)
        .unwrap();
    let sha384_secrets = [secrets, &[("SHA-384 MAC key", &mac_key[..])]].concat();
    scan.check("TLS CBC open, SHA-384", &sha384_secrets, || {
        black_box(opener.open_in_place(header, &mut record)).unwrap();
    });
    scan.check("HKDF extract", secrets, || {
        black_box(&hkdf::Salt::new(hkdf::HKDF_SHA256, b"salt").extract(&key));
    });
}

/// `x y` in GF(2^8) mod `x^8 + x^4 + x^3 + x + 1`.
const fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut product = 0;
    while y != 0 {
        if y & 1 != 0 {
            product ^= x;
        }
        x = (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 };
        y >>= 1;
    }
    product
}

/// Every round key of `key` (FIPS 197 §5.2) and of its Equivalent Inverse
/// Cipher (§5.3.5): for AES-128 any one of them gives the key. AES-128 and
/// AES-256 only, so `Nk` is a power of two.
fn aes_round_keys(key: &[u8]) -> Vec<u8> {
    let sbox: [u8; 256] = std::array::from_fn(|x| {
        let x = u8::try_from(x).unwrap();
        let inverse = (0..254).fold(1, |acc, _| gf_mul(acc, x));
        (0..5).fold(0x63, |acc, i| acc ^ inverse.rotate_left(i))
    });
    let nk = key.len() >> 2;
    let mut words: Vec<[u8; 4]> = key.chunks(4).map(|w| w.try_into().unwrap()).collect();
    let mut rcon = 1;
    for i in nk..4 * (nk + 7) {
        let mut t = words[i - 1];
        if i & (nk - 1) == 0 {
            t = [t[1], t[2], t[3], t[0]].map(|b| sbox[usize::from(b)]);
            t[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if nk == 8 && i & 7 == 4 {
            t = t.map(|b| sbox[usize::from(b)]);
        }
        words.push(std::array::from_fn(|j| words[i - nk][j] ^ t[j]));
    }
    let inverse = words.iter().map(|&[a, b, c, d]| {
        let column =
            |m: [u8; 4]| gf_mul(a, m[0]) ^ gf_mul(b, m[1]) ^ gf_mul(c, m[2]) ^ gf_mul(d, m[3]);
        [
            [14, 11, 13, 9],
            [9, 14, 11, 13],
            [13, 9, 14, 11],
            [11, 13, 9, 14],
        ]
        .map(column)
    });
    let inverse: Vec<[u8; 4]> = inverse.collect();
    [words, inverse].concat().concat()
}

/// AES-ECB of `blocks` under `key`.
fn aes(key: &[u8], blocks: &[u8]) -> Vec<u8> {
    let alg = if key.len() == 16 {
        &cipher::AES_128
    } else {
        &cipher::AES_256
    };
    let key = cipher::EncryptingKey::ecb(cipher::UnboundCipherKey::new(alg, key).unwrap()).unwrap();
    let mut out = blocks.to_vec();
    key.encrypt(&mut out).unwrap();
    out
}

/// The AES secrets an AEAD derives: GCM's `H` and `E(J0)`, GCM-SIV's
/// per-nonce keys (RFC 8452 §4), SIV's two keys, XAES's CMAC subkey and
/// per-nonce key.
fn aead_secrets(name: &str, key: &[u8], long_nonce: &[u8; 24]) -> Vec<Vec<u8>> {
    let (nonce, rest) = long_nonce.split_first_chunk::<12>().unwrap();
    let block = |prefix: &[u8]| [prefix, nonce].concat();
    if name.starts_with("XAES") {
        let l = u128::from_be_bytes(aes(key, &[0; 16]).try_into().unwrap());
        let k1 = (l << 1) ^ if l >> 127 == 1 { 0x87 } else { 0 };
        let blocks: Vec<u8> = [1u8, 2]
            .iter()
            .flat_map(|&i| {
                let m = u128::from_be_bytes(block(&[0, i, b'X', 0]).try_into().unwrap());
                (m ^ k1).to_be_bytes()
            })
            .collect();
        let derived = aes(key, &blocks);
        let mut long = [0; 24];
        long[..12].copy_from_slice(rest);
        let mut out = aead_secrets("AES-256-GCM", &derived, &long);
        out.extend([l.to_be_bytes().to_vec(), k1.to_be_bytes().to_vec(), derived]);
        out
    } else if name.contains("SIV-CMAC") {
        let (mac, ctr) = key.split_at(key.len() >> 1);
        vec![aes_round_keys(mac), aes_round_keys(ctr)]
    } else if name.contains("GCM-SIV") {
        let count = if key.len() == 16 { 4 } else { 6 };
        let blocks: Vec<u8> = (0u32..count)
            .flat_map(|i| block(&i.to_le_bytes()))
            .collect();
        let halves: Vec<u8> = aes(key, &blocks)
            .chunks(16)
            .flat_map(|b| b[..8].to_vec())
            .collect();
        let (auth, enc) = halves.split_at(16);
        vec![aes_round_keys(key), auth.to_vec(), aes_round_keys(enc)]
    } else if name.contains("GCM") {
        let h = aes(key, &[0; 16]);
        let mask = aes(key, &[&nonce[..], &[0, 0, 0, 1]].concat());
        vec![aes_round_keys(key), h, mask]
    } else if name.contains("EAX") {
        // CMAC's `L`, which its subkeys double.
        vec![aes_round_keys(key), aes(key, &[0; 16])]
    } else if name.starts_with("AES") {
        vec![aes_round_keys(key)]
    } else {
        vec![]
    }
}

/// Seal and open with every AEAD: a tail alone, every kernel's groups and
/// tail, and its widest loop.
pub(super) fn aead_op_cases(scan: &mut Scan) {
    let nonce: [u8; 24] = rand::random();
    for len in [37, 1000, 5000] {
        aead_op_cases_of_len(scan, &nonce, &random_bytes(len));
    }
    let plaintext = random_bytes(1000);
    let key = random_bytes(64);
    let mut secrets = vec![("key", &key[..]), ("plaintext", &plaintext[..])];
    let sealing = Box::new(aead::chacha20_poly1305_openssh::SealingKey::new(
        key[..].try_into().unwrap(),
    ));
    let opening = Box::new(aead::chacha20_poly1305_openssh::OpeningKey::new(
        key[..].try_into().unwrap(),
    ));
    let (mut packet, mut tag) = (plaintext.clone(), [0; 16]);
    scan.check("OpenSSH ChaCha20-Poly1305 seal", &secrets, || {
        sealing.seal_in_place(7, &mut packet, &mut tag);
    });
    scan.check("OpenSSH ChaCha20-Poly1305 open", &secrets, || {
        black_box(&opening.open_in_place(7, &mut packet, &tag));
    });

    for alg in [
        &aead::CAMELLIA_128_GCM,
        &aead::CAMELLIA_256_GCM,
        &aead::CAMELLIA_128_CCM,
        &aead::CAMELLIA_256_OCB,
        &aead::CAMELLIA_192_EAX,
        &aead::TWOFISH_256_GCM,
        &aead::TWOFISH_256_OCB,
        &aead::TWOFISH_256_EAX,
        &aead::ARIA_128_GCM,
        &aead::ARIA_256_GCM,
        &aead::SEED_GCM,
        &aead::SEED_CCM,
        &aead::KUZNYECHIK_MGM,
        &aead::MAGMA_MGM,
        &aead::AEGIS_128L,
        &aead::AEGIS_128X2,
        &aead::AEGIS_128X4,
        &aead::AEGIS_256,
        &aead::AEGIS_256X2,
        &aead::AEGIS_256X4,
        &aead::ASCON_AEAD128,
        &aead::ASCON_AEAD128_NONCE_MASKING,
    ] {
        let key = random_bytes(alg.key_len());
        // MGM takes only nonces whose first bit is clear.
        let mut nonce = random_bytes(alg.nonce_len());
        nonce[0] &= 0x7f;
        let secrets = [("key", &key[..]), ("plaintext", &plaintext[..])];
        let sealing = Box::new(aead::LessSafeKey::new(
            aead::UnboundKey::new(alg, &key).unwrap(),
        ));
        let nonce = || aead::Nonce::try_assume_unique_for_key(&nonce).unwrap();
        let mut sealed = plaintext.clone();
        scan.check(&format!("{alg:?} seal"), &secrets, || {
            black_box(&sealing.seal_in_place_append_tag(nonce(), aead::Aad::empty(), &mut sealed));
        });
        scan.check(&format!("{alg:?} open"), &secrets, || {
            black_box(&sealing.open_in_place(nonce(), aead::Aad::empty(), &mut sealed));
        });
    }

    cbc_hmac_cases(scan, &plaintext);
    secretstream_cases(scan, &plaintext);
    crypto_box_cases(scan, &plaintext);

    let key = random_bytes(16);
    let round_keys = aes_round_keys(&key);
    secrets = vec![("key", &key[..]), ("round keys", &round_keys[..])];
    let hp = Box::new(aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &key).unwrap());
    scan.check("QUIC header protection", &secrets, || {
        black_box(&hp.new_mask(&plaintext[..16]));
    });
}

fn cbc_hmac_cases(scan: &mut Scan, plaintext: &[u8]) {
    use aead::cbc_hmac::{AES_128_CBC_HMAC_SHA_256, Key};
    let key = random_bytes(32);
    let (mac_key, enc_key) = key.split_at(16);
    let round_keys = aes_round_keys(enc_key);
    let hmac_state = hmac_sha256_state(mac_key);
    let mut secrets = vec![
        ("key", &key[..]),
        ("round keys", &round_keys[..]),
        ("plaintext", plaintext),
    ];
    secrets.extend(hmac_state.iter().map(|s| ("HMAC state", &s[..])));
    scan.check("AES-CBC-HMAC key", &secrets, || {
        black_box(&Key::new(&AES_128_CBC_HMAC_SHA_256, &key));
    });
    let sealing = Box::new(Key::new(&AES_128_CBC_HMAC_SHA_256, &key).unwrap());
    let mut sealed = plaintext.to_vec();
    let mut iv = [0; 16];
    scan.check("AES-CBC-HMAC seal", &secrets, || {
        iv = sealing
            .seal_in_place_append_tag(aead::Aad::empty(), &mut sealed)
            .unwrap();
    });
    scan.check("AES-CBC-HMAC open", &secrets, || {
        black_box(&sealing.open_in_place(&iv, aead::Aad::empty(), &mut sealed));
    });
}

fn secretstream_cases(scan: &mut Scan, plaintext: &[u8]) {
    use aead::secretstream::{MessageTag, OpeningStream, SealingStream};
    let key: [u8; 32] = rand::random();
    let mut subkey = vec![];
    let mut secrets = vec![("key", &key[..]), ("plaintext", plaintext)];
    // A stream moved out of the call is the caller's copy to wipe, so each
    // is checked where it is built and dropped.
    scan.check("secretstream sealing", &secrets, || {
        black_box(&SealingStream::new(&key));
    });
    let (sealing, h) = SealingStream::new(&key).unwrap();
    let (mut sealing, header) = (Box::new(sealing), h);
    subkey.extend(crate::hazmat::chacha::hchacha20(
        &key,
        header.first_chunk().unwrap(),
    ));
    secrets.push(("subkey", &subkey[..]));
    scan.check("secretstream opening", &secrets, || {
        black_box(&OpeningStream::new(&key, &header));
    });
    let mut opening = Box::new(OpeningStream::new(&key, &header).unwrap());
    let mut chunk = plaintext.to_vec();
    scan.check("secretstream seal", &secrets, || {
        black_box(&sealing.seal_in_place_append_tag(
            MessageTag::Rekey,
            aead::Aad::empty(),
            &mut chunk,
        ));
    });
    scan.check("secretstream open", &secrets, || {
        black_box(&opening.open_in_place(aead::Aad::empty(), &mut chunk));
    });
    scan.check("secretstream rekey", &secrets, || sealing.rekey());
    scan.check("secretstream rekey (opening)", &secrets, || opening.rekey());
}

fn crypto_box_cases(scan: &mut Scan, plaintext: &[u8]) {
    use crate::crypto_box;
    let secret: [u8; 32] = rand::random();
    let recipient =
        Box::new(agreement::PrivateKey::from_private_key(&agreement::X25519, &secret).unwrap());
    let public = recipient.compute_public_key().unwrap();
    let mut sealed = plaintext.to_vec();
    scan.check("sealed box seal", &[("plaintext", plaintext)], || {
        black_box(&crypto_box::seal_in_place(public.as_ref(), &mut sealed));
    });
    let shared = ::x25519_dalek::x25519(secret, sealed[..32].try_into().unwrap());
    let key = crate::hazmat::salsa::hsalsa20(&shared, &[0; 16]);
    let secrets = [
        ("private key", &secret[..]),
        ("shared secret", &shared[..]),
        ("box key", &key[..]),
        ("plaintext", plaintext),
    ];
    scan.check("crypto_box precompute", &secrets, || {
        black_box(&crypto_box::precompute(&recipient, &sealed[..32]));
    });
    scan.check("sealed box open", &secrets, || {
        black_box(&crypto_box::open_in_place(&recipient, &mut sealed));
    });
}

fn aead_op_cases_of_len(scan: &mut Scan, nonce: &[u8; 24], plaintext: &[u8]) {
    let len = plaintext.len();
    for (name, alg) in [
        ("AES-128-GCM", &aead::AES_128_GCM),
        ("AES-256-GCM", &aead::AES_256_GCM),
        ("XAES-256-GCM", &aead::XAES_256_GCM),
        ("AES-128-GCM-SIV", &aead::AES_128_GCM_SIV),
        ("AES-256-GCM-SIV", &aead::AES_256_GCM_SIV),
        ("AES-128-CCM", &aead::AES_128_CCM),
        ("AES-256-OCB", &aead::AES_256_OCB),
        ("AES-SIV-CMAC-256", &aead::AES_SIV_CMAC_256),
        ("AES-256-EAX", &aead::AES_256_EAX),
        ("ChaCha20-Poly1305", &aead::CHACHA20_POLY1305),
        ("XSalsa20-Poly1305", &aead::XSALSA20_POLY1305),
    ] {
        let key = random_bytes(alg.key_len());
        let derived = aead_secrets(name, &key, nonce);
        let mut secrets = vec![("key", &key[..]), ("plaintext", plaintext)];
        secrets.extend(derived.iter().map(|d| ("derived", &d[..])));
        let sealing = Box::new(aead::LessSafeKey::new(
            aead::UnboundKey::new(alg, &key).unwrap(),
        ));
        let nonce = || aead::Nonce::try_assume_unique_for_key(&nonce[..alg.nonce_len()]).unwrap();
        let mut sealed = plaintext.to_vec();
        scan.check(&format!("{name} seal {len}"), &secrets, || {
            black_box(&sealing.seal_in_place_append_tag(nonce(), aead::Aad::empty(), &mut sealed));
        });
        scan.check(&format!("{name} open {len}"), &secrets, || {
            black_box(&sealing.open_in_place(nonce(), aead::Aad::empty(), &mut sealed));
        });
    }
}

/// Every `cipher` mode both ways.
pub(super) fn cipher_op_cases(scan: &mut Scan) {
    use cipher::{DecryptingKey, EncryptingKey, UnboundCipherKey};
    type Constructor = fn(UnboundCipherKey) -> Result<EncryptingKey, Unspecified>;
    type Constructors = (
        Constructor,
        fn(UnboundCipherKey) -> Result<DecryptingKey, Unspecified>,
    );
    let plaintext = random_bytes(1024);
    let modes: [(&str, &cipher::Algorithm, Constructors); 5] = [
        (
            "AES-128-CTR",
            &cipher::AES_128,
            (EncryptingKey::ctr, DecryptingKey::ctr),
        ),
        (
            "AES-256-CBC",
            &cipher::AES_256,
            (EncryptingKey::cbc, DecryptingKey::cbc),
        ),
        (
            "AES-256-CFB",
            &cipher::AES_256,
            (EncryptingKey::cfb128, DecryptingKey::cfb128),
        ),
        (
            "AES-128-ECB",
            &cipher::AES_128,
            (EncryptingKey::ecb, DecryptingKey::ecb),
        ),
        (
            "AES-256-XTS",
            &cipher::AES_256_XTS,
            (EncryptingKey::xts, DecryptingKey::xts),
        ),
    ];
    for (name, alg, (encrypting, decrypting)) in modes {
        let key = random_bytes(alg.key_len());
        let round_keys: Vec<u8> = key
            .chunks(alg.key_len().min(32))
            .flat_map(aes_round_keys)
            .collect();
        let secrets = [
            ("key", &key[..]),
            ("round keys", &round_keys[..]),
            ("plaintext", &plaintext[..]),
        ];
        let unbound = || UnboundCipherKey::new(alg, &key).unwrap();
        let (encrypting, decrypting) = (
            encrypting(unbound()).unwrap(),
            decrypting(unbound()).unwrap(),
        );
        let (encrypting, decrypting) = (Box::new(encrypting), Box::new(decrypting));
        let mut data = plaintext.clone();
        let mut context = None;
        scan.check(&format!("{name} encrypt"), &secrets, || {
            context = Some(encrypting.encrypt(&mut data).unwrap());
        });
        scan.check(&format!("{name} decrypt"), &secrets, || {
            black_box(&decrypting.decrypt(&mut data, context.unwrap()));
        });
    }

    // The ciphers whose key schedules run inside `new`.
    let cfb64: Constructor = EncryptingKey::cfb64;
    let cfb128: Constructor = EncryptingKey::cfb128;
    for (alg, cfb) in [
        (&cipher::DES_FOR_LEGACY_USE_ONLY, cfb64),
        (&cipher::DES_EDE3_FOR_LEGACY_USE_ONLY, cfb64),
        (&cipher::CAST5_128_FOR_LEGACY_USE_ONLY, cfb64),
        (&cipher::IDEA_128_FOR_LEGACY_USE_ONLY, cfb64),
        (&cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY, cfb64),
        (&cipher::TWOFISH_256, cfb128),
        (&cipher::ARIA_256, cfb128),
        (&cipher::SEED, cfb128),
        (&cipher::KUZNYECHIK, cfb128),
        (&cipher::MAGMA, cfb64),
    ] {
        let key = random_bytes(alg.key_len());
        let secrets = [("key", &key[..]), ("plaintext", &plaintext[..])];
        scan.check(&format!("{alg:?} key"), &secrets, || {
            black_box(&UnboundCipherKey::new(alg, &key));
        });
        let encrypting = Box::new(cfb(UnboundCipherKey::new(alg, &key).unwrap()).unwrap());
        let decrypting =
            Box::new(DecryptingKey::cbc(UnboundCipherKey::new(alg, &key).unwrap()).unwrap());
        let (mut data, mut context) = (plaintext.clone(), None);
        scan.check(&format!("{alg:?} CFB encrypt"), &secrets, || {
            context = Some(encrypting.encrypt(&mut data).unwrap());
        });
        scan.check(&format!("{alg:?} CBC decrypt"), &secrets, || {
            black_box(&decrypting.decrypt(&mut data, context.unwrap()));
        });
    }

    for alg in [
        &cipher::SM4_XTS,
        &cipher::CAMELLIA_256_XTS,
        &cipher::TWOFISH_256_XTS,
    ] {
        let key = random_bytes(alg.key_len());
        let secrets = [("key", &key[..]), ("plaintext", &plaintext[..])];
        let unbound = || UnboundCipherKey::new(alg, &key).unwrap();
        let encrypting = Box::new(EncryptingKey::xts(unbound()).unwrap());
        let decrypting = Box::new(DecryptingKey::xts(unbound()).unwrap());
        let (mut data, mut context) = (plaintext.clone(), None);
        scan.check(&format!("{alg:?} XTS encrypt"), &secrets, || {
            context = Some(encrypting.encrypt(&mut data).unwrap());
        });
        scan.check(&format!("{alg:?} XTS decrypt"), &secrets, || {
            black_box(&decrypting.decrypt(&mut data, context.unwrap()));
        });
    }
}

/// MACs, KDFs and key wrapping with a key already built.
pub(super) fn mac_op_cases(scan: &mut Scan) {
    let data = random_bytes(1000);
    let key = random_bytes(32);
    let round_keys = aes_round_keys(&key);
    let long_nonce: [u8; 24] = rand::random();
    let nonce: [u8; 12] = *long_nonce.first_chunk().unwrap();
    let gcm = aead_secrets("GCM", &key, &long_nonce);
    let aes_secrets = [("key", &key[..]), ("round keys", &round_keys[..])];

    let cmac_key = Box::new(cmac::Key::new(cmac::AES_256, &key).unwrap());
    scan.check("AES-CMAC sign", &aes_secrets, || {
        black_box(&cmac::sign(&cmac_key, &data));
    });
    for alg in [
        cmac::SM4,
        cmac::ARIA_256,
        cmac::SEED,
        cmac::CAMELLIA_256,
        cmac::TWOFISH_256,
        cmac::KUZNYECHIK,
        cmac::MAGMA,
    ] {
        let key = &key[..alg.key_len()];
        let cmac_key = Box::new(cmac::Key::new(alg, key).unwrap());
        let mut context = cmac::Context::with_key(&cmac_key);
        scan.check(&format!("{alg:?}-CMAC sign"), &[("key", key)], || {
            black_box(&cmac::sign(&cmac_key, &data));
        });
        scan.check(&format!("{alg:?}-CMAC update"), &[("key", key)], || {
            black_box(&context.update(&data));
        });
        let context = Box::new(context);
        scan.check(&format!("{alg:?}-CMAC verify"), &[("key", key)], || {
            black_box(&context.verify(&data[..16]));
        });
    }
    let gmac_key = Box::new(gmac::Key::new(gmac::AES_256, &key).unwrap());
    let gmac_secrets: Vec<(&str, &[u8])> = gcm.iter().map(|s| ("derived", &s[..])).collect();
    scan.check("AES-GMAC sign", &gmac_secrets, || {
        black_box(&gmac::sign(
            &gmac_key,
            aead::Nonce::assume_unique_for_key(nonce),
            &data,
        ));
    });
    scan.check(
        "Camellia key wrap",
        &[("key", &key[..]), ("wrapped", &data[..32])],
        || {
            use key_wrap::KeyWrap;
            let mut out = [0; 40];
            crate::with_scrubbed_stack(|| {
                let kek = key_wrap::KeyEncryptionKey::new(&key_wrap::CAMELLIA_256, &key).unwrap();
                black_box(&kek.wrap(&data[..32], &mut out));
            });
        },
    );
    scan.check(
        "AES key wrap",
        &[aes_secrets[0], aes_secrets[1], ("wrapped", &data[..32])],
        // `wrap` takes the key by value, so the caller holds a moved-from
        // copy only it can wipe: here `with_scrubbed_stack`, as SECURITY.md says.
        || {
            use key_wrap::KeyWrap;
            let mut out = [0; 40];
            crate::with_scrubbed_stack(|| {
                let kek = key_wrap::KeyEncryptionKey::new(&key_wrap::AES_256, &key).unwrap();
                black_box(&kek.wrap(&data[..32], &mut out));
            });
        },
    );

    let secrets = [("key", &key[..])];
    let hmac_state = hmac_sha256_state(&key);
    let hmac_secrets: Vec<(&str, &[u8])> =
        hmac_state.iter().map(|s| ("HMAC state", &s[..])).collect();
    let hmac_key = Box::new(hmac::Key::new(hmac::HMAC_SHA256, &key));
    scan.check("HMAC sign", &hmac_secrets, || {
        black_box(&hmac::sign(&hmac_key, &data));
    });
    let kmac_key = Box::new(kmac::Key::new(&kmac::KMAC256, &key, b""));
    scan.check("KMAC sign", &secrets, || {
        black_box(&kmac::sign(&kmac_key, &data, &mut [0; 32]));
    });
    let blake2_key = Box::new(blake2::Key::new(&blake2::BLAKE2S, &key, 32).unwrap());
    scan.check("BLAKE2 sign", &secrets, || {
        black_box(&blake2::sign(&blake2_key, &data));
    });
    let prk = Box::new(hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &key));
    let mut okm = [0; 32];
    let memory = scan.left_behind(|| {
        prk.expand(&[b"info"], hkdf::HKDF_SHA256)
            .unwrap()
            .fill(&mut okm)
            .unwrap();
    });
    scan.report("HKDF expand", &memory, &[secrets[0], ("output", &okm[..])]);

    let mut fresh = [0; 64];
    let memory = scan.left_behind(|| crate::rand::fill(&mut fresh).unwrap());
    scan.report("rand fill", &memory, &[("output", &fresh[..])]);
}

pub(super) fn hpke_cases(scan: &mut Scan) {
    let suite = hpke::Suite::new(
        hpke::Kem::DhKemP256,
        hpke::Kdf::HkdfSha256,
        hpke::Aead::Aes128Gcm,
    );
    let (public, private) = suite.generate_key_pair().unwrap();
    let (enc, _) = suite.setup_sender(public.as_ref(), b"", None).unwrap();
    let private = private.as_ref().to_vec();
    scan.check("HPKE setup_recipient", &[("key", &private[..])], || {
        black_box(&suite.setup_recipient(enc.as_ref(), &private, b"", None));
    });

    let (_, mut sender) = suite.setup_sender(public.as_ref(), b"", None).unwrap();
    let plaintext = random_bytes(1000);
    let mut data = plaintext.clone();
    scan.check("HPKE seal", &[("plaintext", &plaintext[..])], || {
        black_box(&sender.seal_in_place_separate_tag(b"", &mut data));
    });
    let mut exported = [0; 32];
    let memory = scan.left_behind(|| sender.export(b"context", &mut exported).unwrap());
    scan.report("HPKE export", &memory, &[("output", &exported[..])]);
}

/// What `with_scrubbed_stack` is for: the dump holds no copy of a key the
/// caller moved to the heap.
pub(super) fn scrubbed_load_case(scan: &mut Scan) {
    let stored = kem::DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
    let stored = stored.key_bytes().unwrap().as_ref().to_vec();
    scan.check(
        "with_scrubbed_stack load",
        &[("dk_PKE", &stored[..384 * 3])],
        || {
            let key = crate::with_scrubbed_stack(|| {
                kem::DecapsulationKey::new(&kem::ML_KEM_768, &stored).map(Box::new)
            });
            black_box(&key.unwrap());
        },
    );
}

/// [`crate::zeroize::scrub_stack`] around the caller's own code: neither the
/// copy in its frame nor the one a vector copy leaves in registers survives.
pub(super) fn scrub_stack_case(scan: &mut Scan) {
    let key = random_bytes(64);
    scan.check("zeroize::scrub_stack", &[("key", &key[..])], || {
        crate::zeroize::scrub_stack::<{ 4 << 10 }, _>(|| holds_a_copy(&key));
    });
}

#[inline(never)]
fn holds_a_copy(key: &[u8]) {
    let mut frame = [0u8; 1024];
    frame[512..512 + key.len()].copy_from_slice(key);
    black_box(&mut frame);
}
