//! Key agreement, signatures, RSA, KEMs and HPKE.

use crate::{Buffer, debug, encoded, junk_digest, opaque_len, opaque_slice};
use core::hint::black_box;
use glomar::agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey};
use glomar::digest::{self};
use glomar::encoding::{
    AsBigEndian, AsDer, Curve448SeedBin, Curve25519SeedBin, EcPrivateKeyBin,
    EcPrivateKeyRfc5915Der, EcPublicKeyCompressedBin, EcPublicKeyUncompressedBin, Pkcs8V1Der,
    Pkcs8V2Der, PublicKeyX509Der,
};
use glomar::rand::{SecureRandom, SystemRandom};
use glomar::signature::{
    self, DsaKeyPair, DsaParameters, DsaPublicKey, DsaSignatureFormat, EcdsaKeyPair, Ed448KeyPair,
    Ed25519ExpandedKeyPair, Ed25519KeyPair, KeyPair, ParsedPublicKey, Red25519KeyPair, RsaKeyPair,
    RsaPssSaltLength,
};
use glomar::{dhe, elgamal, rsa, sm2};

pub(super) fn exercise_agreement() {
    let rng = SystemRandom::new();
    for algorithm in [
        &agreement::X25519,
        &agreement::X448,
        &agreement::ECDH_P256,
        &agreement::ECDH_P384,
        &agreement::ECDH_P521,
        &agreement::ECDH_P256K1,
        &agreement::ECDH_BRAINPOOLP256R1,
        &agreement::ECDH_BRAINPOOLP384R1,
        &agreement::ECDH_BRAINPOOLP512R1,
        &agreement::ECDH_SM2,
        &agreement::ECDH_GC256A,
        &agreement::ECDH_GC256B,
        &agreement::ECDH_GC256C,
        &agreement::ECDH_GC256D,
        &agreement::ECDH_GC512A,
        &agreement::ECDH_GC512B,
        &agreement::ECDH_GC512C,
    ] {
        debug(algorithm);
        let _ = black_box(algorithm.public_key_len());
        let Ok(key) = EphemeralPrivateKey::generate(black_box(algorithm), &rng) else {
            return;
        };
        debug(&key);
        if let Ok(public) = key.compute_public_key() {
            debug(&public);
            let _ = black_box((public.algorithm(), public.as_ref().len()));
        }
        let _ = black_box(key.algorithm());

        // Any length and contents: malformed peers must fail, not panic.
        let peer_bytes = black_box([0x5au8; 140]);
        let peer_len = black_box(65);
        let peer =
            UnparsedPublicKey::new(algorithm, peer_bytes.get(..peer_len).unwrap_or_default());
        debug(&peer);
        let _ = black_box((peer.algorithm(), peer.bytes().len(), peer.as_ref().len()));
        let _ = black_box(agreement::agree_ephemeral(key, &peer, |secret| {
            black_box(secret.first().copied())
        }));
        reusable_agreement(algorithm, &peer_bytes);
    }
}

fn reusable_agreement(algorithm: &'static agreement::Algorithm, junk: &[u8; 140]) {
    let opaque = |len| {
        black_box(&junk[..])
            .get(..black_box(len))
            .unwrap_or_default()
    };
    let _ = black_box(PrivateKey::from_private_key(algorithm, opaque(32)).is_ok());
    let _ = black_box(PrivateKey::from_private_key_der(algorithm, opaque(121)).is_ok());
    let Ok(key) = PrivateKey::generate(black_box(algorithm)) else {
        return;
    };
    let _ = black_box(key.algorithm());
    debug(&key);
    encoded::<EcPrivateKeyRfc5915Der<'_>>(key.as_der());
    encoded::<Pkcs8V1Der<'_>>(key.as_der());
    encoded::<EcPrivateKeyBin<'_>>(key.as_be_bytes());
    encoded::<Curve25519SeedBin<'_>>(key.as_be_bytes());
    encoded::<Curve448SeedBin<'_>>(key.as_be_bytes());
    let Ok(public) = key.compute_public_key() else {
        return;
    };
    encoded::<PublicKeyX509Der<'_>>(public.as_der());
    encoded::<EcPublicKeyCompressedBin<'_>>(public.as_be_bytes());
    encoded::<EcPublicKeyUncompressedBin<'_>>(public.as_be_bytes());
    // Every point form and SPKI, and junk of any length, through the parser.
    let peer = UnparsedPublicKey::new(algorithm, opaque(33));
    if let Ok(parsed) = agreement::ParsedPublicKey::try_from(&peer) {
        debug(&parsed);
        let _ = black_box((parsed.format(), parsed.alg(), parsed.as_ref().len()));
        let _ = black_box(agreement::agree(&key, parsed, (), |s| Ok(s.len())));
    }
    let _ = black_box(agreement::agree_point(&key, peer, <[u8]>::len));
    let _ = black_box(agreement::agree(&key, peer, (), |s| Ok(s.len())));
}

pub(super) fn exercise_signature() {
    let rng = SystemRandom::new();
    let junk = [0x5au8; 300];
    eddsa::<Ed25519KeyPair>(&signature::ED25519);
    eddsa::<Ed448KeyPair>(&signature::ED448);
    eddsa_seeds();
    red25519();
    ed25519_expanded();
    elligator2();

    for alg in [
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
        &signature::ECDSA_P256K1_SHA256_FIXED_SIGNING,
        &signature::ECDSA_P256K1_SHA256_ASN1_SIGNING,
        &signature::ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING,
        &signature::ECDSA_BRAINPOOLP384R1_SHA384_FIXED_SIGNING,
        &signature::ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING,
        &signature::SM2_SM3_ASN1_SIGNING,
        &signature::SM2_SM3_FIXED_SIGNING,
    ] {
        let alg = black_box(alg);
        let _ = black_box(*alg == signature::ECDSA_P256_SHA256_ASN1_SIGNING);
        let _ = black_box(EcdsaKeyPair::from_pkcs8(alg, opaque_slice(&junk), &rng).is_ok());
        let _ = black_box(EcdsaKeyPair::from_private_key(alg, opaque_slice(&junk)).is_ok());
        let _ = black_box(
            EcdsaKeyPair::from_private_key_and_public_key(
                alg,
                opaque_slice(&junk),
                opaque_slice(&junk),
                &rng,
            )
            .is_ok(),
        );
        let Ok(doc) = EcdsaKeyPair::generate_pkcs8(alg, &rng) else {
            return;
        };
        let Ok(key_pair) = EcdsaKeyPair::from_pkcs8(alg, black_box(doc.as_ref()), &rng) else {
            return;
        };
        let Ok(sig) = key_pair.sign(&rng, opaque_slice(&junk)) else {
            return;
        };
        debug(&sig);
        debug(&key_pair);
        let _ = black_box(key_pair.sign_digest(&junk_digest(&junk)).is_ok());
        let _ = black_box(key_pair.algorithm());
        let _ = black_box(EcdsaKeyPair::from_private_key_der(alg, opaque_slice(&junk)).is_ok());
        let _ = black_box(EcdsaKeyPair::generate(alg).is_ok());
        let _ = black_box(key_pair.to_pkcs8v1().map(|doc| doc.as_ref().len()));
        let private = key_pair.private_key();
        debug(&private);
        let rfc5915: Result<EcPrivateKeyRfc5915Der<'_>, _> = private.as_der();
        if let Ok(der) = rfc5915 {
            let _ =
                black_box(EcdsaKeyPair::from_private_key_der(alg, black_box(der.as_ref())).is_ok());
        }
        encoded::<EcPrivateKeyBin<'_>>(private.as_be_bytes());
        let public = key_pair.public_key();
        debug(public);
        let _ = black_box(public == key_pair.public_key());
        encoded::<EcPublicKeyCompressedBin<'_>>(public.as_be_bytes());
        encoded::<EcPublicKeyUncompressedBin<'_>>(public.as_be_bytes());
        if let Ok(spki) = public.as_der() {
            parsed(&**alg, spki.as_ref(), &junk);
        }
        let peer = signature::UnparsedPublicKey::new(&**alg, key_pair.public_key().as_ref());
        debug(&peer);
        let _ = black_box((peer.algorithm(), peer.as_ref().len()));
        let _ = black_box(peer.verify(opaque_slice(&junk), black_box(sig.as_ref())));
        let bad = signature::UnparsedPublicKey::new(&**alg, opaque_slice(&junk));
        let _ = black_box(bad.verify(opaque_slice(&junk), opaque_slice(&junk)));
        let _ = black_box(bad.parse().is_ok());
    }
    for alg in [
        &signature::ECDSA_P256_SHA384_ASN1,
        &signature::ECDSA_P384_SHA256_ASN1,
    ] {
        let _ = black_box(*black_box(alg) == signature::ECDSA_P256_SHA256_ASN1);
        let bad = signature::UnparsedPublicKey::new(black_box(alg), opaque_slice(&junk));
        let _ = black_box(bad.verify(opaque_slice(&junk), opaque_slice(&junk)));
    }
}

pub(super) fn exercise_rsa() {
    let rng = SystemRandom::new();
    let junk = [0x5au8; 300];
    for alg in [
        &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
        &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
        &signature::RSA_PKCS1_2048_8192_SHA256,
        &signature::RSA_PKCS1_2048_8192_SHA384,
        &signature::RSA_PKCS1_2048_8192_SHA512,
        &signature::RSA_PKCS1_3072_8192_SHA384,
        &signature::RSA_PKCS1_1024_8192_SHA1_RAW_DIGEST_FOR_LEGACY_USE_ONLY,
        &signature::RSA_PKCS1_2048_8192_SHA256_RAW_DIGEST,
        &signature::RSA_PKCS1_2048_8192_SHA384_RAW_DIGEST,
        &signature::RSA_PKCS1_2048_8192_SHA512_RAW_DIGEST,
        &signature::RSA_PSS_2048_8192_SHA256,
        &signature::RSA_PSS_2048_8192_SHA384,
        &signature::RSA_PSS_2048_8192_SHA512,
        &const { signature::RSA_PSS_2048_8192_SHA256.with_pss_salt_length(RsaPssSaltLength::Max) },
        &const { signature::RSA_PSS_2048_8192_SHA384.with_pss_salt_length(RsaPssSaltLength::Custom(0)) },
    ] {
        let alg = black_box(alg);
        let _ = black_box(*alg == signature::RSA_PSS_2048_8192_SHA256);
        parsed(alg, opaque_slice(&junk), &junk);
        let bad = signature::UnparsedPublicKey::new(alg, opaque_slice(&junk));
        let _ = black_box(bad.verify(opaque_slice(&junk), opaque_slice(&junk)));
        let components = signature::RsaPublicKeyComponents {
            n: opaque_slice(&junk),
            e: opaque_slice(&junk),
        };
        let _ = black_box(components.verify(alg, opaque_slice(&junk), opaque_slice(&junk)));
        if let Ok(parsed) = components.to_parsed_public_key(alg) {
            let _ = black_box(parsed.verify_sig(opaque_slice(&junk), opaque_slice(&junk)));
        }
        let _ = black_box((alg.min_modulus_len(), alg.max_modulus_len()));
    }
    let _ = black_box(signature::RsaParameters::public_modulus_len(opaque_slice(&junk)).is_ok());
    // At runtime too: the `const` blocks above leave no call for panic-coverage.
    let salt = black_box(RsaPssSaltLength::Custom(black_box(32)));
    black_box(black_box(signature::RSA_PSS_2048_8192_SHA256).with_pss_salt_length(salt));
    black_box(black_box(signature::RSA_PSS_SHA256).with_pss_salt_length(salt));
    if let Ok(key) = rsa::PublicKey::from_der(opaque_slice(&junk)) {
        rsa_public_key(&key);
    }
    let _ = black_box(RsaKeyPair::from_der(opaque_slice(&junk)).is_ok());
    let components = rsa::KeyPairComponents {
        public_key: signature::RsaPublicKeyComponents {
            n: opaque_slice(&junk),
            e: opaque_len(&junk, 3),
        },
        d: opaque_slice(&junk),
        p: opaque_len(&junk, 128),
        q: opaque_len(&junk, 128),
        dP: opaque_len(&junk, 128),
        dQ: opaque_len(&junk, 128),
        qInv: opaque_len(&junk, 128),
    };
    debug(&components);
    let rejected = RsaKeyPair::from_components(&components).map(|_| ());
    let _ = black_box(rejected.map_err(|e| e.description_()));
    let primes = RsaKeyPair::from_primes(opaque_len(&junk, 128), opaque_len(&junk, 128));
    let _ = black_box(primes.map(|_| ()).map_err(|e| e.description_()));
    let Ok(key_pair) = RsaKeyPair::from_pkcs8(opaque_slice(&junk)) else {
        return;
    };
    let decrypting = rsa::PrivateDecryptingKey::from_key_pair(black_box(key_pair.clone()));
    let _ = black_box(decrypting.key_size_bits());
    let mut sig = [0u8; 512];
    for encoding in [
        &signature::RSA_PKCS1_SHA256,
        &signature::RSA_PKCS1_SHA384,
        &signature::RSA_PKCS1_SHA512,
        &signature::RSA_PSS_SHA256,
        &signature::RSA_PSS_SHA384,
        &signature::RSA_PSS_SHA512,
        &const { signature::RSA_PSS_SHA256.with_pss_salt_length(RsaPssSaltLength::Max) },
        &const { signature::RSA_PSS_SHA512.with_pss_salt_length(RsaPssSaltLength::Custom(300)) },
    ] {
        let len = black_box(key_pair.public_modulus_len()).min(sig.len());
        let out = sig.get_mut(..len).unwrap_or_default();
        let _ = black_box(key_pair.sign(black_box(encoding), &rng, opaque_slice(&junk), out));
        let digest = digest::digest(&digest::SHA256, opaque_slice(&junk));
        let _ = black_box(key_pair.sign_digest(black_box(encoding), &digest, out));
    }
    let _ = black_box(key_pair.public().modulus_len());
    rsa_public_key(key_pair.public());
    rsa_key_pair(&key_pair);
    if let Ok(generated) = RsaKeyPair::generate(black_box(rsa::KeySize::Rsa2048)) {
        rsa_key_pair(&generated);
    }
}

fn rsa_key_pair(key_pair: &RsaKeyPair) {
    debug(key_pair);
    encoded::<Pkcs8V1Der<'_>>(key_pair.as_der());
    let _ = black_box(KeyPair::public_key(key_pair).as_ref().len());
}

fn rsa_public_key(key: &rsa::PublicKey) {
    debug(key);
    let _ = black_box(key.as_ref().len());
    black_box(rsa::PublicKeyComponents::<Buffer>::from(key));
    for value in [key.modulus(), key.exponent()] {
        let _ = black_box((value.first_byte(), value.big_endian_without_leading_zero()));
    }
    let components = rsa::PublicKeyComponents {
        n: key.modulus().big_endian_without_leading_zero(),
        e: key.exponent().big_endian_without_leading_zero(),
    };
    debug(&components);
    let _ = black_box(components.as_der().map(|d| d.as_ref().len()));
    let encrypting: Result<rsa::PublicEncryptingKey, _> = components.try_into();
    if let Ok(k) = encrypting {
        public_encrypting_key(&k);
    }
}

fn public_encrypting_key(key: &rsa::PublicEncryptingKey) {
    debug(key);
    let _ = black_box((key.key_size_bits(), key.key_size_bytes()));
    encoded::<PublicKeyX509Der<'_>>(key.as_der());
}

pub(super) fn exercise_rsa_encryption() {
    let junk = [0x5au8; 300];
    let mut out = [0u8; 1024];
    let _ = black_box(rsa::PrivateDecryptingKey::from_pkcs8(opaque_slice(&junk)).is_ok());
    if let Ok(public) = rsa::PublicEncryptingKey::from_der(opaque_slice(&junk)) {
        if let Ok(oaep) = rsa::OaepPublicEncryptingKey::new(public.clone()) {
            let alg = black_box(&rsa::OAEP_SHA256_MGF1SHA256);
            let _ = black_box((
                oaep.ciphertext_size(),
                oaep.max_plaintext_size(alg),
                alg.id(),
            ));
            let _ = black_box((oaep.key_size_bits(), oaep.key_size_bytes()));
            let _ = black_box(
                oaep.encrypt(alg, opaque_slice(&junk), &mut out, None)
                    .is_ok(),
            );
        }
        if let Ok(pkcs1) = rsa::Pkcs1PublicEncryptingKey::new(public) {
            let _ = black_box((pkcs1.ciphertext_size(), pkcs1.max_plaintext_size()));
            let _ = black_box((pkcs1.key_size_bits(), pkcs1.key_size_bytes()));
            let _ = black_box(pkcs1.encrypt(opaque_slice(&junk), &mut out).is_ok());
        }
    }
    let size = black_box(rsa::KeySize::Rsa2048);
    let Ok(private) = rsa::PrivateDecryptingKey::generate(size) else {
        return;
    };
    debug(&private);
    let _ = black_box((private.key_size_bits(), private.key_size_bytes()));
    encoded::<Pkcs8V1Der<'_>>(private.as_der());
    public_encrypting_key(&private.public_key());
    let mut ciphertext = [0u8; 256];
    let label = Some(opaque_slice(&junk));
    if let Ok(oaep) = rsa::OaepPrivateDecryptingKey::new(private.clone()) {
        let _ = black_box((oaep.key_size_bits(), oaep.key_size_bytes()));
        let _ = black_box(oaep.min_output_size());
        let alg = black_box(&rsa::OAEP_SHA512_MGF1SHA512);
        let _ = black_box(
            oaep.decrypt(alg, black_box(&ciphertext), &mut out, label)
                .is_ok(),
        );
    }
    if let Ok(pkcs1) = rsa::Pkcs1PrivateDecryptingKey::new(private) {
        ciphertext[255] = black_box(7);
        let _ = black_box(pkcs1.decrypt(black_box(&ciphertext), &mut out).is_ok());
        let session_key = black_box(&mut out)
            .get_mut(..black_box(48))
            .unwrap_or_default();
        let _ = black_box(pkcs1.decrypt_session_key(black_box(&ciphertext), session_key));
        let _ = black_box((pkcs1.key_size_bits(), pkcs1.key_size_bytes()));
        let _ = black_box(pkcs1.min_output_size());
    }
}

/// DSA and ElGamal, the finite-field legacy algorithms.
pub(super) fn exercise_ffc() {
    let junk = [0x5au8; 300];
    let mut out = [0u8; 1024];
    let digest_alg = black_box(&digest::SHA256);
    let component = |len| opaque_len(&junk, len);
    let format = black_box(DsaSignatureFormat::Fixed);
    let _ = black_box(DsaPublicKey::from_der(opaque_slice(&junk)).is_ok());
    let _ = black_box(
        DsaPublicKey::from_components(
            component(256),
            component(32),
            component(256),
            component(256),
        )
        .is_ok(),
    );
    if let Ok(params) = DsaParameters::new(component(256), component(32), component(256)) {
        debug(&params);
        let _ = black_box((params.p_bits(), params.components().map(<[u8]>::len)));
        if let Ok(public) = DsaPublicKey::new(params.clone(), component(256)) {
            debug(&public);
            let _ = black_box((public.parameters().p_bits(), public.y().len()));
            let _ = black_box(public.verify(digest_alg, component(64), format, component(64)));
            let _ = black_box(public.verify_digest(&junk_digest(&junk), format, component(72)));
        }
        let _ =
            black_box(DsaKeyPair::from_private_key(params.clone(), component(32), None).is_ok());
        if let Ok(pair) = DsaKeyPair::generate(params) {
            debug(&pair);
            let _ = black_box((pair.private_key().len(), pair.public_key().y().len()));
            let _ = black_box(pair.sign(digest_alg, component(64), format).is_ok());
            let _ = black_box(
                pair.sign_digest(&junk_digest(&junk), DsaSignatureFormat::Asn1)
                    .is_ok(),
            );
        }
    }

    let _ = black_box(
        elgamal::PrivateKey::from_components(
            component(256),
            component(1),
            component(256),
            component(255),
        )
        .is_ok(),
    );
    let Ok(public) =
        elgamal::PublicKey::from_components(component(256), component(1), component(256))
    else {
        return;
    };
    debug(&public);
    let _ = black_box((public.key_size_bits(), public.max_plaintext_size()));
    let _ = black_box(public.components().map(<[u8]>::len));
    let len = public.key_size_bytes();
    let (mut c1, mut c2) = ([0u8; 1024], [0u8; 1024]);
    let (c1, c2) = (
        c1.get_mut(..len).unwrap_or_default(),
        c2.get_mut(..len).unwrap_or_default(),
    );
    let _ = black_box(public.encrypt(component(32), c1, c2).is_ok());
    let Ok(private) = elgamal::PrivateKey::from_components(
        component(256),
        component(1),
        component(256),
        component(255),
    ) else {
        return;
    };
    debug(&private);
    let _ = black_box(private.public_key().key_size_bits());
    let _ = black_box(private.decrypt(c1, c2, &mut out).map(|m| m.len()));
}

pub(super) fn exercise_sm2() {
    let rng = SystemRandom::new();
    let junk = [0x5au8; 300];
    let _ = black_box(signature::sm2_digest(
        opaque_slice(&junk),
        opaque_slice(&junk),
        &junk,
    ));
    let _ = black_box(sm2::PublicEncryptingKey::from_der(opaque_slice(&junk)).is_ok());
    let _ = black_box(sm2::PrivateDecryptingKey::from_pkcs8(opaque_slice(&junk)).is_ok());
    let _ = black_box(sm2::PrivateDecryptingKey::from_private_key(opaque_slice(&junk)).is_ok());
    let Ok(key) = sm2::PrivateDecryptingKey::generate() else {
        return;
    };
    debug(&key);
    let _ = black_box(key.to_pkcs8v1().map(|doc| doc.as_ref().len()));
    let public = key.public_key();
    debug(public);
    let _ = black_box(public.as_ref().len());
    let _ = black_box(sm2::PublicEncryptingKey::from_sec1(opaque_slice(&junk)).is_ok());
    // Any lengths: short buffers and empty messages must fail.
    let mut ciphertext = [0u8; 300];
    let len = opaque_len(&junk, 100).len();
    let _ = black_box(sm2::ciphertext_len(len));
    let sealed = public
        .encrypt(&rng, opaque_slice(&junk), black_box(&mut ciphertext[..]))
        .map(|c| c.len());
    let _ = black_box(sealed);
    let mut plaintext = [0u8; 300];
    let opened = key.decrypt(opaque_slice(&ciphertext), black_box(&mut plaintext[..]));
    let _ = black_box(opened.map(|p| p.len()));
}

pub(super) fn exercise_dhe() {
    let junk = [0x5au8; 300];
    let groups = [
        &dhe::FFDHE2048,
        &dhe::FFDHE3072,
        &dhe::FFDHE4096,
        &dhe::FFDHE6144,
        &dhe::FFDHE8192,
        &dhe::MODP2048,
        &dhe::MODP3072,
        &dhe::MODP4096,
        &dhe::MODP6144,
        &dhe::MODP8192,
    ];
    for group in groups {
        let group = black_box(group);
        debug(group);
        let _ = black_box((group.prime().len(), group.generator()));
        let _ = black_box((group.len(), group.is_empty()));
        let _ = black_box(group == black_box(&dhe::FFDHE2048));
        let imported = dhe::PrivateKey::from_private_key(group, opaque_len(&junk, 40)).ok();
        let generated = dhe::PrivateKey::generate(group, &SystemRandom::new()).ok();
        for key in [imported, generated].into_iter().flatten() {
            debug(&key);
            let _ = black_box(key.group());
            if let Ok(public) = key.compute_public_key() {
                debug(&public);
                let _ = black_box((public.group(), public.as_ref().len()));
            }
            let _ = black_box(key.agree(opaque_slice(&junk), <[u8]>::len));
        }
    }
}

pub(super) fn exercise_modular() {
    // Odd, so a modulus parses.
    let junk = [0x5bu8; 300];
    let modulus = glomar::hazmat::modular::Modulus::new(opaque_len(&junk, 40));
    let _ = black_box(glomar::hazmat::modular::Modulus::new(opaque_slice(&junk)).is_ok());
    let Ok(modulus) = modulus else { return };
    debug(&modulus);
    let _ = black_box((modulus.bits(), modulus.byte_len()));
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(40))
        .unwrap_or_default();
    let (a, b) = (opaque_len(&junk, 39), opaque_slice(&junk));
    let _ = black_box(modulus.pow(a, b, out).is_ok());
    let _ = black_box(modulus.mul(a, b, out).is_ok());
    let _ = black_box(modulus.sub(b, a, out).is_ok());
}

/// The API shared by the `EdDSA` key pairs.
trait EdKeyPair: KeyPair {
    fn generate_pkcs8(rng: &dyn SecureRandom) -> Option<glomar::pkcs8::Document>;
    fn generate_pkcs8v1(rng: &dyn SecureRandom) -> Option<glomar::pkcs8::Document>;
    fn to_pkcs8(&self) -> Option<glomar::pkcs8::Document>;
    fn from_pkcs8(pkcs8: &[u8]) -> Option<Self>;
    fn from_pkcs8_maybe_unchecked(pkcs8: &[u8]) -> Option<Self>;
    fn from_seed_unchecked(seed: &[u8]) -> Option<Self>;
    fn from_seed_and_public_key(seed: &[u8], public_key: &[u8]) -> Option<Self>;
    fn sign(&self, msg: &[u8]) -> signature::Signature;
    fn try_sign(&self, msg: &[u8]) -> Option<signature::Signature>;
}

macro_rules! ed_key_pair {
    ($($t:ty),+) => {$(
        impl EdKeyPair for $t {
            fn generate_pkcs8(rng: &dyn SecureRandom) -> Option<glomar::pkcs8::Document> {
                Self::generate_pkcs8(rng).ok()
            }
            fn generate_pkcs8v1(rng: &dyn SecureRandom) -> Option<glomar::pkcs8::Document> {
                Self::generate_pkcs8v1(rng).ok()
            }
            fn to_pkcs8(&self) -> Option<glomar::pkcs8::Document> {
                Self::to_pkcs8(self).ok()
            }
            fn from_pkcs8(pkcs8: &[u8]) -> Option<Self> {
                Self::from_pkcs8(pkcs8).ok()
            }
            fn from_pkcs8_maybe_unchecked(pkcs8: &[u8]) -> Option<Self> {
                Self::from_pkcs8_maybe_unchecked(pkcs8).ok()
            }
            fn from_seed_unchecked(seed: &[u8]) -> Option<Self> {
                Self::from_seed_unchecked(seed).ok()
            }
            fn from_seed_and_public_key(seed: &[u8], public_key: &[u8]) -> Option<Self> {
                Self::from_seed_and_public_key(seed, public_key).ok()
            }
            fn sign(&self, msg: &[u8]) -> signature::Signature {
                Self::sign(self, msg)
            }
            fn try_sign(&self, msg: &[u8]) -> Option<signature::Signature> {
                Self::try_sign(self, msg).ok()
            }
        }
    )+};
}
ed_key_pair!(Ed25519KeyPair, Ed448KeyPair);

fn eddsa<K: EdKeyPair<PublicKey = signature::PublicKey>>(
    algorithm: &'static signature::EdDSAParameters,
) {
    let rng = SystemRandom::new();
    let Some(doc) = K::generate_pkcs8(&rng) else {
        return;
    };
    let junk = [0x5au8; 300];
    // Arbitrary PKCS#8 bytes and lengths must be rejected, not panic.
    let _ = black_box(K::from_pkcs8(opaque_slice(&junk)).is_some());
    let _ = black_box(K::from_pkcs8_maybe_unchecked(opaque_slice(&junk)).is_some());
    let _ = black_box(K::from_seed_unchecked(opaque_slice(&junk)).is_some());
    let _ =
        black_box(K::from_seed_and_public_key(opaque_slice(&junk), opaque_slice(&junk)).is_some());
    let Some(key_pair) = K::from_pkcs8(black_box(doc.as_ref())) else {
        return;
    };
    let sig = key_pair.sign(opaque_slice(&junk));
    debug(&key_pair);
    debug(key_pair.public_key());
    let _ = black_box(key_pair.try_sign(opaque_slice(&junk)).is_some());
    let _ = black_box(key_pair.to_pkcs8().map(|doc| doc.as_ref().len()));
    let _ = black_box(K::generate_pkcs8v1(&rng).is_some());
    if let Ok(spki) = key_pair.public_key().as_der() {
        parsed(algorithm, spki.as_ref(), &junk);
    }
    let peer = signature::UnparsedPublicKey::new(algorithm, key_pair.public_key().as_ref());
    let _ = black_box(peer.verify(opaque_slice(&junk), black_box(sig.as_ref())));
    // Malformed keys and signatures of any length.
    let bad = signature::UnparsedPublicKey::new(algorithm, opaque_slice(&junk));
    let _ = black_box(bad.verify(opaque_slice(&junk), opaque_slice(&junk)));
}

fn red25519() {
    let junk = [0x5au8; 300];
    let alpha = black_box(&[0x5a; 64]);
    for key_pair in [
        Red25519KeyPair::generate().ok(),
        Red25519KeyPair::from_private_key(opaque_len(&junk, 32)).ok(),
        Red25519KeyPair::from_ed25519_seed(opaque_len(&junk, 32)).ok(),
    ]
    .into_iter()
    .flatten()
    {
        debug(&key_pair);
        if let Ok(bytes) = key_pair.private_key_bytes() {
            let _ = black_box(bytes.as_ref().len());
        }
        let _ = black_box(key_pair.sign(opaque_slice(&junk)).as_ref().len());
        if let Ok(blinded) = key_pair.blind(alpha) {
            let _ = black_box(blinded.public_key().as_ref().len());
        }
        let public_key = key_pair.public_key().as_ref();
        if let Ok(blinded) = Red25519KeyPair::blind_public_key(black_box(public_key), alpha) {
            debug(&blinded);
        }
    }
    let _ = black_box(Red25519KeyPair::blind_public_key(opaque_slice(&junk), alpha).is_ok());
}

fn ed25519_expanded() {
    let junk = [0x5au8; 300];
    let param = black_box(&[0x5a; 32]);
    for key_pair in [
        Ed25519ExpandedKeyPair::generate().ok(),
        Ed25519ExpandedKeyPair::from_expanded_secret(opaque_len(&junk, 64)).ok(),
    ]
    .into_iter()
    .flatten()
    {
        debug(&key_pair);
        encoded(key_pair.expanded_secret_bytes());
        let blinded = key_pair.blind(param);
        let _ = black_box(blinded.sign(opaque_slice(&junk)).as_ref().len());
        let public_key = key_pair.public_key().as_ref();
        if let Ok(blinded) = Ed25519ExpandedKeyPair::blind_public_key(black_box(public_key), param)
        {
            debug(&blinded);
        }
    }
    let _ = black_box(Ed25519ExpandedKeyPair::blind_public_key(opaque_slice(&junk), param).is_ok());
}

fn elligator2() {
    if let Ok(key_pair) = glomar::hazmat::elligator2::KeyPair::generate() {
        debug(&key_pair);
        let _ = black_box(key_pair.representative);
    }
    let representative = black_box(&[0x5a; glomar::hazmat::elligator2::LEN]);
    let public_key = glomar::hazmat::elligator2::map(representative);
    let _ = black_box(glomar::hazmat::elligator2::inverse(black_box(&public_key)).is_ok());
}

/// What the `EdDSA` key pairs don't share: seeds, and their own constructors.
fn eddsa_seeds() {
    if let Ok(key_pair) = Ed25519KeyPair::generate() {
        let _ = black_box(key_pair.to_pkcs8v1().map(|doc| doc.as_ref().len()));
        encoded::<Pkcs8V1Der<'_>>(key_pair.as_der());
        encoded::<Pkcs8V2Der<'_>>(key_pair.as_der());
        if let Ok(seed) = key_pair.seed() {
            debug(&seed);
            encoded::<Curve25519SeedBin<'_>>(seed.as_be_bytes());
        }
    }
    if let Ok(key_pair) = Ed448KeyPair::generate() {
        let _ = black_box(key_pair.to_pkcs8v1().map(|doc| doc.as_ref().len()));
        encoded::<Pkcs8V1Der<'_>>(key_pair.as_der());
        encoded::<Pkcs8V2Der<'_>>(key_pair.as_der());
        encoded(key_pair.seed_bytes());
    }
}

/// [`ParsedPublicKey`] from `key` and from junk, and their encodings.
fn parsed(algorithm: &'static dyn signature::VerificationAlgorithm, key: &[u8], junk: &[u8; 300]) {
    for bytes in [black_box(key), opaque_slice(junk)] {
        if let Ok(parsed) = ParsedPublicKey::new(algorithm, bytes) {
            debug(&parsed);
            let _ = black_box((parsed.algorithm(), parsed.as_ref().len()));
            let _ = black_box(parsed.verify_sig(opaque_slice(junk), opaque_slice(junk)));
            let _ = black_box(parsed.verify_digest_sig(&junk_digest(junk), opaque_slice(junk)));
            let _ = black_box(parsed.as_der().map(|der| der.as_ref().len()));
        }
    }
    let unparsed = signature::UnparsedPublicKey::new(algorithm, black_box(key));
    let _ = black_box(unparsed.verify_digest(&junk_digest(junk), opaque_slice(junk)));
}

pub(super) fn exercise_kem() {
    use glomar::kem::{
        Ciphertext, DecapsulationKey, EFRODOKEM_976_AES, EncapsulationKey, FRODOKEM_640_AES,
        FRODOKEM_1344_SHAKE, HQC_1, HQC_3, HQC_5, ML_KEM_512, ML_KEM_768, ML_KEM_1024, NTRULPR_653,
        NTRULPR_761, NTRULPR_857, NTRULPR_953, NTRULPR_1013, NTRULPR_1277, SNTRUP_653, SNTRUP_761,
        SNTRUP_857, SNTRUP_953, SNTRUP_1013, SNTRUP_1277, X_WING,
    };
    let junk = [0x5au8; 3200];
    for alg in [
        &ML_KEM_512,
        &ML_KEM_768,
        &ML_KEM_1024,
        &X_WING,
        &SNTRUP_653,
        &SNTRUP_761,
        &SNTRUP_857,
        &SNTRUP_953,
        &SNTRUP_1013,
        &SNTRUP_1277,
        &NTRULPR_653,
        &NTRULPR_761,
        &NTRULPR_857,
        &NTRULPR_953,
        &NTRULPR_1013,
        &NTRULPR_1277,
        &HQC_1,
        &HQC_3,
        &HQC_5,
        &FRODOKEM_640_AES,
        &FRODOKEM_1344_SHAKE,
        &EFRODOKEM_976_AES,
    ] {
        let alg = black_box(alg);
        black_box(alg.id());
        debug(alg);
        let _ = black_box(EncapsulationKey::new(alg, black_box(&junk[..])).is_ok());
        let _ = black_box(DecapsulationKey::new(alg, black_box(&junk[..])).is_ok());
        let seed = junk.get(..alg.seed_len()).unwrap_or_default();
        let _ = black_box(DecapsulationKey::from_seed(alg, black_box(seed)).is_ok());
        let Ok(dk) = DecapsulationKey::generate(alg) else {
            return;
        };
        black_box(dk.algorithm());
        debug(&dk);
        encoded(dk.key_bytes());
        encoded(dk.seed_bytes());
        let Ok(ek) = dk.encapsulation_key() else {
            return;
        };
        black_box(ek.algorithm());
        debug(&ek);
        encoded(ek.key_bytes());
        if let Ok((ct, secret)) = ek.encapsulate() {
            black_box(secret.as_ref());
            debug(&secret);
            debug(&ct);
            let ct = Ciphertext::from(black_box(ct.as_ref()));
            let _ = black_box(dk.decapsulate(ct).map(|s| s.as_ref().len()));
        }
        let junk_ct = Ciphertext::from(black_box(&junk[..]));
        let _ = black_box(dk.decapsulate(junk_ct).is_ok());
    }
}

pub(super) fn exercise_hpke() {
    use glomar::hpke::{Aead, Kdf, Kem, Psk, Suite};
    let junk = [0x5au8; 1700];
    let mut buf = [0u8; 64];
    let psk = Psk::new(black_box(&junk[..32]), black_box(&junk[..4])).ok();
    if let Some(psk) = &psk {
        debug(psk);
    }
    for kem in Kem::ALL {
        for kdf in Kdf::ALL {
            for aead in Aead::ALL {
                let suite = black_box(Suite::new(kem, kdf, aead));
                black_box((suite.kem(), suite.kdf(), suite.aead()));
                black_box(Kem::from_id(black_box(kem.id())));
                black_box(Kdf::from_id(black_box(kdf.id())));
                black_box(Aead::from_id(black_box(aead.id())));
                let _ = black_box(suite.setup_recipient(&junk, &junk, &junk, psk).is_ok());
                let Ok((public_key, private_key)) = suite.generate_key_pair() else {
                    return;
                };
                debug(&public_key);
                debug(&private_key);
                let Ok((enc, mut sender)) = suite.setup_sender(public_key.as_ref(), &junk, psk)
                else {
                    return;
                };
                debug(&enc);
                debug(&sender);
                let _ = black_box(sender.export(black_box(&junk), black_box(&mut buf)));
                let _ = black_box(sender.seal_in_place_separate_tag(&junk, black_box(&mut buf)));
                let mut buffer = Buffer {
                    bytes: [0x5a; 400],
                    len: black_box(37),
                };
                let _ = black_box(sender.seal_in_place_append_tag(&junk, &mut buffer));
                if let Ok(mut recipient) =
                    suite.setup_recipient(enc.as_ref(), private_key.as_ref(), &junk, psk)
                {
                    debug(&recipient);
                    let _ = black_box(recipient.export(&junk, black_box(&mut buf)));
                    let _ = black_box(recipient.open_in_place(&junk, black_box(&mut buf)).is_ok());
                }
            }
        }
    }
}

pub(super) fn exercise_pqdsa() {
    use glomar::encoding::{AsRawBytes, PqdsaPrivateKeyRaw, PqdsaSeedRaw};
    use glomar::signature::PqdsaKeyPair;
    let junk = [0x5au8; 5000];
    let mut sig = [0u8; 7856];
    // Every set runs the same code: signing those that fit in `sig` covers it.
    for (alg, verification) in [
        (&signature::ML_DSA_44_SIGNING, &signature::ML_DSA_44),
        (&signature::ML_DSA_65_SIGNING, &signature::ML_DSA_65),
        (&signature::ML_DSA_87_SIGNING, &signature::ML_DSA_87),
        (
            &signature::SLH_DSA_SHA2_128S_SIGNING,
            &signature::SLH_DSA_SHA2_128S,
        ),
        (
            &signature::SLH_DSA_SHA2_128F_SIGNING,
            &signature::SLH_DSA_SHA2_128F,
        ),
        (
            &signature::SLH_DSA_SHA2_192S_SIGNING,
            &signature::SLH_DSA_SHA2_192S,
        ),
        (
            &signature::SLH_DSA_SHA2_192F_SIGNING,
            &signature::SLH_DSA_SHA2_192F,
        ),
        (
            &signature::SLH_DSA_SHA2_256S_SIGNING,
            &signature::SLH_DSA_SHA2_256S,
        ),
        (
            &signature::SLH_DSA_SHA2_256F_SIGNING,
            &signature::SLH_DSA_SHA2_256F,
        ),
        (
            &signature::SLH_DSA_SHAKE_128S_SIGNING,
            &signature::SLH_DSA_SHAKE_128S,
        ),
        (
            &signature::SLH_DSA_SHAKE_128F_SIGNING,
            &signature::SLH_DSA_SHAKE_128F,
        ),
        (
            &signature::SLH_DSA_SHAKE_192S_SIGNING,
            &signature::SLH_DSA_SHAKE_192S,
        ),
        (
            &signature::SLH_DSA_SHAKE_192F_SIGNING,
            &signature::SLH_DSA_SHAKE_192F,
        ),
        (
            &signature::SLH_DSA_SHAKE_256S_SIGNING,
            &signature::SLH_DSA_SHAKE_256S,
        ),
        (
            &signature::SLH_DSA_SHAKE_256F_SIGNING,
            &signature::SLH_DSA_SHAKE_256F,
        ),
    ] {
        let (alg, verification) = (black_box(alg), black_box(verification));
        black_box((alg.signature_len(), alg.public_key_len(), alg.seed_len()));
        let _ = black_box(PqdsaKeyPair::from_pkcs8(alg, black_box(&junk[..])).is_ok());
        let _ = black_box(PqdsaKeyPair::from_raw_private_key(alg, black_box(&junk[..])).is_ok());
        let _ = black_box(PqdsaKeyPair::from_seed(alg, black_box(&junk[..])).is_ok());
        let bad = signature::UnparsedPublicKey::new(verification, black_box(&junk[..]));
        let _ = black_box(bad.verify(black_box(b"msg"), black_box(&junk[..])).is_ok());
        if alg.signature_len() > sig.len() {
            continue;
        }
        let Ok(key_pair) = PqdsaKeyPair::generate(alg) else {
            return;
        };
        black_box(key_pair.algorithm());
        debug(&key_pair);
        if let Ok(doc) = key_pair.to_pkcs8v1() {
            debug(&doc);
            let _ = black_box(doc.as_ref().len());
        }
        let private = key_pair.private_key();
        debug(&private);
        encoded::<Pkcs8V1Der<'_>>(private.as_der());
        encoded::<PqdsaPrivateKeyRaw<'_>>(private.as_raw_bytes());
        encoded::<PqdsaSeedRaw<'_>>(private.as_raw_bytes());
        debug(key_pair.public_key());
        let _ = black_box(key_pair.public_key().as_der().map(|d| d.as_ref().len()));
        let Ok(len) = key_pair.sign(black_box(b"msg"), black_box(&mut sig[..])) else {
            return;
        };
        let peer = signature::UnparsedPublicKey::new(verification, key_pair.public_key().as_ref());
        let _ = black_box(
            peer.verify(b"msg", sig.get(..len).unwrap_or_default())
                .is_ok(),
        );
        pqdsa_context(&key_pair, verification, black_box(&junk[..]), &mut sig);
    }
}

fn pqdsa_context(
    key_pair: &signature::PqdsaKeyPair,
    verification: &signature::PqdsaVerificationAlgorithm,
    ctx: &[u8],
    sig: &mut [u8],
) {
    let Ok(len) = key_pair.sign_with_context(b"msg", ctx, black_box(&mut *sig)) else {
        return;
    };
    let public_key = key_pair.public_key().as_ref();
    let sig = sig.get(..len).unwrap_or_default();
    let _ = black_box(
        verification
            .verify_with_context(public_key, b"msg", ctx, sig)
            .is_ok(),
    );
}

pub(super) fn exercise_fn_dsa() {
    use glomar::encoding::{AsRawBytes, PqdsaPrivateKeyRaw};
    use glomar::signature::FnDsaKeyPair;
    let junk = [0x5au8; 300];
    let mut sig = [0u8; signature::FN_DSA_1024_SIGNING.signature_len()];
    for (alg, verification) in [
        (&signature::FN_DSA_512_SIGNING, &signature::FN_DSA_512),
        (&signature::FN_DSA_1024_SIGNING, &signature::FN_DSA_1024),
    ] {
        let (alg, verification) = (black_box(alg), black_box(verification));
        black_box((alg.signature_len(), alg.public_key_len()));
        black_box((alg.private_key_len(), alg.seed_len()));
        debug(alg);
        debug(verification);
        let _ = black_box(FnDsaKeyPair::from_seed(alg, black_box(&junk[..])).is_ok());
        let _ = black_box(FnDsaKeyPair::from_private_key(alg, black_box(&junk[..])).is_ok());
        let bad = signature::UnparsedPublicKey::new(verification, black_box(&junk[..]));
        let _ = black_box(bad.verify(black_box(b"msg"), black_box(&junk[..])).is_ok());
        let Ok(key_pair) = FnDsaKeyPair::generate(alg) else {
            continue;
        };
        black_box(key_pair.algorithm());
        debug(&key_pair);
        debug(key_pair.public_key());
        let private = key_pair.private_key();
        debug(&private);
        encoded::<PqdsaPrivateKeyRaw<'_>>(private.as_raw_bytes());
        let _ = black_box(
            key_pair
                .sign(black_box(b"msg"), black_box(&mut sig[..]))
                .is_ok(),
        );
        let ctx = black_box(&junk[..32]);
        let Ok(len) = key_pair.sign_with_context(black_box(b"msg"), ctx, black_box(&mut sig[..]))
        else {
            continue;
        };
        let (public_key, sig) = (key_pair.public_key().as_ref(), sig.get(..len));
        let _ = black_box(
            verification
                .verify_with_context(public_key, b"msg", ctx, sig.unwrap_or_default())
                .is_ok(),
        );
    }
}

#[expect(clippy::large_stack_arrays, reason = "uov-Is's public key")]
pub(super) fn exercise_uov() {
    use glomar::encoding::{AsRawBytes, PqdsaSeedRaw};
    use glomar::signature::UovKeyPair;
    let junk = [0x5au8; 300];
    // Every set runs the same code: those whose keys fit `public_key` cover it.
    let mut public_key = [0u8; signature::UOV_IS_SIGNING.public_key_len()];
    let mut sig = [0u8; 300];
    for (alg, verification) in [
        (&signature::UOV_IP_SIGNING, &signature::UOV_IP),
        (&signature::UOV_IS_SIGNING, &signature::UOV_IS),
        (&signature::UOV_III_SIGNING, &signature::UOV_III),
        (&signature::UOV_V_SIGNING, &signature::UOV_V),
    ] {
        let (alg, verification) = (black_box(alg), black_box(verification));
        black_box((alg.signature_len(), alg.public_key_len(), alg.seed_len()));
        debug(alg);
        debug(verification);
        let _ = black_box(UovKeyPair::from_seed(alg, black_box(&junk[..])).is_ok());
        let bad = signature::UnparsedPublicKey::new(verification, black_box(&junk[..]));
        let _ = black_box(bad.verify(black_box(b"msg"), black_box(&junk[..])).is_ok());
        let Ok(key_pair) = UovKeyPair::generate(alg, black_box(&mut public_key[..])) else {
            continue;
        };
        black_box(key_pair.algorithm());
        debug(&key_pair);
        let private = key_pair.private_key();
        debug(&private);
        encoded::<PqdsaSeedRaw<'_>>(private.as_raw_bytes());
        let _ = black_box(key_pair.public_key(black_box(&mut public_key[..])).is_ok());
        let Ok(len) = key_pair.sign(black_box(b"msg"), black_box(&mut sig[..])) else {
            continue;
        };
        let public_key = public_key.get(..alg.public_key_len()).unwrap_or_default();
        let peer = signature::UnparsedPublicKey::new(verification, public_key);
        let _ = black_box(
            peer.verify(b"msg", sig.get(..len).unwrap_or_default())
                .is_ok(),
        );
    }
}
