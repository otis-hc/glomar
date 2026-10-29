//! Key agreement, signatures, RSA, KEMs and HPKE.

use crate::{junk_digest, opaque_len, opaque_slice};
use core::hint::black_box;
use tachyon_crypto::agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey};
use tachyon_crypto::digest::{self};
use tachyon_crypto::encoding::{
    AsBigEndian, AsDer, Curve25519SeedBin, EcPrivateKeyBin, EcPrivateKeyRfc5915Der,
    EcPublicKeyCompressedBin, EcPublicKeyUncompressedBin, Pkcs8V1Der, PublicKeyX509Der,
};
use tachyon_crypto::rand::{SecureRandom, SystemRandom};
use tachyon_crypto::rsa;
use tachyon_crypto::signature::{
    self, EcdsaKeyPair, Ed448KeyPair, Ed25519KeyPair, KeyPair, ParsedPublicKey, RsaKeyPair,
};

pub(super) fn exercise_agreement() {
    let rng = SystemRandom::new();
    for algorithm in [
        &agreement::X25519,
        &agreement::X448,
        &agreement::ECDH_P256,
        &agreement::ECDH_P384,
        &agreement::ECDH_P521,
        &agreement::ECDH_P256K1,
    ] {
        let Ok(key) = EphemeralPrivateKey::generate(black_box(algorithm), &rng) else {
            return;
        };
        let _ = black_box(key.compute_public_key());
        let _ = black_box(key.algorithm());

        // Any length and contents: malformed peers must fail, not panic.
        let peer_bytes = black_box([0x5au8; 140]);
        let peer_len = black_box(65);
        let peer =
            UnparsedPublicKey::new(algorithm, peer_bytes.get(..peer_len).unwrap_or_default());
        let _ = black_box(agreement::agree_ephemeral(key, &peer, |secret| {
            black_box(secret.first().copied())
        }));
        reusable_agreement(algorithm, &peer_bytes);
    }
}

fn reusable_agreement(algorithm: &'static agreement::Algorithm, junk: &[u8; 140]) {
    let opaque = |len| black_box(junk).get(..black_box(len)).unwrap_or_default();
    let _ = black_box(PrivateKey::from_private_key(algorithm, opaque(32)).is_ok());
    let _ = black_box(PrivateKey::from_private_key_der(algorithm, opaque(121)).is_ok());
    let Ok(key) = PrivateKey::generate(black_box(algorithm)) else {
        return;
    };
    let _ = black_box(key.algorithm());
    let rfc5915: Result<EcPrivateKeyRfc5915Der<'_>, _> = key.as_der();
    let pkcs8: Result<Pkcs8V1Der<'_>, _> = key.as_der();
    let be: Result<EcPrivateKeyBin<'_>, _> = key.as_be_bytes();
    let seed: Result<Curve25519SeedBin<'_>, _> = key.as_be_bytes();
    let _ = black_box((rfc5915.is_ok(), pkcs8.is_ok(), be.is_ok(), seed.is_ok()));
    let Ok(public) = key.compute_public_key() else {
        return;
    };
    let spki: Result<PublicKeyX509Der<'_>, _> = public.as_der();
    let compressed: Result<EcPublicKeyCompressedBin<'_>, _> = public.as_be_bytes();
    let uncompressed: Result<EcPublicKeyUncompressedBin<'_>, _> = public.as_be_bytes();
    let _ = black_box((spki.is_ok(), compressed.is_ok(), uncompressed.is_ok()));
    // Every point form and SPKI, and junk of any length, through the parser.
    let peer = UnparsedPublicKey::new(algorithm, opaque(33));
    if let Ok(parsed) = agreement::ParsedPublicKey::try_from(&peer) {
        let _ = black_box((parsed.format(), parsed.alg(), parsed.as_ref().len()));
        let _ = black_box(agreement::agree(&key, parsed, (), |s| Ok(s.len())));
    }
    let _ = black_box(agreement::agree(&key, peer, (), |s| Ok(s.len())));
}

pub(super) fn exercise_signature() {
    let rng = SystemRandom::new();
    let junk = [0x5au8; 300];
    eddsa::<Ed25519KeyPair>(&signature::ED25519);
    eddsa::<Ed448KeyPair>(&signature::ED448);

    for alg in [
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
        &signature::ECDSA_P256K1_SHA256_FIXED_SIGNING,
        &signature::ECDSA_P256K1_SHA256_ASN1_SIGNING,
    ] {
        let alg = black_box(alg);
        let _ = black_box(EcdsaKeyPair::from_pkcs8(alg, opaque_slice(&junk), &rng).is_ok());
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
        let _ = black_box(key_pair.algorithm());
        let _ = black_box(EcdsaKeyPair::from_private_key_der(alg, opaque_slice(&junk)).is_ok());
        let _ = black_box(EcdsaKeyPair::generate(alg).is_ok());
        let _ = black_box(key_pair.to_pkcs8v1().map(|doc| doc.as_ref().len()));
        let private = key_pair.private_key();
        let rfc5915: Result<EcPrivateKeyRfc5915Der<'_>, _> = private.as_der();
        if let Ok(der) = rfc5915 {
            let _ =
                black_box(EcdsaKeyPair::from_private_key_der(alg, black_box(der.as_ref())).is_ok());
        }
        let d: Result<EcPrivateKeyBin<'_>, _> = private.as_be_bytes();
        let _ = black_box(d.map(|d| d.as_ref().len()));
        let public = key_pair.public_key();
        let compressed: Result<EcPublicKeyCompressedBin<'_>, _> = public.as_be_bytes();
        let uncompressed: Result<EcPublicKeyUncompressedBin<'_>, _> = public.as_be_bytes();
        let _ = black_box((compressed.is_ok(), uncompressed.is_ok()));
        if let Ok(spki) = public.as_der() {
            parsed(&**alg, spki.as_ref(), &junk);
        }
        let peer = signature::UnparsedPublicKey::new(&**alg, key_pair.public_key().as_ref());
        let _ = black_box(peer.verify(opaque_slice(&junk), black_box(sig.as_ref())));
        let bad = signature::UnparsedPublicKey::new(&**alg, opaque_slice(&junk));
        let _ = black_box(bad.verify(opaque_slice(&junk), opaque_slice(&junk)));
        let _ = black_box(bad.parse().is_ok());
    }
    for alg in [
        &signature::ECDSA_P256_SHA384_ASN1,
        &signature::ECDSA_P384_SHA256_ASN1,
    ] {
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
        &signature::RSA_PSS_2048_8192_SHA256,
        &signature::RSA_PSS_2048_8192_SHA384,
        &signature::RSA_PSS_2048_8192_SHA512,
    ] {
        let alg = black_box(alg);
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
    let rejected = RsaKeyPair::from_components(&components).map(|_| ());
    let _ = black_box(rejected.map_err(|e| e.description_()));
    let Ok(key_pair) = RsaKeyPair::from_pkcs8(opaque_slice(&junk)) else {
        return;
    };
    let mut sig = [0u8; 512];
    for encoding in [
        &signature::RSA_PKCS1_SHA256,
        &signature::RSA_PKCS1_SHA384,
        &signature::RSA_PKCS1_SHA512,
        &signature::RSA_PSS_SHA256,
        &signature::RSA_PSS_SHA384,
        &signature::RSA_PSS_SHA512,
    ] {
        let len = black_box(key_pair.public_modulus_len()).min(sig.len());
        let out = sig.get_mut(..len).unwrap_or_default();
        let _ = black_box(key_pair.sign(black_box(encoding), &rng, opaque_slice(&junk), out));
        let digest = digest::digest(&digest::SHA256, opaque_slice(&junk));
        let _ = black_box(key_pair.sign_digest(black_box(encoding), &digest, out));
    }
    let _ = black_box(key_pair.public().modulus_len());
    rsa_public_key(key_pair.public());
}

fn rsa_public_key(key: &rsa::PublicKey) {
    for value in [key.modulus(), key.exponent()] {
        let _ = black_box((value.first_byte(), value.big_endian_without_leading_zero()));
    }
    let components = rsa::PublicKeyComponents {
        n: key.modulus().big_endian_without_leading_zero(),
        e: key.exponent().big_endian_without_leading_zero(),
    };
    let _ = black_box(components.as_der().map(|d| d.as_ref().len()));
    let encrypting: Result<rsa::PublicEncryptingKey, _> = components.try_into();
    let _ = black_box(encrypting.map(|k| k.key_size_bytes()));
}

pub(super) fn exercise_rsa_encryption() {
    let junk = [0x5au8; 300];
    let mut out = [0u8; 1024];
    if let Ok(public) = rsa::PublicEncryptingKey::from_der(opaque_slice(&junk)) {
        if let Ok(oaep) = rsa::OaepPublicEncryptingKey::new(public.clone()) {
            let alg = black_box(&rsa::OAEP_SHA256_MGF1SHA256);
            let _ = black_box((
                oaep.ciphertext_size(),
                oaep.max_plaintext_size(alg),
                alg.id(),
            ));
            let _ = black_box(
                oaep.encrypt(alg, opaque_slice(&junk), &mut out, None)
                    .is_ok(),
            );
        }
        if let Ok(pkcs1) = rsa::Pkcs1PublicEncryptingKey::new(public) {
            let _ = black_box((pkcs1.ciphertext_size(), pkcs1.max_plaintext_size()));
            let _ = black_box(pkcs1.encrypt(opaque_slice(&junk), &mut out).is_ok());
        }
    }
    let size = black_box(rsa::KeySize::Rsa2048);
    let Ok(private) = rsa::PrivateDecryptingKey::generate(size) else {
        return;
    };
    let mut ciphertext = [0u8; 256];
    let label = Some(opaque_slice(&junk));
    if let Ok(oaep) = rsa::OaepPrivateDecryptingKey::new(private.clone()) {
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

/// The API shared by the `EdDSA` key pairs.
trait EdKeyPair: KeyPair {
    fn generate_pkcs8(rng: &dyn SecureRandom) -> Option<tachyon_crypto::pkcs8::Document>;
    fn generate_pkcs8v1(rng: &dyn SecureRandom) -> Option<tachyon_crypto::pkcs8::Document>;
    fn to_pkcs8(&self) -> Option<tachyon_crypto::pkcs8::Document>;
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
            fn generate_pkcs8(rng: &dyn SecureRandom) -> Option<tachyon_crypto::pkcs8::Document> {
                Self::generate_pkcs8(rng).ok()
            }
            fn generate_pkcs8v1(rng: &dyn SecureRandom) -> Option<tachyon_crypto::pkcs8::Document> {
                Self::generate_pkcs8v1(rng).ok()
            }
            fn to_pkcs8(&self) -> Option<tachyon_crypto::pkcs8::Document> {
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

/// [`ParsedPublicKey`] from `key` and from junk, and their encodings.
fn parsed(algorithm: &'static dyn signature::VerificationAlgorithm, key: &[u8], junk: &[u8; 300]) {
    for bytes in [black_box(key), opaque_slice(junk)] {
        if let Ok(parsed) = ParsedPublicKey::new(algorithm, bytes) {
            let _ = black_box(parsed.verify_sig(opaque_slice(junk), opaque_slice(junk)));
            let _ = black_box(parsed.verify_digest_sig(&junk_digest(junk), opaque_slice(junk)));
            let _ = black_box(parsed.as_der().map(|der| der.as_ref().len()));
        }
    }
    let unparsed = signature::UnparsedPublicKey::new(algorithm, black_box(key));
    let _ = black_box(unparsed.verify_digest(&junk_digest(junk), opaque_slice(junk)));
}

pub(super) fn exercise_kem() {
    use tachyon_crypto::kem::{
        Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_512, ML_KEM_768, ML_KEM_1024, X_WING,
    };
    let junk = [0x5au8; 3200];
    for alg in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024, &X_WING] {
        let alg = black_box(alg);
        black_box(alg.id());
        let _ = black_box(EncapsulationKey::new(alg, black_box(&junk[..])).is_ok());
        let _ = black_box(DecapsulationKey::new(alg, black_box(&junk[..])).is_ok());
        let seed = junk.get(..alg.seed_len()).unwrap_or_default();
        let _ = black_box(DecapsulationKey::from_seed(alg, black_box(seed)).is_ok());
        let Ok(dk) = DecapsulationKey::generate(alg) else {
            return;
        };
        black_box(dk.algorithm());
        let _ = black_box(dk.key_bytes().map(|b| b.as_ref().len()));
        let _ = black_box(dk.seed_bytes().map(|b| b.as_ref().len()));
        let Ok(ek) = dk.encapsulation_key() else {
            return;
        };
        black_box(ek.algorithm());
        let _ = black_box(ek.key_bytes().map(|b| b.as_ref().len()));
        if let Ok((ct, secret)) = ek.encapsulate() {
            black_box(secret.as_ref());
            let ct = Ciphertext::from(black_box(ct.as_ref()));
            let _ = black_box(dk.decapsulate(ct).map(|s| s.as_ref().len()));
        }
        let junk_ct = Ciphertext::from(black_box(&junk[..]));
        let _ = black_box(dk.decapsulate(junk_ct).is_ok());
    }
}

pub(super) fn exercise_hpke() {
    use tachyon_crypto::hpke::{Aead, Kdf, Kem, Psk, Suite};
    let junk = [0x5au8; 1700];
    let mut buf = [0u8; 64];
    let psk = Psk::new(black_box(&junk[..32]), black_box(&junk[..4])).ok();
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
                let Ok((enc, mut sender)) = suite.setup_sender(public_key.as_ref(), &junk, psk)
                else {
                    return;
                };
                let _ = black_box(sender.export(black_box(&junk), black_box(&mut buf)));
                let _ = black_box(sender.seal_in_place_separate_tag(&junk, black_box(&mut buf)));
                if let Ok(mut recipient) =
                    suite.setup_recipient(enc.as_ref(), private_key.as_ref(), &junk, psk)
                {
                    let _ = black_box(recipient.export(&junk, black_box(&mut buf)));
                    let _ = black_box(recipient.open_in_place(&junk, black_box(&mut buf)).is_ok());
                }
            }
        }
    }
}

pub(super) fn exercise_pqdsa() {
    use tachyon_crypto::encoding::{AsRawBytes, PqdsaPrivateKeyRaw, PqdsaSeedRaw};
    use tachyon_crypto::signature::PqdsaKeyPair;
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
        let _ = black_box(key_pair.to_pkcs8v1().map(|d| d.as_ref().len()));
        let private = key_pair.private_key();
        let der: Result<Pkcs8V1Der<'_>, _> = private.as_der();
        let _ = black_box(der.map(|d| d.as_ref().len()));
        let raw: Result<PqdsaPrivateKeyRaw<'_>, _> = private.as_raw_bytes();
        let _ = black_box(raw.map(|r| r.as_ref().len()));
        let seed: Result<PqdsaSeedRaw<'_>, _> = private.as_raw_bytes();
        let _ = black_box(seed.map(|r| r.as_ref().len()));
        let _ = black_box(key_pair.public_key().as_der().map(|d| d.as_ref().len()));
        let Ok(len) = key_pair.sign(black_box(b"msg"), black_box(&mut sig[..])) else {
            return;
        };
        let peer = signature::UnparsedPublicKey::new(verification, key_pair.public_key().as_ref());
        let _ = black_box(
            peer.verify(b"msg", sig.get(..len).unwrap_or_default())
                .is_ok(),
        );
    }
}
