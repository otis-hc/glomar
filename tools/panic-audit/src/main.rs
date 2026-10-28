//! Link-time panic audit.
//!
//! Calls every public API with opaque inputs. The panic handler calls a
//! symbol that is never defined, so linking succeeds only if the optimiser
//! removed every panic path. Build with `--profile audit`.

#![no_std]
#![no_main]

use core::hint::black_box;
use core::num::NonZeroU32;
use tachyon_crypto::aead::{
    self, Aad, LessSafeKey, Nonce, UnboundKey, chacha20_poly1305_openssh as openssh, quic,
};
use tachyon_crypto::agreement::{self, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey};
use tachyon_crypto::cipher::{
    self, DecryptingKey, EncryptingKey, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, StreamingDecryptingKey, StreamingEncryptingKey, UnboundCipherKey,
};
use tachyon_crypto::digest::{self, Context, ParallelXofContext, XofContext};
use tachyon_crypto::encoding::{
    AsBigEndian, AsDer, Curve25519SeedBin, EcPrivateKeyBin, EcPrivateKeyRfc5915Der,
    EcPublicKeyCompressedBin, EcPublicKeyUncompressedBin, Pkcs8V1Der, PublicKeyX509Der,
};
use tachyon_crypto::error::Unspecified;
use tachyon_crypto::key_wrap::{self, AesKek, KeyWrap, KeyWrapPadded};
use tachyon_crypto::rand::{self, Drbg, SecureRandom, SystemRandom};
use tachyon_crypto::signature::{
    self, EcdsaKeyPair, Ed448KeyPair, Ed25519KeyPair, KeyPair, ParsedPublicKey, RsaKeyPair,
};
use tachyon_crypto::{chacha, cmac, constant_time, gmac, iv, kmac, poly1305, rsa};
use tachyon_crypto::{hkdf, hmac, pbkdf2};

#[allow(unsafe_code, reason = "declares the undefined sentinel symbol")]
unsafe extern "C" {
    fn tachyon_panic_path_reachable() -> !;
}

#[panic_handler]
fn on_panic(_: &core::panic::PanicInfo<'_>) -> ! {
    #[allow(unsafe_code, reason = "calls the undefined sentinel symbol")]
    // SAFETY: never runs; any surviving call to it fails the link.
    unsafe {
        tachyon_panic_path_reachable()
    }
}

/// Precompiled `core` keeps a DWARF reference to the unwinder's personality
/// routine even under `panic = "abort"`; it is never called.
#[allow(unsafe_code, reason = "exported under its C name for the linker")]
#[unsafe(no_mangle)]
const extern "C" fn rust_eh_personality() {}

#[allow(unsafe_code, reason = "the C entry point is exported unmangled")]
#[unsafe(no_mangle)]
extern "C" fn main() -> i32 {
    exercise_rand();
    exercise_agreement();
    exercise_digest();
    exercise_signature();
    exercise_rsa();
    exercise_rsa_encryption();
    exercise_aead();
    exercise_randomized_nonce_key();
    exercise_chacha_poly1305();
    exercise_cipher();
    exercise_mac_and_wrap();
    exercise_hmac_hkdf();
    exercise_pbkdf2_openssh_quic();
    exercise_parallel_xof();
    exercise_bound_keys();
    exercise_accessors();
    exercise_kem();
    exercise_hpke();
    exercise_pqdsa();
    exercise_kdf();
    exercise_tls_records();
    exercise_cpu();
    #[cfg(feature = "probe")]
    probe();
    0
}

fn exercise_rand() {
    let rng = black_box(SystemRandom::new());
    let mut buf = [0u8; 64];
    let _ = black_box(rng.fill(black_box(&mut buf)));
    let _ = black_box(rand::fill(black_box(&mut buf)));
    let dyn_rng: &dyn SecureRandom = black_box(&rng);
    let _ = black_box(rand::generate::<[u8; 32]>(dyn_rng).map(rand::Random::expose));
    if let Ok(drbg) = black_box(Drbg::new()) {
        let _ = black_box(drbg.fill(black_box(&mut buf)));
    }
    if let Ok(drbg) = black_box(Drbg::with_personalization(black_box(&buf))) {
        let _ = black_box(drbg.fill(black_box(&mut buf)));
    }
}

fn exercise_agreement() {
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

/// Opaque bytes of opaque length, so no length is known at compile time.
fn opaque_slice(buf: &[u8; 300]) -> &[u8] {
    black_box(buf).get(..black_box(137)).unwrap_or_default()
}

fn exercise_digest() {
    let data = [0x5au8; 300];
    let algorithms = [
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        &digest::SHA224,
        &digest::SHA256,
        &digest::SHA384,
        &digest::SHA512,
        &digest::SHA512_224,
        &digest::SHA512_256,
        &digest::SHA3_224,
        &digest::SHA3_256,
        &digest::SHA3_384,
        &digest::SHA3_512,
    ];
    for algorithm in algorithms {
        let algorithm = black_box(algorithm);
        let _ = black_box(digest::digest(algorithm, opaque_slice(&data)));
        let mut ctx = Context::new(algorithm);
        ctx.update(opaque_slice(&data));
        ctx.update(opaque_slice(&data));
        let _ = black_box(ctx.finish().as_ref().len());
        let _ = black_box(algorithm.chaining_len());
        let _ =
            black_box(digest::Digest::import_less_safe(opaque_len(&data, 32), algorithm).is_ok());
    }
    for algorithm in [&digest::SHAKE128, &digest::SHAKE256] {
        let mut xof = XofContext::new(black_box(algorithm));
        xof.update(opaque_slice(&data));
        let mut reader = xof.finish();
        let mut out = [0u8; 300];
        reader.squeeze(
            black_box(&mut out)
                .get_mut(..black_box(211))
                .unwrap_or_default(),
        );
        black_box(out);

        let mut cshake =
            XofContext::new_cshake(algorithm, opaque_len(&data, 4), opaque_slice(&data));
        cshake.update(opaque_slice(&data));
        let mut out = [0u8; 300];
        cshake.finish().squeeze(black_box(&mut out[..]));
        black_box(out);

        if let Ok(mut turbo) = XofContext::new_turboshake(algorithm, black_box(0x1f)) {
            turbo.update(opaque_slice(&data));
            turbo.finish().squeeze(black_box(&mut out[..]));
            black_box(out);
        }
    }
}

fn exercise_signature() {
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

fn exercise_rsa() {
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

fn exercise_rsa_encryption() {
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

fn exercise_hmac_hkdf() {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let rng = SystemRandom::new();
    let data = [0x5au8; 300];
    for (mac, kdf) in [
        (
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY,
        ),
        (hmac::HMAC_SHA224, hkdf::HKDF_SHA256),
        (hmac::HMAC_SHA256, hkdf::HKDF_SHA256),
        (hmac::HMAC_SHA384, hkdf::HKDF_SHA384),
        (hmac::HMAC_SHA512, hkdf::HKDF_SHA512),
        (hmac::HMAC_SHA3_224, hkdf::HKDF_SHA3_224),
        (hmac::HMAC_SHA3_256, hkdf::HKDF_SHA3_256),
        (hmac::HMAC_SHA3_384, hkdf::HKDF_SHA3_384),
        (hmac::HMAC_SHA3_512, hkdf::HKDF_SHA3_512),
    ] {
        let (mac, kdf) = (black_box(mac), black_box(kdf));
        // Keys longer than any block are hashed.
        let key = hmac::Key::new(mac, opaque_len(&data, 211));
        let tag = hmac::sign(&key, opaque_slice(&data));
        let _ = black_box(hmac::verify(&key, opaque_slice(&data), opaque_slice(&data)));
        let _ = black_box(hmac::verify(&key, opaque_slice(&data), tag.as_ref()));
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(opaque_slice(&data));
        let _ = black_box(ctx.sign());
        let _ = black_box(hmac::Key::generate(mac, &rng).is_ok());
        let mut out = [0u8; 300];
        let out = black_box(&mut out)
            .get_mut(..black_box(40))
            .unwrap_or_default();
        let _ = black_box(hmac::sign_to_buffer(&key, opaque_slice(&data), out).is_ok());

        drop(black_box(
            hkdf::Salt::none(kdf).extract(opaque_slice(&data)),
        ));
        let prk = hkdf::Salt::new(kdf, opaque_slice(&data)).extract(opaque_slice(&data));
        let info = [opaque_slice(&data)];
        let mut out = [0u8; 300];
        // Any requested and output length: refused, not a panic.
        if let Ok(okm) = prk.expand(&info, Len(black_box(257))) {
            let _ = black_box(
                okm.fill(
                    black_box(&mut out)
                        .get_mut(..black_box(257))
                        .unwrap_or_default(),
                ),
            );
        }
        if let Ok(okm) = prk.expand(&info, Len(black_box(100_000))) {
            let _ = black_box(okm.fill(&mut out));
        }
        if let Ok(okm) = prk.expand(&info, kdf) {
            drop(black_box(hkdf::Prk::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, mac) {
            drop(black_box(hmac::Key::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, black_box(&aead::AES_SIV_CMAC_512)) {
            drop(black_box(UnboundKey::from(okm)));
        }
        if let Ok(okm) = prk.expand(&info, black_box(&cipher::AES_256_XTS)) {
            drop(black_box(UnboundCipherKey::from(okm)));
        }
        drop(black_box(hkdf::Prk::new_less_safe(
            kdf,
            opaque_slice(&data),
        )));
    }
    let _ = black_box(constant_time::verify_slices_are_equal(
        opaque_slice(&data),
        opaque_len(&data, 299),
    ));
}

fn exercise_pbkdf2_openssh_quic() {
    let data = [0x5au8; 300];
    let iterations = black_box(NonZeroU32::MIN);
    for algorithm in [
        pbkdf2::PBKDF2_HMAC_SHA1,
        pbkdf2::PBKDF2_HMAC_SHA256,
        pbkdf2::PBKDF2_HMAC_SHA384,
        pbkdf2::PBKDF2_HMAC_SHA512,
        pbkdf2::PBKDF2_HMAC_SHA3_224,
        pbkdf2::PBKDF2_HMAC_SHA3_256,
        pbkdf2::PBKDF2_HMAC_SHA3_384,
        pbkdf2::PBKDF2_HMAC_SHA3_512,
    ] {
        let algorithm = black_box(algorithm);
        let mut out = [0u8; 300];
        pbkdf2::derive(
            algorithm,
            iterations,
            opaque_slice(&data),
            opaque_slice(&data),
            black_box(&mut out)
                .get_mut(..black_box(200))
                .unwrap_or_default(),
        );
        let _ = black_box(pbkdf2::verify(
            algorithm,
            iterations,
            opaque_slice(&data),
            opaque_slice(&data),
            opaque_slice(&out),
        ));
    }
    let key = black_box([0x5au8; openssh::KEY_LEN]);
    let sequence_number = black_box(7);
    let mut packet = [0u8; 300];
    let packet = black_box(&mut packet)
        .get_mut(..black_box(3))
        .unwrap_or_default();
    let mut tag = black_box([0u8; openssh::TAG_LEN]);
    openssh::SealingKey::new(&key).seal_in_place(sequence_number, packet, &mut tag);
    let opening = openssh::OpeningKey::new(&key);
    let _ = black_box(opening.decrypt_packet_length(sequence_number, black_box([0; 4])));
    let _ = black_box(opening.open_in_place(sequence_number, packet, &tag).is_ok());

    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, opaque_slice(&data));
    for algorithm in [&quic::AES_128, &quic::AES_256, &quic::CHACHA20] {
        let algorithm = black_box(algorithm);
        let _ = black_box((algorithm.key_len(), algorithm.sample_len()));
        if let Ok(key) = quic::HeaderProtectionKey::new(algorithm, opaque_len(&data, 32)) {
            let _ = black_box(key.new_mask(opaque_slice(&data)));
            let _ = black_box(key.algorithm());
        }
        if let Ok(okm) = prk.expand(&[opaque_slice(&data)], algorithm) {
            let key = quic::HeaderProtectionKey::from(okm);
            let _ = black_box(key.new_mask(opaque_len(&data, 16)));
        }
    }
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

/// A digest whose algorithm the optimiser cannot see.
fn junk_digest(junk: &[u8; 300]) -> digest::Digest {
    let algorithm = black_box(&digest::SHA256);
    digest::digest(algorithm, opaque_slice(junk))
}

/// Opaque bytes of an opaque length up to 300.
fn opaque_len(buf: &[u8; 300], len: usize) -> &[u8] {
    black_box(buf).get(..black_box(len)).unwrap_or_default()
}

/// A fixed-capacity buffer for the `Extend`-based APIs.
struct Buffer {
    bytes: [u8; 400],
    len: usize,
}

impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }
}

impl<'a> Extend<&'a u8> for Buffer {
    fn extend<I: IntoIterator<Item = &'a u8>>(&mut self, iter: I) {
        for &byte in iter {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = byte;
                self.len = self.len.wrapping_add(1);
            }
        }
    }
}

fn exercise_aead() {
    let data = [0x5au8; 300];
    let algorithms = [
        &aead::AES_128_GCM,
        &aead::AES_192_GCM,
        &aead::AES_256_GCM,
        &aead::AES_128_GCM_SIV,
        &aead::AES_256_GCM_SIV,
        &aead::AES_128_CCM,
        &aead::AES_192_CCM,
        &aead::AES_256_CCM,
        &aead::AES_128_CCM_8,
        &aead::AES_256_CCM_8,
        &aead::AES_128_CCM_13_16,
        &aead::AES_128_CCM_13_8,
        &aead::AES_128_CCM_13_4,
        &aead::AES_128_OCB,
        &aead::AES_192_OCB,
        &aead::AES_256_OCB,
        &aead::AES_128_OCB_TAGLEN96,
        &aead::AES_192_OCB_TAGLEN96,
        &aead::AES_256_OCB_TAGLEN96,
        &aead::AES_128_OCB_TAGLEN64,
        &aead::AES_192_OCB_TAGLEN64,
        &aead::AES_256_OCB_TAGLEN64,
        &aead::AES_SIV_CMAC_256,
        &aead::AES_SIV_CMAC_384,
        &aead::AES_SIV_CMAC_512,
        &aead::CHACHA20_POLY1305,
        &aead::XCHACHA20_POLY1305,
    ];
    for algorithm in algorithms {
        let algorithm = black_box(algorithm);
        // Any key, nonce, tag and buffer lengths: wrong ones must fail.
        let Ok(key) = UnboundKey::new(algorithm, opaque_len(&data, 32)) else {
            continue;
        };
        let key = LessSafeKey::new(key);
        let nonce = || Nonce::try_assume_unique_for_key(opaque_len(&data, 12));
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        if let Ok(n) = nonce() {
            let _ = black_box(key.seal_in_place_append_tag(
                n,
                Aad::from(opaque_slice(&data)),
                &mut buffer,
            ));
        }
        let mut in_out = data;
        if let Ok(n) = nonce() {
            let tag = key.seal_in_place_separate_tag(n, Aad::empty(), black_box(&mut in_out[..]));
            let _ = black_box(tag.map(|t| t.as_ref().len()));
        }
        if let Ok(n) = nonce() {
            let _ = black_box(key.open_in_place(
                n,
                Aad::from(opaque_slice(&data)),
                black_box(&mut in_out[..]),
            ));
        }
        if let Ok(n) = nonce() {
            let range = black_box(19usize)..;
            let _ = black_box(key.open_within(n, Aad::empty(), black_box(&mut in_out[..]), range));
        }
        if let (Ok(n), Ok(tag)) = (nonce(), aead::Tag::try_from(opaque_len(&data, 13))) {
            let _ = black_box(key.open_in_place_separate_tag(
                n,
                Aad::empty(),
                tag,
                black_box(&mut in_out[..]),
                black_box(7usize)..,
            ));
        }
        aead_scatter_gather(&key, &data);
    }
}

fn aead_scatter_gather(key: &LessSafeKey, data: &[u8; 300]) {
    let mut in_out = *data;
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..]);
    if let Ok(n) = Nonce::try_assume_unique_for_key(opaque_len(data, 12)) {
        let _ = black_box(key.open_separate_gather(
            n,
            Aad::empty(),
            opaque_slice(data),
            opaque_len(data, 16),
            out.get_mut(..black_box(137)).unwrap_or_default(),
        ));
    }
    let (mut extra_out, extra_in) = ([0u8; 32], opaque_len(data, 1));
    let extra_out = black_box(&mut extra_out[..])
        .get_mut(..black_box(17))
        .unwrap_or_default();
    if let Ok(n) = Nonce::try_assume_unique_for_key(opaque_len(data, 12)) {
        let _ = black_box(key.seal_in_place_scatter(
            n,
            Aad::empty(),
            black_box(&mut in_out[..]),
            extra_in,
            extra_out,
        ));
    }
    if let Ok(n) = Nonce::try_assume_unique_for_key(opaque_len(data, 12)) {
        let _ = black_box(key.seal_out_of_place_scatter(
            n,
            Aad::empty(),
            opaque_slice(data),
            out.get_mut(..black_box(137)).unwrap_or_default(),
            extra_in,
            extra_out,
        ));
    }
}

/// A key that draws its own nonces, sealing then opening.
fn exercise_randomized_nonce_key() {
    let data = [0x5au8; 300];
    for algorithm in [&aead::AES_256_GCM, &aead::XCHACHA20_POLY1305] {
        let Ok(key) = aead::RandomizedNonceKey::new(black_box(algorithm), opaque_len(&data, 32))
        else {
            continue;
        };
        let _ = black_box(key.algorithm());
        let mut buffer = Buffer {
            bytes: [0x5a; 400],
            len: black_box(137),
        };
        let sealed = key.seal_in_place_append_tag(Aad::from(opaque_slice(&data)), &mut buffer);
        if let Ok(nonce) = sealed {
            let _ =
                black_box(key.open_in_place(nonce, Aad::empty(), black_box(&mut buffer.bytes[..])));
        }
        let mut in_out = data;
        if let Ok((nonce, tag)) = key.seal_in_place_separate_tag(Aad::empty(), &mut in_out[..]) {
            black_box(tag);
            let range = black_box(19usize)..;
            let _ = black_box(key.open_within(nonce, Aad::empty(), &mut in_out[..], range));
        }
    }
}

fn exercise_chacha_poly1305() {
    let data = [0x5au8; 300];
    let key = black_box(&[0x5a; 32]);
    let mut buffer = [0x5au8; 1100];
    let in_out = black_box(&mut buffer[..]);
    let head = in_out.get_mut(..black_box(1037)).unwrap_or_default();
    let _ = black_box(chacha::chacha20(
        key,
        black_box(&[0; 12]),
        black_box(7),
        head,
    ));
    let _ = black_box(chacha::xchacha20(
        key,
        black_box(&[0; 24]),
        black_box(u32::MAX),
        in_out,
    ));
    if let Ok(k) = poly1305::Key::new(opaque_len(&data, 32)) {
        let _ = black_box(poly1305::sign(k, opaque_slice(&data)));
    }
    if let Ok(k) = poly1305::Key::new(opaque_len(&data, 32)) {
        let mut context = poly1305::Context::with_key(k);
        context.update(opaque_len(&data, 13));
        context.update(opaque_slice(&data));
        let _ = black_box(context.verify(opaque_len(&data, 16)));
    }
}

/// Matching encrypting and decrypting constructors for one mode.
type Pair = (
    fn(UnboundCipherKey) -> Result<EncryptingKey, Unspecified>,
    fn(UnboundCipherKey) -> Result<DecryptingKey, Unspecified>,
);

fn exercise_cipher() {
    let data = [0x5au8; 300];
    let algorithms = [
        &cipher::AES_128,
        &cipher::AES_192,
        &cipher::AES_256,
        &cipher::AES_128_XTS,
        &cipher::AES_256_XTS,
    ];
    for algorithm in algorithms {
        let key = || UnboundCipherKey::new(black_box(algorithm), opaque_len(&data, 32));
        let context = || {
            iv::FixedLength::try_from(opaque_len(&data, 16))
                .map_or(EncryptionContext::None, EncryptionContext::Iv128)
        };
        let modes: [Pair; 5] = [
            (EncryptingKey::ctr, DecryptingKey::ctr),
            (EncryptingKey::cfb128, DecryptingKey::cfb128),
            (EncryptingKey::cbc, DecryptingKey::cbc),
            (EncryptingKey::ecb, DecryptingKey::ecb),
            (EncryptingKey::xts, DecryptingKey::xts),
        ];
        for (encrypting, decrypting) in modes {
            let mut in_out = data;
            let buf = black_box(&mut in_out)
                .get_mut(..black_box(131))
                .unwrap_or_default();
            if let Ok(Ok(k)) = key().map(encrypting) {
                let _ = black_box(k.less_safe_encrypt(buf, context()));
                let _ = black_box(k.encrypt(buf));
            }
            if let Ok(Ok(k)) = key().map(decrypting) {
                let _ = black_box(k.decrypt(buf, context().into()));
            }
        }
        for padded in [
            PaddedBlockEncryptingKey::cbc_pkcs7,
            PaddedBlockEncryptingKey::ecb_pkcs7,
        ] {
            if let Ok(Ok(k)) = key().map(padded) {
                let mut buffer = Buffer {
                    bytes: [0x5a; 400],
                    len: black_box(137),
                };
                let _ = black_box(k.encrypt(&mut buffer));
            }
        }
        for padded in [
            PaddedBlockDecryptingKey::cbc_pkcs7,
            PaddedBlockDecryptingKey::ecb_pkcs7,
            PaddedBlockDecryptingKey::cbc_iso10126,
        ] {
            if let Ok(Ok(k)) = key().map(padded) {
                let mut in_out = data;
                let _ = black_box(k.decrypt(black_box(&mut in_out[..]), context().into()));
            }
        }
        streaming_cipher(&key, &context, &data);
    }
}

/// Every streaming mode, with pieces and output buffers of opaque lengths.
fn streaming_cipher(
    key: &dyn Fn() -> Result<UnboundCipherKey, Unspecified>,
    context: &dyn Fn() -> EncryptionContext,
    data: &[u8; 300],
) {
    type LessSafe =
        fn(UnboundCipherKey, EncryptionContext) -> Result<StreamingEncryptingKey, Unspecified>;
    type Decrypting = fn(
        UnboundCipherKey,
        cipher::DecryptionContext,
    ) -> Result<StreamingDecryptingKey, Unspecified>;
    let random = [
        StreamingEncryptingKey::ctr,
        StreamingEncryptingKey::cfb128,
        StreamingEncryptingKey::cbc_pkcs7,
        StreamingEncryptingKey::ecb_pkcs7,
    ];
    let less_safe: [LessSafe; 3] = [
        StreamingEncryptingKey::less_safe_ctr,
        StreamingEncryptingKey::less_safe_cfb128,
        StreamingEncryptingKey::less_safe_cbc_pkcs7,
    ];
    let decrypting: [Decrypting; 4] = [
        StreamingDecryptingKey::ctr,
        StreamingDecryptingKey::cfb128,
        StreamingDecryptingKey::cbc_pkcs7,
        StreamingDecryptingKey::ecb_pkcs7,
    ];
    let piece = opaque_len(data, 37);
    let mut out = [0u8; 400];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(41))
        .unwrap_or_default();
    let encrypting = random
        .map(|new| key().and_then(new))
        .into_iter()
        .chain(less_safe.map(|new| key().and_then(|k| new(k, context()))));
    for k in encrypting {
        let Ok(mut k) = k else { continue };
        let _ = black_box((k.mode(), k.algorithm()));
        if let Ok(mut update) = k.update(piece, out) {
            let _ = black_box((update.written().len(), update.remainder().len()));
            let _ = black_box(update.remainder_mut().len());
        }
        let _ = black_box(k.less_safe_update(piece, out).is_ok());
        let _ = black_box(k.finish(out).map(|(_, u)| u.written().len()));
    }
    for new in decrypting {
        let Ok(mut k) = key().and_then(|k| new(k, context().into())) else {
            continue;
        };
        let _ = black_box((k.mode(), k.algorithm()));
        let _ = black_box(k.update(piece, out).map(|u| u.written().len()));
        let _ = black_box(k.less_safe_update(piece, out).map(|u| u.written().len()));
        let _ = black_box(k.finish(out).map(|u| u.written().len()));
    }
}

fn exercise_mac_and_wrap() {
    let data = [0x5au8; 300];
    for algorithm in [cmac::AES_128, cmac::AES_192, cmac::AES_256] {
        if let Ok(key) = cmac::Key::new(black_box(algorithm), opaque_len(&data, 24)) {
            let mut ctx = cmac::Context::with_key(&key);
            let _ = black_box(ctx.update(opaque_slice(&data)));
            let _ = black_box(ctx.clone().sign());
            let _ = black_box(ctx.verify(opaque_len(&data, 16)));
            let mut out = [0u8; 300];
            let out = black_box(&mut out)
                .get_mut(..black_box(15))
                .unwrap_or_default();
            let _ = black_box(cmac::sign_to_buffer(&key, opaque_slice(&data), out).is_ok());
            let _ = black_box(cmac::verify(
                &key,
                opaque_slice(&data),
                opaque_len(&data, 16),
            ));
        }
        let _ = black_box(cmac::Key::generate(algorithm).is_ok());
    }
    for cipher in [&key_wrap::AES_128, &key_wrap::AES_192, &key_wrap::AES_256] {
        let mut out = [0u8; 300];
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.wrap(opaque_len(&data, 40), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.unwrap(opaque_len(&data, 48), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.wrap_with_padding(opaque_len(&data, 37), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
        if let Ok(kek) = AesKek::new(black_box(cipher), opaque_len(&data, 16)) {
            let _ = black_box(
                kek.unwrap_with_padding(opaque_len(&data, 48), black_box(&mut out[..]))
                    .is_ok(),
            );
        }
    }
    for algorithm in [gmac::AES_128, gmac::AES_192, gmac::AES_256] {
        let _ = black_box((algorithm.key_len(), algorithm.tag_len()));
        if let Ok(key) = gmac::Key::new(black_box(algorithm), opaque_len(&data, 24)) {
            let _ = black_box(key.algorithm());
            let nonce = || Nonce::try_assume_unique_for_key(opaque_len(&data, 12));
            if let Ok(n) = nonce() {
                let _ = black_box(gmac::sign(&key, n, opaque_slice(&data)));
            }
            if let Ok(n) = nonce() {
                let _ = black_box(gmac::verify(
                    &key,
                    n,
                    opaque_slice(&data),
                    opaque_len(&data, 16),
                ));
            }
        }
    }
    let rng = SystemRandom::new();
    for algorithm in [&kmac::KMAC128, &kmac::KMAC256] {
        let key = kmac::Key::new(
            black_box(algorithm),
            opaque_slice(&data),
            opaque_len(&data, 9),
        );
        let _ = black_box((key.algorithm(), algorithm.key_len()));
        let mut tag = [0u8; 300];
        let tag = black_box(&mut tag[..])
            .get_mut(..black_box(33))
            .unwrap_or_default();
        let _ = black_box(kmac::sign(&key, opaque_slice(&data), tag));
        let _ = black_box(kmac::verify(
            &key,
            opaque_slice(&data),
            opaque_len(&data, 3),
        ));
        let mut ctx = kmac::Context::with_key(&key);
        ctx.update(opaque_slice(&data));
        let _ = black_box(ctx.clone().verify(opaque_len(&data, 77)));
        let _ = black_box(ctx.clone().sign(tag));
        ctx.finish_xof().squeeze(tag);
        let _ = black_box(kmac::Key::generate(algorithm, b"", &rng).is_ok());
    }
}

/// Inputs and outputs of opaque, possibly unequal, lengths.
fn exercise_parallel_xof() {
    let data = [0x5au8; 300];
    for algorithm in [&digest::SHAKE128, &digest::SHAKE256] {
        let mut four = ParallelXofContext::<4>::new(black_box(algorithm));
        let _ = black_box(four.update([
            opaque_len(&data, 137),
            opaque_len(&data, 137),
            opaque_len(&data, 211),
            opaque_len(&data, 137),
        ]));
        let mut reader = four.finish();
        let mut out = [[0u8; 300]; 4];
        let [a, b, c, d] = &mut out;
        let _ = black_box(
            reader.squeeze([
                black_box(&mut a[..])
                    .get_mut(..black_box(211))
                    .unwrap_or_default(),
                black_box(&mut b[..])
                    .get_mut(..black_box(211))
                    .unwrap_or_default(),
                black_box(&mut c[..])
                    .get_mut(..black_box(97))
                    .unwrap_or_default(),
                black_box(&mut d[..])
                    .get_mut(..black_box(211))
                    .unwrap_or_default(),
            ]),
        );
        black_box(out);

        let mut eight = ParallelXofContext::<8>::new(black_box(algorithm));
        let _ = black_box(eight.update([opaque_slice(&data); 8]));
        let mut out = [[0u8; 300]; 8];
        let _ = black_box(
            eight.finish().squeeze(
                out.each_mut()
                    .map(|o| o.get_mut(..black_box(173)).unwrap_or_default()),
            ),
        );
        black_box(out);
    }
}

#[cfg(feature = "probe")]
fn probe() {
    let mut dst = [0u8; 4];
    dst.copy_from_slice(black_box::<&[u8]>(&[0u8; 5]));
    black_box(dst);
}

/// [`aead::SealingKey`] and [`aead::OpeningKey`] with a [`aead::NonceSequence`].
fn exercise_bound_keys() {
    use aead::nonce_sequence::{Counter32Builder, Counter64Builder};
    use aead::{BoundKey, OpeningKey, SealingKey};
    let data = [0x5au8; 300];
    let algorithm = black_box(&aead::AES_256_GCM);
    let (Ok(sealing), Ok(opening)) = (
        UnboundKey::new(algorithm, opaque_len(&data, 32)),
        UnboundKey::new(algorithm, opaque_len(&data, 32)),
    ) else {
        return;
    };
    let counter32 = Counter32Builder::new()
        .identifier(black_box([7u8; 8]))
        .counter(black_box(u32::MAX))
        .limit(black_box(3))
        .build();
    let counter64 = Counter64Builder::default()
        .identifier(black_box([7u8; 4]))
        .counter(black_box(u64::MAX))
        .build();
    let _ = black_box((
        counter32.identifier(),
        counter32.counter(),
        counter32.limit(),
    ));
    let _ = black_box((counter64.generated(), counter64.limit()));
    let mut sealing = SealingKey::new(sealing, counter32);
    let mut opening = OpeningKey::new(opening, counter64);
    let _ = black_box((sealing.algorithm(), opening.algorithm()));
    let mut buffer = Buffer {
        bytes: [0x5a; 400],
        len: black_box(137),
    };
    let _ = black_box(sealing.seal_in_place_append_tag(Aad::empty(), &mut buffer));
    #[allow(deprecated, reason = "the deprecated alias is public API too")]
    let _ = black_box(sealing.seal_in_place(Aad::empty(), &mut buffer));
    let mut in_out = data;
    let _ = black_box(sealing.seal_in_place_separate_tag(Aad::empty(), &mut in_out[..]));
    let _ = black_box(
        opening
            .open_in_place(Aad::empty(), black_box(&mut in_out[..]))
            .is_ok(),
    );
    let range = black_box(19usize)..;
    let _ = black_box(
        opening
            .open_within(Aad::empty(), &mut in_out[..], range)
            .is_ok(),
    );
    if let Ok(seal) = sealing.prepare_nonce() {
        let _ = black_box(seal.nonce().as_ref().len());
        let _ = black_box(seal.seal_in_place_separate_tag(Aad::empty(), &mut in_out[..]));
    }
    if let Ok(seal) = sealing.prepare_nonce() {
        let _ = black_box(seal.seal_in_place_append_tag(Aad::empty(), &mut buffer));
    }
    if let Ok(open) = opening.prepare_nonce() {
        let _ = black_box(open.nonce().as_ref().len());
        let _ = black_box(open.open_in_place(Aad::empty(), &mut in_out[..]).is_ok());
    }
    if let Ok(open) = opening.prepare_nonce() {
        let range = black_box(19usize)..;
        let _ = black_box(
            open.open_within(Aad::empty(), &mut in_out[..], range)
                .is_ok(),
        );
    }
}

/// Lengths, identifiers and other accessors.
fn exercise_accessors() {
    let aead = black_box(&aead::CHACHA20_POLY1305);
    let _ = black_box((
        aead.key_len(),
        aead.nonce_len(),
        aead.tag_len(),
        aead.nonce_lens(),
    ));
    let digest = black_box(&digest::SHA3_256);
    let _ = black_box((digest.block_len(), digest.output_len()));
    let cipher = black_box(&cipher::AES_256);
    let _ = black_box((cipher.id(), cipher.key_len(), cipher.block_len()));
    let cmac = black_box(cmac::AES_192);
    let _ = black_box((cmac.key_len(), cmac.tag_len()));
    let _ = black_box(black_box(hmac::HMAC_SHA384).digest_algorithm());
    let _ = black_box(black_box(hmac::HMAC_SHA384).tag_len());
    tachyon_crypto::init();
    let _ = black_box(tachyon_crypto::try_fips_mode());
    let _ = black_box(black_box(hkdf::HKDF_SHA512).hmac_algorithm());
    let size = black_box(rsa::KeySize::Rsa4096);
    let _ = black_box((size.len(), size.is_empty()));
    if let Ok(kek) = AesKek::new(black_box(&key_wrap::AES_192), &[0x5a; 24]) {
        let _ = black_box(kek.block_cipher_id());
    }
    let data = [0x5au8; 300];
    let nonce = Nonce::assume_unique_for_key(black_box([0; aead::NONCE_LEN]));
    let _ = black_box(Nonce::try_assume_unique_for_key(opaque_slice(&data)).is_ok());
    black_box(nonce);
    black_box(Nonce::from(black_box(&[0x5au8; 16])));
    black_box(Nonce::from(black_box(&[7u32; 3])));
}

fn exercise_kem() {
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

fn exercise_hpke() {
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

fn exercise_pqdsa() {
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

fn exercise_kdf() {
    use tachyon_crypto::kdf::{
        self, KbkdfCtrHmacAlgorithmId as Kb, SskdfDigestAlgorithmId as Sd,
        SskdfHmacAlgorithmId as Sh,
    };
    use tachyon_crypto::tls_prf;
    let data = [0x5au8; 300];
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(137))
        .unwrap_or_default();
    for (kb, sd, sh) in [
        (Kb::Sha224, Sd::Sha224, Sh::Sha224),
        (Kb::Sha256, Sd::Sha256, Sh::Sha256),
        (Kb::Sha384, Sd::Sha384, Sh::Sha384),
        (Kb::Sha512, Sd::Sha512, Sh::Sha512),
        (Kb::Sha512_224, Sd::Sha512_224, Sh::Sha512_224),
        (Kb::Sha512_256, Sd::Sha512_256, Sh::Sha512_256),
        (Kb::Sha3_224, Sd::Sha3_224, Sh::Sha3_224),
        (Kb::Sha3_256, Sd::Sha3_256, Sh::Sha3_256),
        (Kb::Sha3_384, Sd::Sha3_384, Sh::Sha3_384),
        (Kb::Sha3_512, Sd::Sha3_512, Sh::Sha3_512),
    ] {
        if let Some(alg) = kdf::get_kbkdf_ctr_hmac_algorithm(black_box(kb)) {
            let _ = black_box(alg.id());
            let _ = black_box(kdf::kbkdf_ctr_hmac(
                alg,
                opaque_slice(&data),
                opaque_slice(&data),
                out,
            ));
        }
        if let Some(alg) = kdf::get_sskdf_digest_algorithm(black_box(sd)) {
            let _ = black_box(alg.id());
            let _ = black_box(kdf::sskdf_digest(
                alg,
                opaque_slice(&data),
                opaque_slice(&data),
                out,
            ));
        }
        if let Some(alg) = kdf::get_sskdf_hmac_algorithm(black_box(sh)) {
            let _ = black_box(alg.id());
            let _ = black_box(kdf::sskdf_hmac(
                alg,
                opaque_slice(&data),
                opaque_slice(&data),
                opaque_slice(&data),
                out,
            ));
        }
    }
    for alg in [&tls_prf::P_SHA256, &tls_prf::P_SHA384, &tls_prf::P_SHA512] {
        let secret = || tls_prf::Secret::new(black_box(alg), opaque_slice(&data));
        if let Ok(s) = secret() {
            let derived = s.derive(opaque_len(&data, 13), opaque_slice(&data), black_box(48));
            let _ = black_box(derived.map(<[u8; 48]>::try_from));
        }
        if let Ok(s) = secret() {
            let _ = black_box(
                s.derive_with_seed_concatination(
                    opaque_len(&data, 13),
                    opaque_len(&data, 32),
                    opaque_len(&data, 32),
                    black_box(137),
                )
                .map(|d| d.as_ref().len()),
            );
        }
    }
}

fn exercise_tls_records() {
    use aead::{TlsProtocolId, TlsRecordOpeningKey, TlsRecordSealingKey};
    let data = [0x5au8; 300];
    let mut out = [0u8; 300];
    let out = black_box(&mut out[..])
        .get_mut(..black_box(137))
        .unwrap_or_default();
    for protocol in [TlsProtocolId::TLS12, TlsProtocolId::TLS13] {
        let algorithm = black_box(&aead::AES_256_GCM);
        let nonce = || Nonce::try_assume_unique_for_key(opaque_len(&data, 12));
        if let Ok(mut key) = TlsRecordSealingKey::new(algorithm, protocol, opaque_len(&data, 32)) {
            let _ = black_box((key.algorithm(), key.tls_protocol_id()));
            let mut buffer = Buffer {
                bytes: [0x5a; 400],
                len: black_box(137),
            };
            if let Ok(n) = nonce() {
                let _ = black_box(key.seal_in_place_append_tag(n, Aad::empty(), &mut buffer));
            }
            let mut in_out = data;
            if let Ok(n) = nonce() {
                let _ = black_box(key.seal_in_place_separate_tag(n, Aad::empty(), &mut in_out[..]));
            }
            let mut extra_out = [0u8; 32];
            if let Ok(n) = nonce() {
                let _ = black_box(
                    key.seal_out_of_place_scatter(
                        n,
                        Aad::empty(),
                        opaque_slice(&data),
                        out,
                        opaque_len(&data, 1),
                        black_box(&mut extra_out[..])
                            .get_mut(..black_box(17))
                            .unwrap_or_default(),
                    ),
                );
            }
        }
        if let Ok(key) = TlsRecordOpeningKey::new(algorithm, protocol, opaque_len(&data, 32)) {
            let _ = black_box((key.algorithm(), key.tls_protocol_id()));
            let mut in_out = data;
            if let Ok(n) = nonce() {
                let _ = black_box(key.open_in_place(n, Aad::empty(), &mut in_out[..]).is_ok());
            }
            if let Ok(n) = nonce() {
                let range = black_box(19usize)..;
                let _ = black_box(
                    key.open_within(n, Aad::empty(), &mut in_out[..], range)
                        .is_ok(),
                );
            }
        }
    }
}

fn exercise_cpu() {
    use tachyon_crypto::cpu;
    let _ = black_box(cpu::has_aes_gcm_hardware());
    for (_, backend) in cpu::backends() {
        black_box((backend.name(), backend.accel()));
    }
    for backend in [
        cpu::aes(),
        cpu::ghash(),
        cpu::chacha20(),
        cpu::sha1(),
        cpu::sha256(),
        cpu::sha512(),
        cpu::sha3(),
        cpu::ml_kem(),
        cpu::curves(),
    ] {
        black_box(backend);
    }
}
