//! No secret survives in dead stack after a public call returns.
//!
//! Each case paints the stack, runs one call and scans what it left below the
//! caller for 16-byte windows of the secrets. Results stay in the slot the call
//! wrote, as moving them is a copy no library can wipe (see
//! `glomar::with_scrubbed_stack`). Debug builds keep every move, so this only
//! means anything optimised.

#![cfg(all(target_arch = "x86_64", target_os = "linux", not(debug_assertions)))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "a test, which reads its own stack"
)]

use glomar::encoding::{AsBigEndian, AsDer, AsRawBytes, EcPrivateKeyBin, PqdsaPrivateKeyRaw};
use glomar::error::Unspecified;
use glomar::rand::SystemRandom;
use glomar::rsa::{
    KeyPair as RsaKeyPair, KeySize, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey,
    OaepPublicEncryptingKey, PrivateDecryptingKey,
};
use glomar::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    ECDSA_P521_SHA512_FIXED_SIGNING, EcdsaKeyPair, Ed448KeyPair, Ed25519KeyPair, KeyPair,
    ML_DSA_44_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair, RSA_PSS_SHA256, SLH_DSA_SHA2_128F_SIGNING,
};
use glomar::{aead, agreement, cipher, cmac, gmac, hkdf, hmac, hpke, kem, key_wrap, kmac, tls_prf};
use std::collections::HashMap;
use std::hint::black_box;

const REGION: usize = 1 << 20;
/// Holds [`Scan`]'s own frames, clear of the case's.
const GAP: usize = 1 << 13;
const WINDOW: usize = 16;

#[inline(never)]
fn stack_pointer() -> usize {
    let sp: usize;
    #[allow(unsafe_code, reason = "reads the stack pointer")]
    // SAFETY: copies one register.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    sp
}

/// The `REGION` bytes below `GAP`, which the thread's stack has mapped.
fn region(top: usize) -> impl Iterator<Item = *mut u8> {
    let base = top - GAP - REGION;
    (0..REGION).map(move |i| (base + i) as *mut u8)
}

#[inline(never)]
fn paint(top: usize) {
    for byte in region(top) {
        #[allow(unsafe_code, reason = "zeroes dead stack")]
        // SAFETY: the region is mapped, and below every live frame.
        unsafe {
            byte.write_volatile(0);
        }
    }
}

#[inline(never)]
fn dump(top: usize) -> Vec<u8> {
    region(top)
        .map(|byte| {
            #[allow(unsafe_code, reason = "reads dead stack")]
            // SAFETY: as in `paint`; every byte was painted.
            unsafe {
                byte.read_volatile()
            }
        })
        .collect()
}

#[inline(never)]
fn below_gap(call: impl FnOnce()) {
    let mut gap = [0u8; GAP];
    black_box(&mut gap);
    call();
    black_box(&gap);
}

#[derive(Default)]
struct Scan(Vec<String>);

impl Scan {
    fn check(&mut self, case: &str, secrets: &[(&'static str, &[u8])], call: impl FnOnce()) {
        let memory = left_behind(call);
        self.report(case, &memory, secrets);
    }

    fn report(&mut self, case: &str, memory: &[u8], secrets: &[(&'static str, &[u8])]) {
        let mut needles = HashMap::new();
        for &(name, secret) in secrets {
            let reversed: Vec<u8> = secret.iter().rev().copied().collect();
            for window in secret.windows(WINDOW).chain(reversed.windows(WINDOW)) {
                needles.insert(<[u8; WINDOW]>::try_from(window).unwrap(), name);
            }
        }
        let mut hits: HashMap<&str, usize> = HashMap::new();
        for window in memory.windows(WINDOW) {
            if let Some(name) = needles.get(window) {
                *hits.entry(name).or_default() += 1;
            }
        }
        if !hits.is_empty() {
            self.0.push(format!("{case}: {hits:?}"));
        }
    }
}

fn left_behind(call: impl FnOnce()) -> Vec<u8> {
    let top = stack_pointer();
    paint(top);
    below_gap(call);
    dump(top)
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

fn kem_cases(scan: &mut Scan, alg: &'static kem::Algorithm) {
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

    // A hybrid stores its seed; ML-KEM `dk_PKE || ek || H(ek) || z`.
    let (dk_pke, z) = match stored.len().checked_sub(public_len + 64) {
        Some(len) => (&stored[..len], &stored[stored.len() - 32..]),
        None => (&stored[..], &stored[..]),
    };
    let keys = [("seed", &seed[..]), ("dk_PKE", dk_pke), ("z", z)];
    let with_secret = [("shared secret", &secret[..]), keys[0], keys[1], keys[2]];

    scan.check(&format!("{id} from_seed"), &keys, || {
        black_box(&kem::DecapsulationKey::from_seed(alg, &seed));
    });
    scan.check(&format!("{id} new"), &keys, || {
        black_box(&kem::DecapsulationKey::new(alg, &stored));
    });
    scan.check(&format!("{id} export"), &keys, || {
        black_box(&key.key_bytes());
        black_box(&key.seed_bytes());
    });
    scan.check(&format!("{id} decapsulate"), &with_secret, || {
        black_box(&key.decapsulate(kem::Ciphertext::from(&ciphertext[..])));
    });
    scan.check(&format!("{id} decapsulate forged"), &keys, || {
        black_box(&key.decapsulate(kem::Ciphertext::from(&forged[..])));
    });

    let mut fresh = Vec::new();
    let memory = left_behind(|| {
        let key = kem::DecapsulationKey::generate(alg);
        let seed = black_box(&key).as_ref().unwrap().seed_bytes();
        fresh = seed.as_ref().unwrap().as_ref().to_vec();
    });
    scan.report(&format!("{id} generate"), &memory, &[("seed", &fresh)]);

    let mut fresh = Vec::new();
    let memory = left_behind(|| {
        let encapsulated = ek.encapsulate();
        fresh = black_box(&encapsulated)
            .as_ref()
            .unwrap()
            .1
            .as_ref()
            .to_vec();
    });
    scan.report(
        &format!("{id} encapsulate"),
        &memory,
        &[("shared secret", &fresh)],
    );
}

fn eddsa_cases(scan: &mut Scan) {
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
    scan.check("Ed25519 export", &secrets, || {
        black_box(&key.to_pkcs8());
        black_box(&key.seed());
    });
    scan.check("Ed25519 sign", &secrets, || {
        black_box(&key.sign(msg));
    });
    let mut fresh = Vec::new();
    let memory = left_behind(|| {
        let document = Ed25519KeyPair::generate_pkcs8(&rng);
        fresh = black_box(&document).as_ref().unwrap().as_ref().to_vec();
    });
    scan.report(
        "Ed25519 generate_pkcs8",
        &memory,
        &[("seed", &fresh[16..48])],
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

fn ecdsa_cases(scan: &mut Scan) {
    let rng = SystemRandom::new();
    for (name, alg) in [
        ("P-256", &ECDSA_P256_SHA256_FIXED_SIGNING),
        ("P-384", &ECDSA_P384_SHA384_FIXED_SIGNING),
        ("P-521", &ECDSA_P521_SHA512_FIXED_SIGNING),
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

fn pq_signature_cases(scan: &mut Scan) {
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

fn rsa_cases(scan: &mut Scan) {
    let rng = SystemRandom::new();
    let key = Box::new(RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
    let pkcs8: glomar::encoding::Pkcs8V1Der<'_> = key.as_der().unwrap();
    let parts = rsa_private_parts(pkcs8.as_ref());
    let secrets: Vec<(&str, &[u8])> = parts.iter().map(|part| ("private", &part[..])).collect();
    let mut signature = vec![0; key.public_modulus_len()];
    scan.check("RSA from_pkcs8", &secrets, || {
        black_box(&RsaKeyPair::from_pkcs8(pkcs8.as_ref()));
    });
    scan.check("RSA sign", &secrets, || {
        black_box(&key.sign(&RSA_PSS_SHA256, &rng, b"stack residue", &mut signature));
    });
    scan.check("RSA export", &secrets, || {
        let exported: Result<glomar::encoding::Pkcs8V1Der<'_>, Unspecified> = key.as_der();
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

fn agreement_cases(scan: &mut Scan) {
    for (name, alg) in [
        ("X25519", &agreement::X25519),
        ("X448", &agreement::X448),
        ("ECDH P-256", &agreement::ECDH_P256),
        ("ECDH P-384", &agreement::ECDH_P384),
        ("ECDH P-521", &agreement::ECDH_P521),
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
            AsBigEndian::<glomar::encoding::Curve25519SeedBin<'_>>::as_be_bytes(&*key)
                .map(|b| b.as_ref().to_vec()),
            AsBigEndian::<glomar::encoding::Curve448SeedBin<'_>>::as_be_bytes(&*key)
                .map(|b| b.as_ref().to_vec()),
        ] {
            scalar = scalar.or(bytes.ok());
        }
        let scalar = scalar.unwrap();
        let secrets = [("scalar", &scalar[..]), ("shared secret", &shared[..])];
        scan.check(&format!("{name} from_private_key"), &secrets, || {
            black_box(&agreement::PrivateKey::from_private_key(alg, &scalar));
        });
        scan.check(&format!("{name} agree"), &secrets, || {
            black_box(&agreement::agree(&key, &peer, Unspecified, |_| Ok(())));
        });
        scan.check(&format!("{name} compute_public_key"), &secrets, || {
            black_box(&key.compute_public_key());
        });
    }
}

fn symmetric_cases(scan: &mut Scan) {
    let key = random_bytes(32);
    let secrets = [("key", &key[..])];
    for (name, alg) in [
        ("AES-256-GCM", &aead::AES_256_GCM),
        ("ChaCha20-Poly1305", &aead::CHACHA20_POLY1305),
    ] {
        scan.check(&format!("{name} key"), &secrets, || {
            black_box(&aead::UnboundKey::new(alg, &key));
        });
    }
    scan.check("AES cipher key", &secrets, || {
        black_box(&cipher::UnboundCipherKey::new(&cipher::AES_256, &key));
    });
    scan.check("AES-CMAC key", &secrets, || {
        black_box(&cmac::Key::new(cmac::AES_256, &key));
    });
    scan.check("AES-GMAC key", &secrets, || {
        black_box(&gmac::Key::new(gmac::AES_256, &key));
    });
    scan.check("AES key wrap key", &secrets, || {
        black_box(&key_wrap::KeyEncryptionKey::new(&key_wrap::AES_256, &key));
    });
    scan.check("KMAC key", &secrets, || {
        black_box(&kmac::Key::new(&kmac::KMAC256, &key, b""));
    });
    scan.check("TLS PRF", &secrets, || {
        black_box(&tls_prf::Secret::new(&tls_prf::P_SHA256, &key));
    });
    scan.check("HMAC key", &secrets, || {
        black_box(&hmac::Key::new(hmac::HMAC_SHA256, &key));
    });
    scan.check("HKDF extract", &secrets, || {
        black_box(&hkdf::Salt::new(hkdf::HKDF_SHA256, b"salt").extract(&key));
    });
}

fn hpke_cases(scan: &mut Scan) {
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
}

#[test]
fn no_secret_survives_in_dead_stack() {
    let run = || {
        let mut scan = Scan::default();
        for alg in [
            &kem::ML_KEM_512,
            &kem::ML_KEM_768,
            &kem::ML_KEM_1024,
            &kem::X_WING,
            &kem::ML_KEM_768_P256,
            &kem::ML_KEM_1024_P384,
        ] {
            kem_cases(&mut scan, alg);
        }
        eddsa_cases(&mut scan);
        ecdsa_cases(&mut scan);
        pq_signature_cases(&mut scan);
        rsa_cases(&mut scan);
        agreement_cases(&mut scan);
        symmetric_cases(&mut scan);
        hpke_cases(&mut scan);
        assert!(scan.0.is_empty(), "\n{}", scan.0.join("\n"));
    };
    let thread = std::thread::Builder::new().stack_size(16 << 20);
    thread.spawn(run).unwrap().join().unwrap();
}

/// What `with_scrubbed_stack` is for: the attacker's dump holds no copy of a
/// key the caller moved to the heap.
#[test]
fn scrubbed_load_leaves_no_copy() {
    let run = || {
        let stored = kem::DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
        let stored = stored.key_bytes().unwrap().as_ref().to_vec();
        let mut scan = Scan::default();
        scan.check("load", &[("dk_PKE", &stored[..384 * 3])], || {
            let key = glomar::with_scrubbed_stack(|| {
                kem::DecapsulationKey::new(&kem::ML_KEM_768, &stored).map(Box::new)
            });
            black_box(&key.unwrap());
        });
        assert!(scan.0.is_empty(), "\n{}", scan.0.join("\n"));
    };
    let thread = std::thread::Builder::new().stack_size(16 << 20);
    thread.spawn(run).unwrap().join().unwrap();
}
