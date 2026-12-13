//! The legacy algorithms against `RustCrypto` (`md-5`, `ripemd`, `camellia`,
//! `twofish`, `des`, `cast5`, `idea`, `blowfish`, `dsa`); ring and aws-lc-rs
//! have none of them. MD5 and RIPEMD-160 one-shot, Camellia-256 and
//! Twofish-256 in CFB128 and 3DES, CAST5, IDEA and Blowfish in CFB64
//! (OpenPGP's mode), Blowfish's key setup, DSA with RFC 6979 §A.2.2's
//! 2048-bit key and SHA-256, and ElGamal (glomar only, no `RustCrypto`
//! crate) with that key, which is an ElGamal key too. ARIA-256 and SEED in
//! CTR, glomar only.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;

use cfb_mode::cipher::{BlockCipherEncrypt, InnerIvInit as _, KeyInit};
use common::{Group, SIZES, bytes, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use glomar::cipher::{DecryptingKey, EncryptingKey, EncryptionContext, UnboundCipherKey};
use glomar::signature::{DsaKeyPair, DsaParameters, DsaSignatureFormat};
use sha2::Digest as _;
use std::hint::black_box;

const P: &str = concat!(
    "9db6fb5951b66bb6fe1e140f1d2ce5502374161fd6538df1648218642f0b5c48",
    "c8f7a41aadfa187324b87674fa1822b00f1ecf8136943d7c55757264e5a1a44f",
    "fe012e9936e00c1d3e9310b01c7d179805d3058b2a9f4bb6f9716bfe6117c6b5",
    "b3cc4d9be341104ad4a80ad6c94e005f4b993e14f091eb51743bf33050c38de2",
    "35567e1b34c3d6a5c0ceaa1a0f368213c3d19843d0b4b09dcb9fc72d39c8de41",
    "f1bf14d4bb4563ca28371621cad3324b6a2d392145bebfac748805236f5ca2fe",
    "92b871cd8f9c36d3292b5509ca8caa77a2adfc7bfd77dda6f71125a7456fea15",
    "3e433256a2261c6a06ed3693797e7995fad5aabbcfbe3eda2741e375404ae25b",
);
const Q: &str = "f2c3119374ce76c9356990b465374a17f23f9ed35089bd969f61c6dde9998c1f";
const G: &str = concat!(
    "5c7ff6b06f8f143fe8288433493e4769c4d988ace5be25a0e24809670716c613",
    "d7b0cee6932f8faa7c44d2cb24523da53fbe4f6ec3595892d1aa58c4328a06c4",
    "6a15662e7eaa703a1decf8bbb2d05dbe2eb956c142a338661d10461c0d135472",
    "085057f3494309ffa73c611f78b32adbb5740c361c9f35be90997db2014e2ef5",
    "aa61782f52abeb8bd6432c4dd097bc5423b285dafb60dc364e8161f4a2a35aca",
    "3a10b1c4d203cc76a470a33afdcbdd92959859abd8b56e1725252d78eac66e71",
    "ba9ae3f1dd2487199874393cd4d832186800654760e1e34c09e4d155179f9ec0",
    "dc4473f996bdce6eed1cabed8b6f116f7ad9cf505df0f998e34ab27514b0ffe7",
);
const X: &str = "69c7548c21d0dfea6b9a51c9ead4e27c33d3b3f180316e5bcab92c933f0e4dbc";

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn dsa_key() -> DsaKeyPair {
    let params = DsaParameters::new(&hex(P), &hex(Q), &hex(G)).unwrap();
    DsaKeyPair::from_private_key(params, &hex(X), None).unwrap()
}

fn hashes(c: &mut Criterion) {
    let mut group = common::group(c, "Legacy hashing");
    for size in SIZES {
        let msg = random_vec(size);
        group.throughput(bytes(size));
        let mut bench = |name: &str, f: &dyn Fn(&[u8]) -> Vec<u8>| {
            group.bench_function(BenchmarkId::new(name, size), |b| {
                b.iter(|| f(black_box(&msg)));
            });
        };
        if should_run("glomar") {
            use glomar::digest::{MD5_FOR_LEGACY_USE_ONLY, RIPEMD160, digest};
            bench("MD5/Glomar", &|m| {
                digest(&MD5_FOR_LEGACY_USE_ONLY, m).as_ref().to_vec()
            });
            bench("RIPEMD-160/Glomar", &|m| {
                digest(&RIPEMD160, m).as_ref().to_vec()
            });
        }
        if should_run("rustcrypto") {
            bench("MD5/RustCrypto", &|m| md5::Md5::digest(m).to_vec());
            bench("RIPEMD-160/RustCrypto", &|m| {
                ripemd::Ripemd160::digest(m).to_vec()
            });
        }
    }
    group.finish();
}

fn ciphers(c: &mut Criterion) {
    let mut group = common::group(c, "Legacy ciphers");
    let key = random::<32>();
    let iv = random::<16>();
    let iv64 = random::<8>();
    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));
        if should_run("glomar") {
            for (name, algorithm) in [
                ("Camellia-256-CFB/Glomar", &glomar::cipher::CAMELLIA_256),
                ("Twofish-256-CFB/Glomar", &glomar::cipher::TWOFISH_256),
            ] {
                let unbound = UnboundCipherKey::new(algorithm, &key).unwrap();
                let encrypting = EncryptingKey::cfb128(unbound).unwrap();
                group.bench_function(BenchmarkId::new(name, size), |b| {
                    b.iter(|| {
                        let context = EncryptionContext::Iv128(iv.into());
                        encrypting.less_safe_encrypt(black_box(&mut buf), context)
                    });
                });
            }
            // CTR runs blocks in parallel, so it shows the vector tiers.
            for (name, algorithm) in [
                ("ARIA-256-CTR/Glomar", &glomar::cipher::ARIA_256),
                ("SEED-CTR/Glomar", &glomar::cipher::SEED),
            ] {
                let unbound =
                    UnboundCipherKey::new(algorithm, key.get(..algorithm.key_len()).unwrap());
                let encrypting = EncryptingKey::ctr(unbound.unwrap()).unwrap();
                group.bench_function(BenchmarkId::new(name, size), |b| {
                    b.iter(|| {
                        let context = EncryptionContext::Iv128(iv.into());
                        encrypting.less_safe_encrypt(black_box(&mut buf), context)
                    });
                });
            }
            // CFB decryption runs blocks in parallel, so it shows the vector tiers.
            let unbound = UnboundCipherKey::new(&glomar::cipher::TWOFISH_256, &key).unwrap();
            let decrypting = DecryptingKey::cfb128(unbound).unwrap();
            group.bench_function(
                BenchmarkId::new("Twofish-256-CFB-decrypt/Glomar", size),
                |b| {
                    b.iter(|| {
                        let context = EncryptionContext::Iv128(iv.into());
                        decrypting
                            .decrypt(black_box(&mut buf), context.into())
                            .map(|plain| plain.len())
                    });
                },
            );
            for (name, algorithm) in [
                (
                    "3DES-CFB/Glomar",
                    &glomar::cipher::DES_EDE3_FOR_LEGACY_USE_ONLY,
                ),
                (
                    "CAST5-CFB/Glomar",
                    &glomar::cipher::CAST5_128_FOR_LEGACY_USE_ONLY,
                ),
                (
                    "IDEA-CFB/Glomar",
                    &glomar::cipher::IDEA_128_FOR_LEGACY_USE_ONLY,
                ),
                (
                    "Blowfish-CFB/Glomar",
                    &glomar::cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY,
                ),
            ] {
                let unbound =
                    UnboundCipherKey::new(algorithm, key.get(..algorithm.key_len()).unwrap());
                let encrypting = EncryptingKey::cfb64(unbound.unwrap()).unwrap();
                group.bench_function(BenchmarkId::new(name, size), |b| {
                    b.iter(|| {
                        let context = EncryptionContext::Iv64(iv64.into());
                        encrypting.less_safe_encrypt(black_box(&mut buf), context)
                    });
                });
            }
        }
        if should_run("rustcrypto") {
            rustcrypto_cfb::<camellia::Camellia256>(
                &mut group,
                "Camellia-256",
                &key,
                &iv,
                &mut buf,
            );
            rustcrypto_cfb::<twofish::Twofish>(&mut group, "Twofish-256", &key, &iv, &mut buf);
            let key64 = |len| key.get(..len).unwrap();
            rustcrypto_cfb::<des::TdesEde3>(&mut group, "3DES", key64(24), &iv64, &mut buf);
            rustcrypto_cfb::<cast5::Cast5>(&mut group, "CAST5", key64(16), &iv64, &mut buf);
            rustcrypto_cfb::<idea::Idea>(&mut group, "IDEA", key64(16), &iv64, &mut buf);
            rustcrypto_cfb::<blowfish::Blowfish>(
                &mut group,
                "Blowfish",
                key64(16),
                &iv64,
                &mut buf,
            );
        }
    }
    group.finish();
}

/// Blowfish's key setup: 521 encryptions, its S-boxes read in constant time.
fn blowfish_key(c: &mut Criterion) {
    let mut group = common::group(c, "Blowfish key setup");
    let key = random::<16>();
    if should_run("glomar") {
        group.bench_function("Glomar", |b| {
            b.iter(|| {
                UnboundCipherKey::new(
                    &glomar::cipher::BLOWFISH_128_FOR_LEGACY_USE_ONLY,
                    black_box(&key),
                )
            });
        });
    }
    if should_run("rustcrypto") {
        group.bench_function("RustCrypto", |b| {
            b.iter(|| <blowfish::Blowfish as KeyInit>::new_from_slice(black_box(&key)));
        });
    }
    group.finish();
}

/// Full-block CFB encryption with `C`, keyed once: only the IV is set per
/// run.
fn rustcrypto_cfb<C: BlockCipherEncrypt + KeyInit + Clone>(
    group: &mut Group<'_>,
    name: &str,
    key: &[u8],
    iv: &[u8],
    buf: &mut [u8],
) {
    let cipher = C::new_from_slice(key).unwrap();
    let id = BenchmarkId::new(format!("{name}-CFB/RustCrypto"), buf.len());
    group.bench_function(id, |b| {
        b.iter(|| {
            let encryptor = cfb_mode::Encryptor::<C>::inner_iv_slice_init(cipher.clone(), iv);
            encryptor.unwrap().encrypt(black_box(&mut *buf));
        });
    });
}

fn dsa(c: &mut Criterion) {
    let mut group = common::group(c, "DSA-2048-256");
    let msg = random::<32>();
    let key = dsa_key();
    let y = key.public_key().y();
    if should_run("glomar") {
        let fixed = DsaSignatureFormat::Fixed;
        let sha256 = &glomar::digest::SHA256;
        let sig = key.sign(sha256, &msg, fixed).unwrap();
        let public = key.public_key();
        public.verify(sha256, &msg, fixed, sig.as_ref()).unwrap();
        group.bench_function("Sign/Glomar", |b| {
            b.iter(|| key.sign(sha256, black_box(&msg), fixed));
        });
        group.bench_function("Verify/Glomar", |b| {
            b.iter(|| public.verify(sha256, black_box(&msg), fixed, sig.as_ref()));
        });
    }
    if should_run("rustcrypto") {
        use dsa::signature::{Signer as _, Verifier as _};
        let uint = |be: &[u8], bits| dsa::BoxedUint::from_be_slice(be, bits).unwrap();
        let components = dsa::Components::from_components(
            uint(&hex(P), 2048),
            uint(&hex(Q), 256),
            uint(&hex(G), 2048),
        )
        .unwrap();
        let public = dsa::VerifyingKey::from_components(components, uint(y, 2048)).unwrap();
        let key = dsa::SigningKey::from_components(public.clone(), uint(&hex(X), 256)).unwrap();
        let sig: dsa::Signature = key.sign(&msg);
        public.verify(&msg, &sig).unwrap();
        group.bench_function("Sign/RustCrypto", |b| {
            b.iter(|| -> dsa::Signature { key.sign(black_box(&msg)) });
        });
        group.bench_function("Verify/RustCrypto", |b| {
            b.iter(|| public.verify(black_box(&msg), &sig));
        });
    }
    group.finish();
}

fn elgamal(c: &mut Criterion) {
    let mut group = common::group(c, "ElGamal-2048");
    if should_run("glomar") {
        let y = dsa_key().public_key().y().to_vec();
        let key =
            glomar::elgamal::PrivateKey::from_components(&hex(P), &hex(G), &y, &hex(X)).unwrap();
        let public = key.public_key();
        let session_key = random::<35>();
        let (mut c1, mut c2) = ([0; 256], [0; 256]);
        let mut plaintext = [0; 256];
        public.encrypt(&session_key, &mut c1, &mut c2).unwrap();
        group.bench_function("Encrypt/Glomar", |b| {
            b.iter(|| public.encrypt(black_box(&session_key), &mut c1, &mut c2));
        });
        group.bench_function("Decrypt/Glomar", |b| {
            b.iter(|| {
                key.decrypt(black_box(&c1), &c2, &mut plaintext)
                    .map(|m| m.len())
            });
        });
    }
    group.finish();
}

criterion_group!(benches, hashes, ciphers, blowfish_key, dsa, elgamal);
criterion_main!(benches);
