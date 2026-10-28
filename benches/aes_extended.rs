//! AES-256 in every mode the `aes` bench leaves out: CCM, OCB, SIV, the
//! SP 800-38A cipher modes, XTS, CMAC, GMAC and key wrap. Against aws-lc-rs
//! (cipher modes, CMAC, KW) and `RustCrypto`'s `ccm`, `ocb3` and `aes-siv`;
//! ring has none of them.

#![allow(
    clippy::unwrap_used,
    reason = "benches report setup failure by panicking"
)]

mod common;
#[macro_use]
#[path = "common/aead.rs"]
mod aead;

use common::{Group, SIZES, bytes, group, random, random_vec, should_run};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Encrypts `$buf` in place through `$krate`'s `aws-lc-rs`-shaped cipher API,
/// with a fixed context so the OS RNG stays out of the measurement.
macro_rules! encrypt {
    ($group:ident, $name:expr, $krate:ident :: $alg:ident, $mode:ident, $key:expr, $buf:ident, $($ctx:tt)+) => {{
        use $krate::cipher::{EncryptingKey, EncryptionContext, UnboundCipherKey};
        let key = EncryptingKey::$mode(UnboundCipherKey::new(&$krate::cipher::$alg, $key).unwrap())
            .unwrap();
        $group.bench_function(BenchmarkId::new($name, $buf.len()), |b| {
            b.iter(|| {
                key.less_safe_encrypt(black_box(&mut *$buf), EncryptionContext::$($ctx)+)
            });
        });
    }};
}

/// CTR, CBC, CFB128 and ECB, plus CMAC, which both providers share.
macro_rules! shared {
    ($group:ident, $provider:literal, $krate:ident, $key:expr, $buf:ident) => {{
        encrypt!(
            $group,
            concat!("CTR/", $provider),
            $krate::AES_256,
            ctr,
            $key,
            $buf,
            Iv128([0; 16].into())
        );
        encrypt!(
            $group,
            concat!("CBC/", $provider),
            $krate::AES_256,
            cbc,
            $key,
            $buf,
            Iv128([0; 16].into())
        );
        encrypt!(
            $group,
            concat!("CFB128/", $provider),
            $krate::AES_256,
            cfb128,
            $key,
            $buf,
            Iv128([0; 16].into())
        );
        encrypt!(
            $group,
            concat!("ECB/", $provider),
            $krate::AES_256,
            ecb,
            $key,
            $buf,
            None
        );

        let key = $krate::cmac::Key::new($krate::cmac::AES_256, $key).unwrap();
        $group.bench_function(
            BenchmarkId::new(concat!("CMAC/", $provider), $buf.len()),
            |b| {
                b.iter(|| $krate::cmac::sign(&key, black_box($buf)));
            },
        );
    }};
}

/// Wraps a 256-bit key; the KEK is consumed, so its schedule is measured too.
macro_rules! wrap {
    ($group:ident, $name:literal, $krate:ident, $kek:expr, $plaintext:expr) => {{
        use $krate::key_wrap::{AES_256, AesKek, KeyWrap as _};
        let mut out = [0; 40];
        $group.bench_function(BenchmarkId::new($name, $plaintext.len()), |b| {
            b.iter(|| {
                AesKek::new(&AES_256, $kek)
                    .unwrap()
                    .wrap(black_box($plaintext), &mut out)
                    .is_ok()
            });
        });
    }};
}

struct Keys {
    aes: [u8; 32],
    xts: [u8; 64],
    siv: [u8; 64],
}

fn tachyon(group: &mut Group<'_>, keys: &Keys, buf: &mut Vec<u8>) {
    use tachyon_crypto::{aead::Nonce, gmac};

    seal!(
        group,
        "CCM/Tachyon",
        tachyon_crypto::AES_256_CCM,
        &keys.aes,
        buf
    );
    seal!(
        group,
        "OCB/Tachyon",
        tachyon_crypto::AES_256_OCB,
        &keys.aes,
        buf
    );
    seal!(
        group,
        "SIV-CMAC/Tachyon",
        tachyon_crypto::AES_SIV_CMAC_512,
        &keys.siv,
        buf
    );
    encrypt!(
        group,
        "XTS/Tachyon",
        tachyon_crypto::AES_256_XTS,
        xts,
        &keys.xts,
        buf,
        Iv128([0; 16].into())
    );
    shared!(group, "Tachyon", tachyon_crypto, &keys.aes, buf);

    let key = gmac::Key::new(gmac::AES_256, &keys.aes).unwrap();
    group.bench_function(BenchmarkId::new("GMAC/Tachyon", buf.len()), |b| {
        b.iter(|| gmac::sign(&key, Nonce::assume_unique_for_key([0; 12]), black_box(buf)));
    });
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn aws_lc(group: &mut Group<'_>, keys: &Keys, buf: &mut Vec<u8>) {
    shared!(group, "AwsLc", aws_lc_rs, &keys.aes, buf);
}

fn rustcrypto(group: &mut Group<'_>, keys: &Keys, buf: &mut [u8]) {
    use aes::Aes256;
    use ccm::consts::{U12, U16};

    aead::rustcrypto::<ccm::Ccm<Aes256, U16, U12>>(group, "CCM/RustCrypto", &keys.aes, buf);
    aead::rustcrypto::<ocb3::Ocb3<Aes256>>(group, "OCB/RustCrypto", &keys.aes, buf);
    aead::rustcrypto::<aes_siv::Aes256SivAead>(group, "SIV-CMAC/RustCrypto", &keys.siv, buf);
}

fn bench(c: &mut Criterion) {
    let mut group = group(c, "AES-extended");
    let keys = Keys {
        aes: random(),
        xts: random(),
        siv: random(),
    };

    for size in SIZES {
        let mut buf = random_vec(size);
        group.throughput(bytes(size));

        if should_run("tachyon") {
            tachyon(&mut group, &keys, &mut buf);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if should_run("aws-lc") {
            aws_lc(&mut group, &keys, &mut buf);
        }
        if should_run("rustcrypto") {
            rustcrypto(&mut group, &keys, &mut buf);
        }
    }

    let plaintext = random::<32>();
    group.throughput(bytes(plaintext.len()));
    if should_run("tachyon") {
        wrap!(group, "KW/Tachyon", tachyon_crypto, &keys.aes, &plaintext);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if should_run("aws-lc") {
        wrap!(group, "KW/AwsLc", aws_lc_rs, &keys.aes, &plaintext);
    }

    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
