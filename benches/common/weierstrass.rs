//! ECDSA signing and verification, and `RustCrypto`'s ECDH, shared by the
//! Weierstrass curve benches. Signatures are fixed-length `r || s`.

#![allow(unused_macros, unused_macro_rules, reason = "each bench uses a subset")]

/// Signs and verifies `$msg` through `$krate`'s `ring`-shaped ECDSA API.
macro_rules! ecdsa {
    // ring generates keys only as PKCS#8, and takes an RNG to parse them.
    ($group:ident, "Ring", ring, $signing:ident, $verify:ident, $msg:ident) => {{
        use ring::signature::{$signing, EcdsaKeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&$signing, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&$signing, pkcs8.as_ref(), &rng).unwrap();
        ecdsa!(@bench $group, "Ring", ring, key, $verify, $msg)
    }};
    ($group:ident, $label:literal, $krate:ident, $signing:ident, $verify:ident, $msg:ident) => {{
        let key =
            $krate::signature::EcdsaKeyPair::generate(&$krate::signature::$signing).unwrap();
        ecdsa!(@bench $group, $label, $krate, key, $verify, $msg)
    }};
    (@bench $group:ident, $label:literal, $krate:ident, $key:ident, $verify:ident, $msg:ident) => {{
        use $krate::signature::{$verify, KeyPair as _, UnparsedPublicKey};
        let rng = $krate::rand::SystemRandom::new();
        let sig = $key.sign(&rng, &$msg).unwrap();
        let peer = UnparsedPublicKey::new(&$verify, $key.public_key().as_ref());
        peer.verify(&$msg, sig.as_ref()).unwrap();
        $group.bench_function(concat!("ECDSA-Sign/", $label), |b| {
            b.iter(|| $key.sign(&rng, std::hint::black_box(&$msg)));
        });
        $group.bench_function(concat!("ECDSA-Verify/", $label), |b| {
            b.iter(|| peer.verify(std::hint::black_box(&$msg), sig.as_ref()));
        });
    }};
}

/// ECDH (as `agree!`), RFC 6979 ECDSA signing and verification with
/// `RustCrypto`'s `$curve` crate (`p256`, `k256`, ...).
macro_rules! rustcrypto {
    ($group:ident, $curve:ident, $msg:ident) => {{
        use $curve::ecdsa::signature::{Signer as _, Verifier as _};
        use $curve::ecdsa::{Signature, SigningKey};
        use $curve::elliptic_curve::Generate as _;

        let peer = $curve::SecretKey::generate().public_key();
        $group.bench_function("ECDH/RustCrypto", |b| {
            b.iter(|| {
                let key = $curve::ecdh::EphemeralSecret::generate();
                let public = key.public_key();
                let shared = key.diffie_hellman(&peer);
                (public, shared.raw_secret_bytes().first().copied())
            });
        });

        let key = SigningKey::generate();
        let sig: Signature = key.sign(&$msg);
        let public = *key.verifying_key();
        public.verify(&$msg, &sig).unwrap();
        $group.bench_function("ECDSA-Sign/RustCrypto", |b| {
            b.iter(|| -> Signature { key.sign(std::hint::black_box(&$msg)) });
        });
        $group.bench_function("ECDSA-Verify/RustCrypto", |b| {
            b.iter(|| public.verify(std::hint::black_box(&$msg), &sig));
        });
    }};
}
