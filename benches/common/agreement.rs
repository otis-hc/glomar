//! One side of an ephemeral key agreement, shared by the curve benches:
//! generate a key, compute its public key, agree with a fixed peer.

#![allow(unused_macros, reason = "each bench uses a subset")]

/// Through `$krate`'s `ring` 0.17-shaped agreement API.
macro_rules! agree {
    ($group:ident, $name:literal, $krate:ident :: $alg:ident) => {{
        use $krate::agreement::{EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral, $alg};
        let rng = $krate::rand::SystemRandom::new();
        let peer = EphemeralPrivateKey::generate(&$alg, &rng)
            .unwrap()
            .compute_public_key()
            .unwrap();
        let peer = UnparsedPublicKey::new(&$alg, peer.as_ref());
        $group.bench_function($name, |b| {
            b.iter(|| {
                let key = EphemeralPrivateKey::generate(&$alg, &rng).unwrap();
                let public = key.compute_public_key().unwrap();
                let shared = agree_ephemeral(key, &peer, |s| s.first().copied()).unwrap();
                (public, shared)
            });
        });
    }};
}

/// As [`agree`], through aws-lc-rs, which keeps `ring` 0.16's
/// `agree_ephemeral` with an error value.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! agree_aws_lc {
    ($group:ident, $name:literal, $alg:ident) => {{
        use aws_lc_rs::agreement::{EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral, $alg};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let peer = EphemeralPrivateKey::generate(&$alg, &rng)
            .unwrap()
            .compute_public_key()
            .unwrap();
        let peer = UnparsedPublicKey::new(&$alg, peer.as_ref());
        $group.bench_function($name, |b| {
            b.iter(|| {
                let key = EphemeralPrivateKey::generate(&$alg, &rng).unwrap();
                let public = key.compute_public_key().unwrap();
                let shared = agree_ephemeral(key, &peer, (), |s| Ok(s.first().copied())).unwrap();
                (public, shared)
            });
        });
    }};
}
