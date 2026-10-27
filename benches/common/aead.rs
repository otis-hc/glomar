//! AEAD sealing shared by the AES and ChaCha20-Poly1305 benches.

use crate::common::Group;
use aes_gcm::aead::{AeadInOut, KeyInit};
use criterion::BenchmarkId;
use std::hint::black_box;

/// Seals `$buf` in place through `$krate`'s `ring`-shaped AEAD API.
macro_rules! seal {
    ($group:ident, $name:literal, $krate:ident :: $alg:ident, $key:expr, $buf:ident) => {{
        use $krate::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
        let key = LessSafeKey::new(UnboundKey::new(&$krate::aead::$alg, $key).unwrap());
        $group.bench_function(criterion::BenchmarkId::new($name, $buf.len()), |b| {
            b.iter(|| {
                key.seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key([0; 12]),
                    Aad::empty(),
                    std::hint::black_box($buf.as_mut_slice()),
                )
            });
        });
    }};
}

pub(crate) fn rustcrypto<C: AeadInOut + KeyInit>(
    group: &mut Group<'_>,
    name: &str,
    key: &[u8],
    buf: &mut [u8],
) {
    let cipher = C::new_from_slice(key).unwrap();
    let nonce = aes_gcm::aead::Nonce::<C>::default();
    group.bench_function(BenchmarkId::new(name, buf.len()), |b| {
        b.iter(|| cipher.encrypt_inout_detached(&nonce, &[], black_box(&mut *buf).into()));
    });
}
