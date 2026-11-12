//! Differential: DSA against RustCrypto's `dsa` under RFC 6979 §A.2.2's
//! 2048-bit parameters (`N = 256`), for arbitrary private keys and messages:
//!
//! - private keys are valid (in `[1, q - 1]`) for both or neither;
//! - deterministic RFC 6979 signatures with SHA-256 are byte-identical, and
//!   RustCrypto verifies the public API's hedged ones;
//! - a signature and message with arbitrary bits flipped verify for both or
//!   neither.
//!
//! Arbitrary bytes as an X.509 key must fail without panicking.

#![no_main]

use dsa::BoxedUint;
use dsa::signature::{Signer as _, Verifier as _};
use glomar::digest;
use glomar::signature::{DsaKeyPair, DsaParameters, DsaPublicKey, DsaSignatureFormat};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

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
const N: usize = 32;
const P_BITS: u32 = 2048;
const Q_BITS: u32 = 256;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `be` at `bits` of precision: crypto-bigint asserts that operands match.
fn uint(be: &[u8], bits: u32) -> BoxedUint {
    BoxedUint::from_be_slice(be, bits).unwrap()
}

/// `x`, `N` bytes big-endian.
fn fixed(x: &BoxedUint) -> [u8; N] {
    let bytes = x.to_be_bytes_trimmed_vartime();
    let mut out = [0; N];
    out[N - bytes.len()..].copy_from_slice(&bytes);
    out
}

/// The parameters for both sides, checked once.
fn domain() -> &'static (DsaParameters, dsa::Components) {
    static DOMAIN: OnceLock<(DsaParameters, dsa::Components)> = OnceLock::new();
    DOMAIN.get_or_init(|| {
        let (p, q, g) = (hex(P), hex(Q), hex(G));
        let theirs =
            dsa::Components::from_components(uint(&p, P_BITS), uint(&q, Q_BITS), uint(&g, P_BITS));
        (DsaParameters::new(&p, &q, &g).unwrap(), theirs.unwrap())
    })
}

fn theirs_signature(sig: &[u8]) -> Option<dsa::Signature> {
    let (r, s) = sig.split_at(N);
    dsa::Signature::from_components(uint(r, Q_BITS), uint(s, Q_BITS))
}

fuzz_target!(|input: ([u8; N], Vec<u8>, Vec<u8>)| {
    let (x, msg, flips) = input;
    let _ = DsaPublicKey::from_der(&flips);

    let (params, components) = domain();
    let ours = DsaKeyPair::from_private_key(params.clone(), &x, None);
    let y = ours
        .as_ref()
        .map_or_else(|_| vec![2], |k| k.public_key().y().to_vec());
    let verifying_key = dsa::VerifyingKey::from_components(components.clone(), uint(&y, P_BITS));
    let theirs = verifying_key
        .as_ref()
        .ok()
        .cloned()
        .and_then(|vk| dsa::SigningKey::from_components(vk, uint(&x, Q_BITS)).ok());
    assert_eq!(ours.is_ok(), theirs.is_some(), "private key validity");
    let (Ok(ours), Some(theirs), Ok(verifying_key)) = (ours, theirs, verifying_key) else {
        return;
    };

    let digest = digest::digest(&digest::SHA256, &msg);
    let (mut r, mut s) = ([0u8; N], [0u8; N]);
    assert!(glomar::fuzzing::dsa_sign_deterministic(
        &ours, &digest, &mut r, &mut s
    ));
    let expected = theirs.sign(&msg);
    assert_eq!(
        (r, s),
        (fixed(expected.r()), fixed(expected.s())),
        "RFC 6979"
    );

    let hedged = ours
        .sign(&digest::SHA256, &msg, DsaSignatureFormat::Fixed)
        .unwrap();
    let hedged = theirs_signature(hedged.as_ref()).unwrap();
    assert!(verifying_key.verify(&msg, &hedged).is_ok(), "hedged");

    let (mut sig, mut bent_msg) = ([r, s].concat(), msg.clone());
    sig.iter_mut().zip(&flips).for_each(|(b, f)| *b ^= f);
    let msg_flips = flips.get(sig.len()..).unwrap_or_default();
    bent_msg
        .iter_mut()
        .zip(msg_flips)
        .for_each(|(b, f)| *b ^= f);
    let ours_ok = ours
        .public_key()
        .verify(&digest::SHA256, &bent_msg, DsaSignatureFormat::Fixed, &sig)
        .is_ok();
    let theirs_ok =
        theirs_signature(&sig).is_some_and(|sig| verifying_key.verify(&bent_msg, &sig).is_ok());
    assert_eq!(ours_ok, theirs_ok, "verification of a flipped signature");
});
