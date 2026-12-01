//! RSA, and finite-field DSA, ElGamal and DHE.

use super::{cycled, fold, fold_slice};
use crate::bignum::Modulus;
use crate::curve25519::ed25519::halves;
use crate::digest::{self, SHA256};
use crate::field::{words_from_be, words_to_be};
use crate::platform::dit;
use crate::rsa::crt::{Crt, N_LIMBS, PRIME_LIMBS};

/// RSA signing's secret step (RFC 8017 §5.1.2): both CRT exponentiations,
/// with their Montgomery set-up, Garner's recombination, and blinding's
/// inversion, on odd 1024-bit moduli and exponents made from the secret.
/// Primality does not matter to timing; the key checks and the public
/// self-check are left out. The input is public.
#[inline(never)]
pub(super) fn op_rsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let [s0, s1] = halves(secret);
    let limbs = |seed: &[u8], top: u8, bottom: u8| {
        let mut be = cycled::<128>(seed);
        if let Some((first, rest)) = be.split_first_mut() {
            *first = *first & 0x7f | top;
            if let Some(last) = rest.last_mut() {
                *last |= bottom;
            }
        }
        words_from_be::<PRIME_LIMBS>(&be)
    };
    let (p, q) = (limbs(&s0, 0x80, 1), limbs(&s1, 0x80, 1));
    let (dp, dq, q_inv) = (limbs(&s1, 0, 1), limbs(&s0, 0, 1), limbs(secret, 0, 0));
    let crt = Crt::new([&p, &q], [&dp, &dq], &q_inv, 1024);
    let m = crt.private_op(
        &words_from_be::<N_LIMBS>(&cycled::<256>(public)),
        &dit::enable(),
    );
    let mut out = [0; 256];
    words_to_be(&m.0, &mut out);
    let mut out = fold_slice(&out);
    // Blinding's inversion, of a secret below a secret modulus.
    let modulus = Modulus::new(&p, 1024);
    let (inverse, invertible) = modulus.invert(&modulus.reduce_once(&q));
    fold(&mut out, &be_words(&inverse));
    fold(&mut out, &[invertible.bit()]);
    out
}

fn be_words(x: &[u64]) -> [u8; 32] {
    let mut out = [0; 32];
    for word in x {
        fold(&mut out, &word.to_be_bytes());
    }
    out
}

/// DSA signing (the hedged RFC 6979 nonce, `g^k`, `k^-1` and `s`) with a
/// secret key and noise, and ElGamal decryption (`c1^(p - 1 - x)`, the
/// implicit-rejection key and the padding) with a secret key. Parameters,
/// hash and ciphertext are public.
#[inline(never)]
pub(super) fn op_ffc(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let [x, z] = halves(secret);
    if let Ok(params) = crate::signature::DsaParameters::new(&FFC_P, &FFC_Q, &FFC_G) {
        let mut rs = [0; 64];
        let hash = digest::digest(&SHA256, public);
        crate::signature::dsa::audit_sign(params, &x, &hash, &z, &mut rs);
        fold(&mut out, &rs);
    }
    // Below `p`, whose top byte is nonzero.
    let x = cycled::<255>(secret);
    let (c1, c2) = (cycled::<255>(public), cycled::<200>(public));
    let mut plaintext = [0; 256];
    crate::elgamal::audit_decrypt(&FFC_P, &FFC_G, &x, [&c1[..], &c2[..]], &mut plaintext);
    fold(&mut out, &plaintext);
    out
}

/// Finite-field DH in `ffdhe2048`: key import (its range check's verdict
/// is revealed), `g^x` and `y^x` with a secret short exponent. The peer key
/// is public.
#[inline(never)]
pub(super) fn op_dhe(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    // Below `q`: 29 bytes, ffdhe2048's exponent length.
    let x = secret.get(..29).unwrap_or_default();
    if let Ok(key) = crate::dhe::PrivateKey::from_private_key(&crate::dhe::FFDHE2048, x) {
        if let Ok(y) = key.compute_public_key() {
            fold(&mut out, y.as_ref());
        }
        let peer = cycled::<255>(public);
        if let Ok(z) = key.agree(&peer, |z| {
            let mut folded = [0; 32];
            fold(&mut folded, z);
            folded
        }) {
            fold(&mut out, &z);
        }
    }
    out
}

/// `hazmat::modular` in SRP's client steps, `base^a * (base^u)^x - v`,
/// with secret `base`, `a` and `x` modulo the public 2048-bit `FFC_P`. `u`
/// and `v` are public.
#[inline(never)]
pub(super) fn op_modular(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let Ok(modulus) = crate::hazmat::modular::Modulus::new(&FFC_P) else {
        return out;
    };
    let [a, x] = halves(secret);
    // Below `p`, whose top byte is nonzero.
    let (base, verifier) = (cycled::<255>(secret), cycled::<255>(public));
    let [mut base_a, mut base_u, mut result] = [[0; 256]; 3];
    let steps = modulus.pow(&base, &a, &mut base_a).and_then(|()| {
        modulus.pow(&base, public, &mut base_u)?;
        modulus.pow(&base_u, &x, &mut result)?;
        modulus.mul(&base_a, &result.clone(), &mut result)?;
        modulus.sub(&result.clone(), &verifier, &mut result)
    });
    if steps.is_ok() {
        fold(&mut out, &result);
    }
    out
}

/// RSA decryption's padding checks (RFC 8017 §7.1.2 step 3, §7.2.2 step 3)
/// on a secret block that starts as both schemes require, so the scans run
/// past their first checks. Only the verdict and the message's offset are
/// revealed, as the API does: the timing side of Bleichenbacher's, Manger's
/// and Marvin's attacks. The session-key decoding reveals nothing; implicit
/// rejection, under a secret key, only the offset of its chosen message,
/// which the move of the message into place doesn't reveal either.
#[inline(never)]
pub(super) fn op_rsa_padding(secret: &[u8; 64]) -> [u8; 32] {
    let mut em = cycled::<256>(secret);
    let [first, second, ..] = &mut em;
    (*first, *second) = (0, 2);
    let (pkcs1_valid, pkcs1_start) = crate::rsa::eme::pkcs1_decode(&em);
    let mut session_key = cycled::<32>(secret);
    crate::rsa::eme::pkcs1_decode_session_key(&em, &mut session_key);
    let mut implicit = em;
    let implicit_start =
        crate::rsa::eme::pkcs1_decode_implicit(&mut implicit, &cycled(&secret[3..]));
    // The result's move into place, by the secret offset.
    crate::rsa::eme::shift_out(&mut implicit, implicit_start);
    let (oaep_valid, oaep_start) = crate::rsa::eme::oaep_decode(&SHA256, b"", &mut em);
    let mut out = fold_slice(&em);
    fold(&mut out, &session_key);
    fold(&mut out, &implicit);
    fold(&mut out, &implicit_start.to_le_bytes()[..2]);
    // Offsets are below 2^16; folding whole `usize`s gets vectorised.
    let ([p0, p1, ..], [o0, o1, ..]) = (pkcs1_start.to_le_bytes(), oaep_start.to_le_bytes());
    fold(
        &mut out,
        &[pkcs1_valid.bit(), oaep_valid.bit(), p0, p1, o0, o1],
    );
    out
}

/// RFC 6979 §A.2.2's 2048-bit DSA parameters, an ElGamal group too.
const FFC_P: [u8; 256] = crate::field::hex(concat!(
    "9db6fb5951b66bb6fe1e140f1d2ce5502374161fd6538df1648218642f0b5c48",
    "c8f7a41aadfa187324b87674fa1822b00f1ecf8136943d7c55757264e5a1a44f",
    "fe012e9936e00c1d3e9310b01c7d179805d3058b2a9f4bb6f9716bfe6117c6b5",
    "b3cc4d9be341104ad4a80ad6c94e005f4b993e14f091eb51743bf33050c38de2",
    "35567e1b34c3d6a5c0ceaa1a0f368213c3d19843d0b4b09dcb9fc72d39c8de41",
    "f1bf14d4bb4563ca28371621cad3324b6a2d392145bebfac748805236f5ca2fe",
    "92b871cd8f9c36d3292b5509ca8caa77a2adfc7bfd77dda6f71125a7456fea15",
    "3e433256a2261c6a06ed3693797e7995fad5aabbcfbe3eda2741e375404ae25b",
));
const FFC_Q: [u8; 32] =
    crate::field::hex("f2c3119374ce76c9356990b465374a17f23f9ed35089bd969f61c6dde9998c1f");
const FFC_G: [u8; 256] = crate::field::hex(concat!(
    "5c7ff6b06f8f143fe8288433493e4769c4d988ace5be25a0e24809670716c613",
    "d7b0cee6932f8faa7c44d2cb24523da53fbe4f6ec3595892d1aa58c4328a06c4",
    "6a15662e7eaa703a1decf8bbb2d05dbe2eb956c142a338661d10461c0d135472",
    "085057f3494309ffa73c611f78b32adbb5740c361c9f35be90997db2014e2ef5",
    "aa61782f52abeb8bd6432c4dd097bc5423b285dafb60dc364e8161f4a2a35aca",
    "3a10b1c4d203cc76a470a33afdcbdd92959859abd8b56e1725252d78eac66e71",
    "ba9ae3f1dd2487199874393cd4d832186800654760e1e34c09e4d155179f9ec0",
    "dc4473f996bdce6eed1cabed8b6f116f7ad9cf505df0f998e34ab27514b0ffe7",
));
