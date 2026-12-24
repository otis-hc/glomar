//! Curve25519, Curve448, the Weierstrass curves and SM2.

use super::{cycled, fold, fold_slice, unpoison};
use crate::curve448::{
    self, edwards::Point as Point448, field::Fe as Fe448, scalar::Scalar as Scalar448,
};
use crate::curve25519::ed25519::{ExpandedSecret, halves};
use crate::curve25519::edwards::{self, Niels, Point};
use crate::curve25519::field::Fe;
use crate::curve25519::scalar::Scalar;
use crate::curve25519::{x25519, x25519_base};
use crate::digest::{self, SHA256};
use crate::field::{Field, Scalar as _};
use crate::montgomery::{cswap, ladder_step};
use crate::platform::ct::{Blinded, Choice, Select};
use crate::platform::dit;
use crate::rand::hmac_drbg::HmacDrbg;
use crate::weierstrass::brainpool::{BrainpoolP256R1, BrainpoolP384R1, BrainpoolP512R1};
use crate::weierstrass::ecdsa::{candidate, sign_with_nonce};
use crate::weierstrass::p256::{self, P256};
use crate::weierstrass::p384::P384;
use crate::weierstrass::p521::{self, P521};
use crate::weierstrass::point::Point as WPoint;
use crate::weierstrass::secp256k1::Secp256k1;
use crate::weierstrass::sm2::{self, Sm2};
use crate::weierstrass::{Curve, shared_point};

/// Two P-521 and two p448 field elements from `secret`.
pub(super) fn wide_fields(secret: &[u8; 64]) -> ((p521::Fe, p521::Fe), (Fe448, Fe448)) {
    let [_, s1] = halves(secret);
    (
        (
            p521::Fe::from_be_ct(&cycled::<66>(secret)).0,
            p521::Fe::from_be_ct(&cycled::<66>(&s1)).0,
        ),
        (
            Fe448::from_le(&cycled(secret)),
            Fe448::from_le(&cycled(&s1)),
        ),
    )
}

#[inline(never)]
pub(super) fn kernel_fe_mul(a: Fe, b: Fe) -> Fe {
    a * b
}

#[inline(never)]
pub(super) const fn kernel_fe_square(a: Fe) -> Fe {
    a.square()
}

#[inline(never)]
pub(super) fn kernel_fe_add_sub(a: Fe, b: Fe) -> Fe {
    (a + b - a.negate()).relax().mul_121666()
}

/// The ladder's conditional swap of two `(X : Z)` pairs.
#[inline(never)]
pub(super) fn kernel_fe_swap(a: Fe, b: Fe, choice: Choice) -> (Fe, Fe) {
    let (mut x, mut y) = ((a, b), (b, a));
    cswap(&mut x, &mut y, Blinded::new(choice.bit(), 0));
    (x.0, y.1)
}

#[inline(never)]
pub(super) const fn kernel_fe_encode(a: Fe) -> [u8; 32] {
    Fe::from_bytes(&a.to_bytes()).to_bytes()
}

#[inline(never)]
pub(super) fn kernel_ladder_step(x1: Fe, p2: (Fe, Fe), p3: (Fe, Fe)) -> ((Fe, Fe), (Fe, Fe)) {
    ladder_step(x1, p2, p3)
}

#[inline(never)]
pub(super) fn kernel_scalar_mul_add(a: Scalar, b: Scalar, c: Scalar) -> Scalar {
    a * b + c
}

#[inline(never)]
pub(super) fn kernel_scalar_reduce(wide: &[u8; 64]) -> Scalar {
    Scalar::from_bytes_wide(wide)
}

#[inline(never)]
pub(super) fn kernel_point_add_double(p: Point, q: Point) -> Point {
    (p + q).double()
}

#[inline(never)]
pub(super) fn kernel_point_select(p: Point, q: Point, choice: Choice) -> Point {
    Point::select(&p, &q, choice)
}

#[inline(never)]
pub(super) fn op_select_signed(row: &[Niels; 8], digit: i8) -> Niels {
    edwards::select_signed(row, digit)
}

/// A digit in [-8, 7] from a secret byte.
pub(super) const fn digit(byte: u8) -> i8 {
    (byte & 0x0f).cast_signed().wrapping_sub(8)
}

#[inline(never)]
pub(super) fn op_point_mul(s: Scalar) -> Point {
    Point::mul_base(s)
}

#[inline(never)]
pub(super) fn op_x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, point, &dit::enable())
}

#[inline(never)]
pub(super) fn op_x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    x25519_base(scalar, &dit::enable())
}

/// Key derivation and hedged signing; the message is public, the noise
/// secret. Then Tor's blinding by a public parameter, the blinded key's
/// export and deterministic signing.
#[inline(never)]
pub(super) fn op_ed25519(seed: &[u8; 32], msg: &[u8; 32]) -> [u8; 32] {
    let dit = dit::enable();
    let secret = ExpandedSecret::from_seed(seed, &dit);
    let public_key = secret.public_key(&dit);
    let noise = seed.map(|b| b.rotate_left(3));
    let [r, s] = halves(&secret.sign_hedged(&public_key, msg, &noise, &dit));
    let blinded = secret.blind(msg, &dit);
    let [r2, s2] = halves(&blinded.sign(&public_key, msg, &dit));
    let mut out = public_key;
    fold(&mut out, &blinded.to_bytes());
    out.iter_mut()
        .zip(r.iter().zip(&s))
        .zip(r2.iter().zip(&s2))
        .for_each(|((o, (r, s)), (r2, s2))| *o ^= r ^ s ^ r2 ^ s2);
    // Verification's variable-time double-base multiplication, on public
    // operands, so asm-audit sees its code.
    let scalar = Scalar::from_bytes_mod_order(msg);
    let point = Point::mul_base_affine(scalar);
    let sum = Point::vartime_mul_double_base(scalar, scalar, point);
    out[0] ^= edwards::encode_affine(sum)[0];
    out
}

pub(super) fn be_bytes<F: Field>(x: &F) -> [u8; 32] {
    fold_slice(&x.to_be())
}

pub(super) fn affine_x<C: Curve>(p: WPoint<C>) -> [u8; 32] {
    be_bytes(&p.to_affine().0.x)
}

#[inline(never)]
pub(super) fn kernel_p256_fe(a: p256::Fe, b: p256::Fe) -> p256::Fe {
    a.mul(&b).add(&a.square()).sub(&b.negate())
}

#[inline(never)]
pub(super) fn kernel_p521_fe(a: p521::Fe, b: p521::Fe) -> p521::Fe {
    a.mul(&b).add(&a.square()).sub(&b.negate())
}

#[inline(never)]
pub(super) fn kernel_p448_fe(a: Fe448, b: Fe448) -> Fe448 {
    a.mul(&b).add(&a.square()).sub(&b.negate())
}

/// Complete addition and doubling for `a = -3`.
#[inline(never)]
pub(super) fn kernel_p256_point(p: WPoint<P256>, q: WPoint<P256>) -> WPoint<P256> {
    WPoint::select(&p.add(&q).double(), &q, Choice::from_bit(0))
}

/// Complete addition and doubling for `a = 0`.
#[inline(never)]
pub(super) fn kernel_secp256k1_point(
    p: WPoint<Secp256k1>,
    q: WPoint<Secp256k1>,
) -> WPoint<Secp256k1> {
    p.add(&q).double()
}

#[inline(never)]
pub(super) fn kernel_p448_ladder_step(
    x1: Fe448,
    p2: (Fe448, Fe448),
    p3: (Fe448, Fe448),
) -> ((Fe448, Fe448), (Fe448, Fe448)) {
    ladder_step(x1, p2, p3)
}

#[inline(never)]
pub(super) fn kernel_ed448_point(p: Point448, q: Point448) -> Point448 {
    Point448::select(&p.add(&q).double(), &q, Choice::from_bit(0))
}

#[inline(never)]
pub(super) fn kernel_p256_scalar(
    a: p256::Scalar,
    b: p256::Scalar,
    c: p256::Scalar,
) -> p256::Scalar {
    a.mul(&b).add(&c)
}

#[inline(never)]
pub(super) fn kernel_ed448_scalar(a: Scalar448, b: Scalar448, c: Scalar448) -> Scalar448 {
    a.mul(&b).add(&c)
}

/// ECDH's secret step on every curve: `[d]Q` for a secret `d`, and its
/// x-coordinate. The peer point is public.
#[inline(never)]
pub(super) fn op_ecdh(secret: &[u8; 64]) -> [u8; 32] {
    fn on<C: Curve>(secret: &[u8; 64], out: &mut [u8; 32]) {
        let d = cycled::<66>(secret);
        let (shared, _) = shared_point::<C>(
            d.get(..C::Scalar::LEN).unwrap_or_default(),
            &C::G,
            &dit::enable(),
        );
        fold(out, &be_bytes(&shared.x));
    }
    let mut out = [0; 32];
    on::<P256>(secret, &mut out);
    on::<P384>(secret, &mut out);
    on::<P521>(secret, &mut out);
    on::<Secp256k1>(secret, &mut out);
    on::<BrainpoolP256R1>(secret, &mut out);
    on::<BrainpoolP384R1>(secret, &mut out);
    on::<BrainpoolP512R1>(secret, &mut out);
    on::<Sm2>(secret, &mut out);
    out
}

/// Public-API agreement on every curve, from key import to the shared
/// secret. The peer's key comes from the public input.
#[inline(never)]
pub(super) fn op_agree(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use crate::agreement::{self, PrivateKey, UnparsedPublicKey};
    use crate::error::Unspecified;
    // A leading zero keeps every ECDH scalar below the order, and a trailing
    // one GOST's little-endian ones.
    fn key(alg: &'static agreement::Algorithm, len: usize, bytes: &[u8]) -> Option<PrivateKey> {
        let mut raw = cycled::<66>(bytes);
        let raw = raw.get_mut(..len)?;
        *raw.first_mut()? = 0;
        *raw.last_mut()? = 0;
        PrivateKey::from_private_key(alg, raw).ok()
    }
    let mut out = [0; 32];
    for (alg, len) in [
        (&agreement::X25519, 32),
        (&agreement::X448, 56),
        (&agreement::ECDH_P256, 32),
        (&agreement::ECDH_P384, 48),
        (&agreement::ECDH_P521, 66),
        (&agreement::ECDH_P256K1, 32),
        (&agreement::ECDH_BRAINPOOLP256R1, 32),
        (&agreement::ECDH_BRAINPOOLP384R1, 48),
        (&agreement::ECDH_BRAINPOOLP512R1, 64),
        (&agreement::ECDH_SM2, 32),
        (&agreement::ECDH_GC256A, 32),
        (&agreement::ECDH_GC256B, 32),
        (&agreement::ECDH_GC256C, 32),
        (&agreement::ECDH_GC256D, 32),
        (&agreement::ECDH_GC512A, 64),
        (&agreement::ECDH_GC512B, 64),
        (&agreement::ECDH_GC512C, 64),
    ] {
        let (Some(mine), Some(peer)) = (key(alg, len, secret), key(alg, len, public)) else {
            continue;
        };
        let Ok(peer) = peer.compute_public_key() else {
            continue;
        };
        let peer = UnparsedPublicKey::new(alg, peer.as_ref());
        let _ = agreement::agree(&mine, &peer, Unspecified, |shared| {
            fold(&mut out, shared);
            Ok(())
        });
        let _ = agreement::agree_point(&mine, &peer, |point| fold(&mut out, point));
    }
    out
}

/// ECDSA signing's secret steps on every curve: the hedged RFC 6979 nonce
/// from the key and noise, then `(r, s)`. The message hash is public.
#[inline(never)]
pub(super) fn op_ecdsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    fn on<C: Curve>(secret: &[u8; 64], public: &[u8; 32], out: &mut [u8; 32]) {
        let key = cycled::<66>(secret);
        let key = key.get(..C::Scalar::LEN).unwrap_or_default();
        let (private, _) = C::Scalar::from_be_ct(key);
        let hash = C::Scalar::reduce_be(public);
        let mut drbg = HmacDrbg::new(&SHA256);
        drbg.update(&[secret, key, public]);
        let (nonce, _) = candidate::<C>(&mut drbg);
        let (r, s) = sign_with_nonce::<C>(&private, &nonce, &hash, &dit::enable());
        fold(out, &be_bytes(&r));
        fold(out, &be_bytes(&s));
    }
    let mut out = [0; 32];
    on::<P256>(secret, public, &mut out);
    on::<P384>(secret, public, &mut out);
    on::<P521>(secret, public, &mut out);
    on::<Secp256k1>(secret, public, &mut out);
    on::<BrainpoolP256R1>(secret, public, &mut out);
    on::<BrainpoolP384R1>(secret, public, &mut out);
    on::<BrainpoolP512R1>(secret, public, &mut out);
    out
}

/// SM2 signing with a secret key and hedge over a public digest; encryption
/// of a secret message with a secret `k` to `G`; then decryption with `k`
/// as the private key and `G` as `C1`, which gives the same shared point,
/// of that ciphertext, public once sent, and of a forgery. Decoding `C1` is
/// variable time on public bytes, so it stays out.
#[inline(never)]
pub(super) fn op_sm2(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let dit = dit::enable();
    let (key, k) = secret.split_at(32);
    let mut out = [0; 32];
    let e = digest::digest(&digest::SM3, public);
    let mut sig = [[0; 32]; 2];
    let [r, s] = &mut sig;
    let signed = sm2::dsa::sign(key, &e, Some(k), r, s, &dit).is_some();
    fold(&mut out, sig.as_flattened());
    fold(&mut out, &[u8::from(signed)]);

    let msg = &secret[7..47];
    let mut ciphertext = [0; sm2::pke::OVERHEAD + 40];
    if let Ok(zero) = sm2::pke::encrypt_with(k, &Sm2::G, msg, &mut ciphertext, &dit) {
        fold(&mut out, &[zero.bit()]);
    }
    fold(&mut out, &ciphertext);
    unpoison(&mut ciphertext);
    let mut plaintext = [0; 40];
    for forge in [0, 1] {
        if let Some(last) = ciphertext.last_mut() {
            *last ^= forge;
        }
        let (c3, c2) = ciphertext[65..].split_at(32);
        let opened = sm2::pke::decrypt_with(k, &Sm2::G, c3, c2, &mut plaintext, &dit).is_ok();
        fold(&mut out, &plaintext);
        fold(&mut out, &[u8::from(opened)]);
    }
    out
}

#[inline(never)]
pub(super) fn op_x448(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let scalar = cycled::<56>(secret);
    let dit = dit::enable();
    let mut out = fold_slice(&curve448::x448(&scalar, &cycled(public), &dit));
    fold(&mut out, &curve448::x448_base(&scalar, &dit));
    out
}

/// Key derivation and hedged signing; the message is public, the noise
/// secret.
#[inline(never)]
pub(super) fn op_ed448(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let dit = dit::enable();
    let secret_key = curve448::ed448::ExpandedSecret::from_seed(&cycled(secret), &dit);
    let public_key = secret_key.public_key(&dit);
    let noise = cycled::<57>(&secret[7..]);
    let mut out = fold_slice(&public_key);
    fold(
        &mut out,
        &secret_key.sign_hedged(&public_key, public, &noise, &dit),
    );
    out
}
