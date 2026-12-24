//! Entry points for `tools/ct-audit` and `tools/jitter-dump`. Compiled only
//! with `--cfg glomar_audit`; never part of the public API.
//!
//! Each `kernel_*` must compile to straight-line code; each `op_*` is a whole
//! operation on secrets. `tools/gate asm-audit` finds them by name in the
//! linked binary, so they stay `#[inline(never)]`. [`run`] calls all of them,
//! so Valgrind also checks them with tainted secrets, on each tier in turn
//! ([`use_tier`]).

mod ec;
mod gost;
mod pq;
mod rsa_ffc;
mod symmetric;

use crate::curve448::{self, edwards::Point as Point448};
use crate::curve25519::ed25519::halves;
use crate::curve25519::edwards::{Niels, Point};
use crate::curve25519::field::Fe;
use crate::curve25519::scalar::Scalar;
use crate::field::Field;
use crate::platform::ct::Choice;
pub use crate::platform::valgrind::{poison, running_on_valgrind, unpoison};
use crate::rand::jitter;
use crate::slhdsa::ParameterSet::{Sha2_128f, Sha2_192f, Shake128f};
use crate::weierstrass::Curve;
use crate::weierstrass::p256::{self, P256};
use crate::weierstrass::point::Point as WPoint;
use crate::weierstrass::secp256k1::{self, Secp256k1};
use ec::{
    affine_x, be_bytes, digit, kernel_ed448_point, kernel_ed448_scalar, kernel_fe_add_sub,
    kernel_fe_encode, kernel_fe_mul, kernel_fe_square, kernel_fe_swap, kernel_ladder_step,
    kernel_p256_fe, kernel_p256_point, kernel_p256_scalar, kernel_p448_fe, kernel_p448_ladder_step,
    kernel_p521_fe, kernel_point_add_double, kernel_point_select, kernel_scalar_mul_add,
    kernel_scalar_reduce, kernel_secp256k1_point, op_agree, op_ecdh, op_ecdsa, op_ed448,
    op_ed25519, op_point_mul, op_select_signed, op_sm2, op_x448, op_x25519, op_x25519_base,
    wide_fields,
};
use gost::{op_gost_keg, op_gost_rekeying, op_gost_sign};
use pq::{op_fn_dsa, op_frodo, op_hqc, op_ml_dsa, op_ml_kem, op_ntru_prime, op_slh_dsa, op_uov};
use rsa_ffc::{op_dhe, op_ffc, op_modular, op_rsa, op_rsa_padding};
use symmetric::{
    kernel_aes_sbox, kernel_polyval_soft, op_aead, op_aead_constructions, op_aes, op_aes_soft,
    op_argon2i, op_chacha_poly1305, op_cipher, op_cipher_streaming, op_cmac, op_drbg, op_gmac,
    op_hashes, op_key_wrap, op_kmac_cshake, op_kwp, op_mac_kdf, op_threefish, op_tls_cbc, op_umac,
    plane_bytes, planes,
};

/// How many tier levels there are: [`run`] after [`use_tier`] with each
/// level below this runs every tier of every family that this build and CPU
/// have.
#[must_use]
pub fn tier_levels() -> usize {
    crate::platform::cpu::audit_levels()
}

/// Makes each family run its tier at `level`, best first (0, the default),
/// or software past its last.
pub fn use_tier(level: usize) {
    crate::platform::cpu::set_audit_level(level);
}

/// The bytes of [`run`]'s scratch buffer: SLH-DSA's largest signature here,
/// too large for the stack.
pub const SCRATCH_LEN: usize = Sha2_192f.sig_len();

/// The array of `$entry`s, zeros for those not at `$shard` modulo
/// `$shards`.
macro_rules! sharded {
    ($shard:expr, $shards:expr; $($entry:expr),+ $(,)?) => {{
        let mut position = 0usize;
        let mut mine = || {
            let mine = position.checked_rem($shards) == Some($shard);
            position = position.wrapping_add(1);
            mine
        };
        [$(if mine() { $entry } else { [0; 32] }),+]
    }};
}

/// Runs every kernel and operation on `secret`, and returns outputs that are
/// meant to be revealed.
///
/// `public` holds the non-secret operands; `scratch`, at least
/// [`SCRATCH_LEN`] bytes. So that Valgrind can check them in parallel
/// processes, only the entries at `shard` modulo `shards` run; `(0, 1)` runs
/// all.
#[must_use]
#[expect(clippy::too_many_lines, reason = "one entry per audited operation")]
pub fn run(
    secret: &[u8; 64],
    public: &[u8; 32],
    scratch: &mut [u8],
    (shard, shards): (usize, usize),
) -> [[u8; 32]; 69] {
    let [s0, s1] = halves(secret);
    let (fe0, fe1) = (Fe::from_bytes(&s0), Fe::from_bytes(&s1));
    let bit = Choice::from_bit(s0[0] & 1);
    let k0 = Scalar::from_bytes_wide(secret);
    let k1 = Scalar::from_bytes_mod_order(&s1);
    let (p0, p1) = (Point::mul_base(k0), Point::mul_base(k1));
    let ((x2, z2), _) = kernel_ladder_step(fe0, (fe1, fe0), (fe0, fe1));
    let (p256_a, p256_b) = (p256::Fe::from_be_ct(&s0).0, p256::Fe::from_be_ct(&s1).0);
    let ((p521_a, p521_b), (p448_a, p448_b)) = wide_fields(secret);
    let (k256, k448) = (
        p256::Scalar::from_be_ct(&s0).0,
        curve448::scalar::from_wide_le(&cycled(secret)),
    );
    let (ed448_a, ed448_b) = (
        Point448::mul_base(&k448),
        Point448::mul_base(&k448.square()),
    );
    let g256 = WPoint::<P256>::from_affine(&P256::G);
    let (wp, wq) = (g256.mul(&k256), g256.mul(&k256.square()));

    sharded![shard, shards;
        kernel_fe_mul(fe0, fe1).to_bytes(),
        kernel_fe_square(fe0).to_bytes(),
        kernel_fe_add_sub(fe0, fe1).to_bytes(),
        {
            let (x, y) = kernel_fe_swap(fe0, fe1, bit);
            (x - y).to_bytes()
        },
        kernel_fe_encode(fe0),
        (x2 * z2).to_bytes(),
        kernel_scalar_mul_add(k0, k1, k0).to_bytes(),
        kernel_scalar_reduce(secret).to_bytes(),
        kernel_point_add_double(p0, p1).encode(),
        kernel_point_select(p0, p1, bit).encode(),
        Point::IDENTITY
            .add_affine(&op_select_signed(
                &[p0, p1, p0, p1, p0, p1, p0, p1].map(|p| Niels::from_point_slow(&p)),
                digit(s0[1]),
            ))
            .encode(),
        op_point_mul(k0).encode(),
        op_x25519(&s0, public),
        op_x25519_base(&s1),
        op_ed25519(&s0, public),
        op_hashes(secret),
        plane_bytes(kernel_aes_sbox(planes(secret))),
        kernel_polyval_soft(&s0),
        op_aes_soft(secret),
        op_aes(secret),
        op_aead(secret, public),
        op_aead_constructions(secret, public),
        op_chacha_poly1305(secret, public),
        op_cipher(secret, public),
        op_cipher_streaming(secret, public),
        op_threefish(secret, public),
        op_cmac(secret),
        op_key_wrap(secret),
        op_kwp(secret),
        op_gmac(secret, public),
        op_umac(secret, public),
        op_tls_cbc(secret, public),
        op_kmac_cshake(secret),
        be_bytes(&kernel_p256_fe(p256_a, p256_b)),
        be_bytes(&kernel_p521_fe(p521_a, p521_b)),
        be_bytes(&kernel_p448_fe(p448_a, p448_b)),
        affine_x(kernel_p256_point(wp, wq)),
        affine_x(kernel_secp256k1_point(
            WPoint::from_affine(&Secp256k1::G)
                .mul(&secp256k1::Scalar::from_be_ct(&s0).0),
            WPoint::from_affine(&Secp256k1::G),
        )),
        {
            let ((x, z), _) = kernel_p448_ladder_step(p448_a, (p448_b, p448_a), (p448_a, p448_b));
            be_bytes(&x.mul(&z))
        },
        fold_slice(&kernel_ed448_point(ed448_a, ed448_b).encode()),
        be_bytes(&kernel_p256_scalar(k256, k256.square(), k256)),
        fold_slice(&curve448::scalar::to_le(&kernel_ed448_scalar(
            k448,
            k448.square(),
            k448,
        ))),
        op_ecdh(secret),
        op_agree(secret, public),
        op_ecdsa(secret, public),
        op_sm2(secret, public),
        op_gost_sign(secret, public),
        op_gost_keg(secret, public),
        op_gost_rekeying(secret, public),
        op_x448(secret, public),
        op_ed448(secret, public),
        op_mac_kdf(secret, public),
        op_argon2i(secret, public),
        op_rsa(secret, public),
        op_rsa_padding(secret),
        op_ffc(secret, public),
        op_dhe(secret, public),
        op_modular(secret, public),
        op_ml_kem(secret, public),
        op_ntru_prime(secret, public),
        op_hqc(secret, public),
        op_frodo(secret, public),
        op_ml_dsa(secret, public),
        op_slh_dsa(Sha2_128f, secret, public, scratch),
        op_slh_dsa(Sha2_192f, secret, public, scratch),
        op_slh_dsa(Shake128f, secret, public, scratch),
        op_fn_dsa(secret, public),
        op_uov(secret, public),
        op_drbg(secret),
    ]
}

/// Folds `bytes` into 32 bytes by XOR.
fn fold(out: &mut [u8; 32], bytes: &[u8]) {
    for (i, b) in bytes.iter().enumerate() {
        if let Some(o) = out.get_mut(i & 31) {
            *o ^= b;
        }
    }
}

/// `bytes` repeated to fill `N`.
fn cycled<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.iter_mut()
        .zip(bytes.iter().cycle())
        .for_each(|(o, &b)| *o = b);
    out
}

fn fold_slice(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    fold(&mut out, bytes);
    out
}

/// Raw samples of [`Drbg`](crate::rand::Drbg)'s CPU-jitter noise source,
/// `accesses` memory updates each, for SP 800-90B assessment. `false`
/// where there is no cycle counter.
pub fn jitter_samples(out: &mut [u64], accesses: usize) -> bool {
    jitter::samples(out, accesses)
}

/// The jitter source's memory updates per sample.
pub const JITTER_ACCESSES: usize = jitter::ACCESSES;

/// Raw samples per bit of min-entropy the jitter source credits.
pub const JITTER_SAMPLES_PER_BIT: u32 = jitter::SAMPLES_PER_BIT;

/// One full output of the jitter entropy source: its health tests and
/// conditioning over every sample. `false` if a health test failed.
#[must_use]
pub fn jitter_entropy() -> bool {
    let mut out = [0; jitter::OUTPUT_LEN];
    jitter::entropy(&mut out).is_ok()
}

#[cfg(all(debug_assertions, feature = "std"))]
static DECLASSIFIED: std::sync::Mutex<std::collections::BTreeSet<(&str, u32)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Notes a `declassify` call site as run, for `scripts/ct.sh`'s check of
/// which sites the audit reaches.
#[cfg(all(debug_assertions, feature = "std"))]
pub(crate) fn record_declassify(site: &'static core::panic::Location<'static>) {
    if let Ok(mut sites) = DECLASSIFIED.lock() {
        sites.insert((site.file(), site.line()));
    }
}

/// The `declassify` call sites run so far, as file and line.
#[cfg(all(debug_assertions, feature = "std"))]
#[must_use]
pub fn declassified() -> std::vec::Vec<(&'static str, u32)> {
    DECLASSIFIED
        .lock()
        .map(|sites| sites.iter().copied().collect())
        .unwrap_or_default()
}
