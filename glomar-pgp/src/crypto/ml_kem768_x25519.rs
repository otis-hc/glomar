//! ML-KEM-768 + X25519 (RFC 9980).

use crate::crypto::ec::Montgomery;
use crate::crypto::kem::Ecdh;

/// The length of the X25519 secret key.
pub const X25519_KEY_LEN: usize = 32;
/// The length of the ML-KEM-768 seed `d || z`.
pub const ML_KEM768_KEY_LEN: usize = 64;

crate::crypto::kem::composite_kem! {
    composite: Composite { alg_id: 35, ecdh: Ecdh::Montgomery(Montgomery::X25519), ml_kem: &glomar::kem::ML_KEM_768 },
    ecdh_len: 32,
    ml_kem_ct_len: 1088,
    public: MlKem768X25519PublicParams { x25519_key, ml_kem_key },
    ecdh_ct_type: [u8; 32],
}
