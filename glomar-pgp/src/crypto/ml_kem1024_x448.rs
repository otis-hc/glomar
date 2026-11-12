//! ML-KEM-1024 + X448 (RFC 9980).

use crate::crypto::ec::Montgomery;
use crate::crypto::kem::Ecdh;

/// The length of the X448 secret key.
pub const X448_KEY_LEN: usize = 56;
/// The length of the ML-KEM-1024 seed `d || z`.
pub const ML_KEM1024_KEY_LEN: usize = 64;

crate::crypto::kem::composite_kem! {
    composite: Composite { alg_id: 36, ecdh: Ecdh::Montgomery(Montgomery::X448), ml_kem: &glomar::kem::ML_KEM_1024 },
    ecdh_len: 56,
    ml_kem_ct_len: 1568,
    public: MlKem1024X448PublicParams { x448_key, ml_kem_key },
    ecdh_ct_type: [u8; 56],
}
