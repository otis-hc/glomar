//! ML-DSA-65 + Ed25519 (RFC 9980).

use crate::crypto::ec::Edwards;
use crate::crypto::pq_sig::Classic;

/// The length of the Ed25519 secret key.
pub const ED25519_KEY_LEN: usize = 32;
/// The length of the ML-DSA-65 seed.
pub const ML_DSA65_KEY_LEN: usize = 32;

crate::crypto::pq_sig::composite_sig! {
    composite: Composite { classic: Classic::Edwards(Edwards::Ed25519), ml_dsa: &glomar::signature::ML_DSA_65_SIGNING },
    verify: &glomar::signature::ML_DSA_65,
    classic_len: 32,
    public: MlDsa65Ed25519PublicParams { ed25519, ml_dsa },
}
