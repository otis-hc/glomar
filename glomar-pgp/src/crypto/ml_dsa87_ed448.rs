//! ML-DSA-87 + Ed448 (RFC 9980).

use crate::crypto::ec::Edwards;
use crate::crypto::pq_sig::Classic;

/// The length of the Ed448 secret key.
pub const ED448_KEY_LEN: usize = 57;
/// The length of the ML-DSA-87 seed.
pub const ML_DSA87_KEY_LEN: usize = 32;

crate::crypto::pq_sig::composite_sig! {
    composite: Composite { classic: Classic::Edwards(Edwards::Ed448), ml_dsa: &glomar::signature::ML_DSA_87_SIGNING },
    verify: &glomar::signature::ML_DSA_87,
    classic_len: 57,
    public: MlDsa87Ed448PublicParams { ed448, ml_dsa },
}
