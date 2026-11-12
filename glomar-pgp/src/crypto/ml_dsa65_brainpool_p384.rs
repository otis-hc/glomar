//! ML-DSA-65 + ECDSA brainpoolP384r1 (draft-ietf-openpgp-nist-bp-comp-05).

use crate::crypto::ec::Prime;
use crate::crypto::pq_sig::Classic;

crate::crypto::pq_sig::composite_sig! {
    composite: Composite { classic: Classic::Prime(Prime::Bp384), ml_dsa: &glomar::signature::ML_DSA_65_SIGNING },
    verify: &glomar::signature::ML_DSA_65,
    classic_len: 48,
    public: MlDsa65BrainpoolP384PublicParams { ecdsa, ml_dsa },
}
