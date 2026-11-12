//! ML-DSA-87 + ECDSA P-521 (draft-ietf-openpgp-nist-bp-comp-05).

use crate::crypto::ec::Prime;
use crate::crypto::pq_sig::Classic;

crate::crypto::pq_sig::composite_sig! {
    composite: Composite { classic: Classic::Prime(Prime::P521), ml_dsa: &glomar::signature::ML_DSA_87_SIGNING },
    verify: &glomar::signature::ML_DSA_87,
    classic_len: 66,
    public: MlDsa87P521PublicParams { ecdsa, ml_dsa },
}
