//! SLH-DSA-SHAKE-256s (RFC 9980 §6).

crate::crypto::pq_sig::slh_dsa!(
    SLH_DSA_SHAKE_256S_SIGNING,
    SLH_DSA_SHAKE_256S,
    SlhDsaShake256sPublicParams,
    128
);
