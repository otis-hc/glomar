//! SLH-DSA-SHAKE-128s (RFC 9980 §6).

crate::crypto::pq_sig::slh_dsa!(
    SLH_DSA_SHAKE_128S_SIGNING,
    SLH_DSA_SHAKE_128S,
    SlhDsaShake128sPublicParams,
    64
);
