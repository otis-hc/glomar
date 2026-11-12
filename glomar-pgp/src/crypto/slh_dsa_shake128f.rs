//! SLH-DSA-SHAKE-128f (RFC 9980 §6).

crate::crypto::pq_sig::slh_dsa!(
    SLH_DSA_SHAKE_128F_SIGNING,
    SLH_DSA_SHAKE_128F,
    SlhDsaShake128fPublicParams,
    64
);
