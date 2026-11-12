//! ML-KEM-768 + ECDH P-384 (draft-ietf-openpgp-nist-bp-comp-05).

use crate::crypto::ec::Prime;
use crate::crypto::kem::Ecdh;

crate::crypto::kem::composite_kem! {
    composite: Composite { alg_id: 37, ecdh: Ecdh::Prime(Prime::P384), ml_kem: &glomar::kem::ML_KEM_768 },
    ecdh_len: 48,
    ml_kem_ct_len: 1088,
    public: MlKem768P384PublicParams { ecdh_key, ml_kem_key },
    ecdh_ct_type: &'a [u8; 97],
}
