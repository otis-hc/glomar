//! ML-KEM-1024 + ECDH P-521 (draft-ietf-openpgp-nist-bp-comp-05).

use crate::crypto::ec::Prime;
use crate::crypto::kem::Ecdh;

crate::crypto::kem::composite_kem! {
    composite: Composite { alg_id: 38, ecdh: Ecdh::Prime(Prime::P521), ml_kem: &glomar::kem::ML_KEM_1024 },
    ecdh_len: 66,
    ml_kem_ct_len: 1568,
    public: MlKem1024P521PublicParams { ecdh_key, ml_kem_key },
    ecdh_ct_type: &'a [u8; 133],
}
