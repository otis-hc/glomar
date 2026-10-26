//! `HMAC_DRBG` (SP 800-90A Rev. 1 §10.1.2), shared by [`super::Drbg`] and
//! RFC 6979 nonces. Reseed counting and request limits are the caller's.

use crate::digest;
use crate::hmac;
use crate::platform::zeroize::Zeroize;

/// The working state `(V, Key)`. Secret; wiped on drop (best effort).
pub(crate) struct HmacDrbg {
    algorithm: hmac::Algorithm,
    k: hmac::Key,
    v: [u8; digest::MAX_OUTPUT_LEN],
}

impl HmacDrbg {
    /// §10.1.2.3 steps 2 and 3: `Key = 0x00 00...00`, `V = 0x01 01...01`.
    pub(crate) fn new(digest: &'static digest::Algorithm) -> Self {
        let algorithm = hmac::Algorithm::new(digest);
        let hlen = digest.output_len();
        let mut v = [0; digest::MAX_OUTPUT_LEN];
        v.iter_mut().take(hlen).for_each(|b| *b = 1);
        let zeros = [0; digest::MAX_OUTPUT_LEN];
        Self {
            algorithm,
            k: hmac::Key::new(algorithm, zeros.get(..hlen).unwrap_or_default()),
            v,
        }
    }

    /// §10.1.2.3: instantiate from `seed_material`, the concatenation of
    /// `entropy_input || nonce || personalization_string`.
    pub(crate) fn instantiate(digest: &'static digest::Algorithm, seed_material: &[&[u8]]) -> Self {
        let mut drbg = Self::new(digest);
        drbg.update(seed_material);
        drbg
    }

    /// §10.1.2.4.
    pub(crate) fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
    }

    /// §10.1.2.5 steps 2 to 6, for `out` of at most `max_number_of_bits_per_request`.
    pub(crate) fn generate(&mut self, out: &mut [u8], additional: &[u8]) {
        if !additional.is_empty() {
            self.update(&[additional]);
        }
        self.squeeze(out);
        self.update(&[additional]);
    }

    /// §10.1.2.2 `HMAC_DRBG_Update`, with `provided_data` the concatenation
    /// of `provided`.
    pub(crate) fn update(&mut self, provided: &[&[u8]]) {
        self.update_half(0x00, provided);
        if provided.iter().any(|part| !part.is_empty()) {
            self.update_half(0x01, provided);
        }
    }

    /// §10.1.2.5 step 4: `V = HMAC(Key, V)`, appended to `out` until full.
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        // Never 0; `max` drops `chunks_mut`'s panic path.
        let hlen = self.algorithm.digest_algorithm().output_len().max(1);
        for chunk in out.chunks_mut(hlen) {
            self.next_v();
            chunk.iter_mut().zip(self.v()).for_each(|(o, &b)| *o = b);
        }
    }

    fn v(&self) -> &[u8] {
        let hlen = self.algorithm.digest_algorithm().output_len();
        self.v.get(..hlen).unwrap_or_default()
    }

    /// `Key = HMAC(Key, V || sep || provided)`, then `V = HMAC(Key, V)`.
    fn update_half(&mut self, sep: u8, provided: &[&[u8]]) {
        let mut ctx = hmac::Context::with_key(&self.k);
        ctx.update(self.v());
        ctx.update(&[sep]);
        for part in provided {
            ctx.update(part);
        }
        let mut k = ctx.sign();
        self.k = hmac::Key::new(self.algorithm, k.as_ref());
        k.zeroize();
        self.next_v();
    }

    fn next_v(&mut self) {
        let mut v = hmac::sign(&self.k, self.v());
        self.v.iter_mut().zip(v.as_ref()).for_each(|(o, &b)| *o = b);
        v.zeroize();
    }
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.v.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{Acvp, hex};
    use std::vec;

    /// Every ACVP `hmacDRBG` group, with and without prediction resistance,
    /// for every hash tachyon has.
    #[test]
    fn acvp() {
        let set = Acvp::load("hmacDRBG-1.0");
        for case in set.cases() {
            let (group, test) = (case.group, case.test);
            let digest = match group["mode"].as_str().unwrap() {
                "SHA-1" => &digest::SHA1_FOR_LEGACY_USE_ONLY,
                "SHA2-224" => &digest::SHA224,
                "SHA2-256" => &digest::SHA256,
                "SHA2-384" => &digest::SHA384,
                "SHA2-512" => &digest::SHA512,
                "SHA2-512/224" => &digest::SHA512_224,
                "SHA2-512/256" => &digest::SHA512_256,
                "SHA3-224" => &digest::SHA3_224,
                "SHA3-256" => &digest::SHA3_256,
                "SHA3-384" => &digest::SHA3_384,
                "SHA3-512" => &digest::SHA3_512,
                mode => panic!("unknown mode {mode}"),
            };
            let field = |v: &serde_json::Value, name: &str| hex(v[name].as_str().unwrap());
            let mut drbg = HmacDrbg::instantiate(
                digest,
                &[
                    &field(test, "entropyInput"),
                    &field(test, "nonce"),
                    &field(test, "persoString"),
                ],
            );
            let bits = group["returnedBitsLen"].as_u64().unwrap();
            let mut out = vec![0; usize::try_from(bits >> 3).unwrap()];
            let prediction_resistance = group["predResistance"].as_bool().unwrap();
            for other in test["otherInput"].as_array().unwrap() {
                let (entropy, additional) = (
                    field(other, "entropyInput"),
                    field(other, "additionalInput"),
                );
                match other["intendedUse"].as_str().unwrap() {
                    "reSeed" => drbg.reseed(&entropy, &additional),
                    // §9.3.1 step 7: prediction resistance reseeds first,
                    // taking the additional input with it.
                    "generate" if prediction_resistance => {
                        drbg.reseed(&entropy, &additional);
                        drbg.generate(&mut out, &[]);
                    }
                    "generate" => drbg.generate(&mut out, &additional),
                    use_ => panic!("unknown use {use_}"),
                }
            }
            assert_eq!(
                out,
                field(case.expected, "returnedBits"),
                "tcId {}",
                test["tcId"]
            );
        }
    }
}
