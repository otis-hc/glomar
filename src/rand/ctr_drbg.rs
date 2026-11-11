//! `CTR_DRBG` with AES-256 and no derivation function (SP 800-90A Rev. 1
//! §10.2.1), `ctr_len` = 128: [`super::Drbg`]'s mechanism. Without a
//! derivation function, seed material must be full-entropy or another
//! DRBG's output; the caller's to ensure, as are request limits.

use crate::aes::EncryptOnly;
use crate::block::{BLOCK_LEN, Block, Counter};
use crate::platform::zeroize::Zeroize;

const KEY_LEN: usize = 32;

/// `seedlen`: a key and a block.
pub(crate) const SEED_LEN: usize = KEY_LEN + BLOCK_LEN;

/// Table 3's `max_number_of_bits_per_request`, 2^19 bits.
pub(crate) const MAX_REQUEST: usize = 1 << 16;

/// The working state `(Key, V)`. Secret; wiped on drop (best effort).
pub(crate) struct CtrDrbg {
    key: [u8; KEY_LEN],
    v: Block,
}

impl CtrDrbg {
    /// §10.2.1.3.1, from `seed_material = entropy_input ⊕ personalization_string`.
    pub(crate) fn instantiate(seed_material: &[u8; SEED_LEN]) -> Self {
        let mut drbg = Self {
            key: [0; KEY_LEN],
            v: [0; BLOCK_LEN],
        };
        drbg.update(seed_material);
        drbg
    }

    /// §10.2.1.4.1, from `seed_material = entropy_input ⊕ additional_input`.
    pub(crate) fn reseed(&mut self, seed_material: &[u8; SEED_LEN]) {
        self.update(seed_material);
    }

    /// §10.2.1.5.1 steps 2 to 6, for `out` of at most [`MAX_REQUEST`] bytes.
    /// The output and step 6's update share one key expansion.
    pub(crate) fn generate(&mut self, out: &mut [u8], additional: Option<&[u8; SEED_LEN]>) {
        let mut temp = additional.map_or([0; SEED_LEN], |additional| {
            self.update(additional);
            *additional
        });
        out.fill(0);
        let mut counter = next(self.v);
        EncryptOnly::with(&self.key, |aes| {
            aes.ctr(&mut counter, Counter::Be128, out);
            aes.ctr(&mut counter, Counter::Be128, &mut temp);
        });
        self.set(&temp);
        temp.zeroize();
    }

    /// §10.2.1.2 `CTR_DRBG_Update`: CTR mode over `provided_data` from `V + 1`.
    fn update(&mut self, provided: &[u8; SEED_LEN]) {
        let mut temp = *provided;
        let mut counter = next(self.v);
        EncryptOnly::with(&self.key, |aes| {
            aes.ctr(&mut counter, Counter::Be128, &mut temp);
        });
        self.set(&temp);
        temp.zeroize();
    }

    fn set(&mut self, temp: &[u8; SEED_LEN]) {
        let (key, v) = temp.split_at(KEY_LEN);
        self.key.iter_mut().zip(key).for_each(|(o, &b)| *o = b);
        self.v.iter_mut().zip(v).for_each(|(o, &b)| *o = b);
    }
}

impl Drop for CtrDrbg {
    fn drop(&mut self) {
        self.key.zeroize();
        self.v.zeroize();
    }
}

fn next(mut v: Block) -> Block {
    Counter::Be128.advance(&mut v, 1);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{Acvp, hex};
    use std::vec;

    fn seed(entropy: &[u8], other: &[u8]) -> [u8; SEED_LEN] {
        let mut seed: [u8; SEED_LEN] = entropy.try_into().unwrap();
        seed.iter_mut().zip(other).for_each(|(s, &o)| *s ^= o);
        seed
    }

    /// Every ACVP `ctrDRBG` AES-256 group without a derivation function,
    /// with and without prediction resistance.
    #[test]
    fn acvp() {
        let set = Acvp::load("ctrDRBG-1.0");
        let cases = set.cases();
        let ours = cases
            .iter()
            .filter(|c| c.group["mode"] == "AES-256" && c.group["derFunc"] == false);
        let mut count = 0;
        for case in ours {
            let (group, test) = (case.group, case.test);
            let field = |v: &serde_json::Value, name: &str| hex(v[name].as_str().unwrap());
            let mut drbg = CtrDrbg::instantiate(&seed(
                &field(test, "entropyInput"),
                &field(test, "persoString"),
            ));
            let bits = group["returnedBitsLen"].as_u64().unwrap();
            let mut out = vec![0; usize::try_from(bits >> 3).unwrap()];
            let prediction_resistance = group["predResistance"].as_bool().unwrap();
            for other in test["otherInput"].as_array().unwrap() {
                let (entropy, additional) = (
                    field(other, "entropyInput"),
                    field(other, "additionalInput"),
                );
                let additional = (!additional.is_empty()).then(|| seed(&additional, &[]));
                match other["intendedUse"].as_str().unwrap() {
                    "reSeed" => drbg.reseed(&seed(&entropy, additional.as_ref().unwrap())),
                    "generate" if prediction_resistance => {
                        drbg.reseed(&seed(&entropy, additional.as_ref().unwrap()));
                        drbg.generate(&mut out, None);
                    }
                    "generate" => drbg.generate(&mut out, additional.as_ref()),
                    use_ => panic!("unknown use {use_}"),
                }
            }
            assert_eq!(
                out,
                field(case.expected, "returnedBits"),
                "tcId {}",
                test["tcId"]
            );
            count += 1;
        }
        assert_eq!(count, 30);
    }
}
