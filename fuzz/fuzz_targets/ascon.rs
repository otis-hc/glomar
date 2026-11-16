//! Differential and self-consistency for Ascon (SP 800-232):
//!
//! - every `ASCON_AEAD128*` seals as `RustCrypto`'s `ascon-aead`, which
//!   nonce masking reaches as (52) defines it and truncation as a cut tag;
//! - what it seals opens to the message, and a flipped bit of the
//!   ciphertext, tag or associated data fails and leaves the buffer zeroed;
//! - Ascon-Hash256 and Ascon-XOF128 match `ascon-hash`;
//! - Ascon-CXOF128, which `ascon-hash` lacks, gives the same stream however
//!   its input and output are split.

#![no_main]

use ascon_aead::aead::{AeadInOut, KeyInit};
use ascon_hash::{Digest, ExtendableOutput, Update, XofReader};
use glomar::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use glomar::digest::{self, AsconXofContext};
use libfuzzer_sys::fuzz_target;

const ALGORITHMS: [&aead::Algorithm; 8] = [
    &aead::ASCON_AEAD128,
    &aead::ASCON_AEAD128_TAGLEN96,
    &aead::ASCON_AEAD128_TAGLEN64,
    &aead::ASCON_AEAD128_TAGLEN32,
    &aead::ASCON_AEAD128_NONCE_MASKING,
    &aead::ASCON_AEAD128_NONCE_MASKING_TAGLEN96,
    &aead::ASCON_AEAD128_NONCE_MASKING_TAGLEN64,
    &aead::ASCON_AEAD128_NONCE_MASKING_TAGLEN32,
];

fuzz_target!(
    |input: (u8, [u8; 32], [u8; 16], Vec<u8>, Vec<u8>, Vec<u8>, u16, u16)| {
        let (pick, key, raw_nonce, aad, msg, z, flip, out_len) = input;
        let algorithm = ALGORITHMS[usize::from(pick) % ALGORITHMS.len()];
        let key = &key[..algorithm.key_len()];
        let sealing = LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap());
        let nonce = || Nonce::try_assume_unique_for_key(&raw_nonce).unwrap();

        let mut sealed = msg.clone();
        let tag = sealing
            .seal_in_place_separate_tag(nonce(), Aad::from(&aad), &mut sealed)
            .unwrap();
        let (k1, k2) = key.split_at(16);
        let mut masked = raw_nonce;
        masked.iter_mut().zip(k2).for_each(|(n, k)| *n ^= k);
        let theirs = ascon_aead::AsconAead128::new_from_slice(k1).unwrap();
        let mut their_sealed = msg.clone();
        let their_tag = theirs
            .encrypt_inout_detached(&masked.into(), &aad, their_sealed.as_mut_slice().into())
            .unwrap();
        assert_eq!(sealed, their_sealed, "{algorithm:?}");
        assert_eq!(
            tag.as_ref(),
            &their_tag[..algorithm.tag_len()],
            "{algorithm:?}"
        );

        let mut in_out = [sealed.as_slice(), tag.as_ref()].concat();
        let opened = sealing
            .open_in_place(nonce(), Aad::from(&aad), &mut in_out)
            .unwrap();
        assert_eq!(opened, msg);

        let mut tampered = [sealed.as_slice(), tag.as_ref()].concat();
        let mut aad = aad;
        let total = (tampered.len() + aad.len()) * 8;
        let bit = usize::from(flip) % total;
        if bit < tampered.len() * 8 {
            tampered[bit / 8] ^= 1 << (bit % 8);
        } else {
            let bit = bit - tampered.len() * 8;
            aad[bit / 8] ^= 1 << (bit % 8);
        }
        assert!(
            sealing
                .open_in_place(nonce(), Aad::from(&aad), &mut tampered)
                .is_err()
        );
        assert!(tampered[..sealed.len()].iter().all(|&b| b == 0));

        let hash = digest::digest(&digest::ASCON_HASH256, &msg);
        assert_eq!(hash.as_ref(), &ascon_hash::AsconHash256::digest(&msg)[..]);

        let out_len = usize::from(out_len) % 1024;
        let cut = usize::from(flip) % (msg.len() + 1);
        let split = usize::from(flip) % (out_len + 1);
        let ours = |mut ctx: AsconXofContext, whole: bool| {
            let mut out = vec![0; out_len];
            if whole {
                ctx.update(&msg);
                ctx.finish().squeeze(&mut out);
            } else {
                ctx.update(&msg[..cut]);
                ctx.update(&msg[cut..]);
                let mut reader = ctx.finish();
                let (a, b) = out.split_at_mut(split);
                reader.squeeze(a);
                reader.squeeze(b);
            }
            out
        };
        let mut theirs = ascon_hash::AsconXof128::default();
        theirs.update(&msg);
        let mut expected = vec![0; out_len];
        theirs.finalize_xof().read(&mut expected);
        assert_eq!(ours(AsconXofContext::new_xof128(), false), expected);

        match AsconXofContext::new_cxof128(&z) {
            Ok(ctx) => assert_eq!(ours(ctx.clone(), false), ours(ctx, true)),
            Err(_) => assert!(z.len() > AsconXofContext::MAX_CUSTOMIZATION_LEN),
        }
    }
);
