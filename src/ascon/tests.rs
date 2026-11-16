use super::aead::Key;
use super::hash::{CXOF128_INIT, HASH256_INIT, XOF128_INIT};
use super::*;
use crate::aead::{ASCON_AEAD128, Aad, LessSafeKey, Nonce, UnboundKey};
use crate::block::Direction;
use crate::digest::{ASCON_HASH256, AsconXofContext, digest};
use crate::modes::Aead as _;
use crate::test_vectors::{Acvp, hex, text};
use serde_json::Value;
use std::{collections::HashMap, string::String, vec, vec::Vec};

/// The `Key = value` records of an LWC KAT file.
fn lwc(path: &str) -> Vec<HashMap<String, Vec<u8>>> {
    text(path)
        .split("\n\n")
        .filter(|record| !record.trim().is_empty())
        .map(|record| {
            record
                .lines()
                .filter_map(|line| line.split_once(" ="))
                .filter(|(k, _)| *k != "Count")
                .map(|(k, v)| (k.into(), hex(v.trim())))
                .collect()
        })
        .collect()
}

/// Table 12 is `Ascon-p[12](IV || 0^256)` for each `IV` of §5.
#[test]
fn table_12_is_permuted_ivs() {
    for (iv, init) in [
        (0x0000_0801_00cc_0002, HASH256_INIT),
        (0x0000_0800_00cc_0003, XOF128_INIT),
        (0x0000_0800_00cc_0004, CXOF128_INIT),
    ] {
        let mut s = [iv, 0, 0, 0, 0];
        permute::<12>(&mut s);
        assert_eq!(s, init);
    }
}

/// The Ascon team's KATs (ascon-c `LWC_AEAD_KAT_128_128.txt`): every
/// AD and plaintext length from 0 to 32 bytes, sealed and opened through
/// the public API.
#[test]
fn aead_reference_kats() {
    for kat in lwc("ascon/LWC_AEAD_KAT_128_128.txt") {
        let key = LessSafeKey::new(UnboundKey::new(&ASCON_AEAD128, &kat["Key"]).unwrap());
        let nonce = || Nonce::try_assume_unique_for_key(&kat["Nonce"]).unwrap();
        let mut in_out = kat["PT"].clone();
        key.seal_in_place_append_tag(nonce(), Aad::from(&kat["AD"]), &mut in_out)
            .unwrap();
        assert_eq!(in_out, kat["CT"], "{:?}", kat["PT"].len());

        let opened = key.open_in_place(nonce(), Aad::from(&kat["AD"]), &mut in_out);
        assert_eq!(opened.unwrap(), kat["PT"]);
    }
}

/// `msg` through `ctx`, in two random pieces, then squeezed in two.
fn xof(mut ctx: AsconXofContext, msg: &[u8], out_len: usize) -> Vec<u8> {
    let (a, b) = msg.split_at(rand::random_range(0..=msg.len()));
    ctx.update(a);
    ctx.update(b);
    let mut out = vec![0; out_len];
    let (a, b) = out.split_at_mut(rand::random_range(0..=out_len));
    let mut reader = ctx.finish();
    reader.squeeze(a);
    reader.squeeze(b);
    out
}

/// The Ascon team's KATs (ascon-c): Hash256, and XOF128 and CXOF128 for
/// 64 bytes, on messages of 0 to 1024 bytes (CXOF128: 0 to 32, with
/// customization strings of 0 to 32).
#[test]
fn hash_and_xof_reference_kats() {
    for kat in lwc("ascon/LWC_HASH_KAT_128_256.txt") {
        let msg = &kat["Msg"];
        assert_eq!(digest(&ASCON_HASH256, msg).as_ref(), kat["MD"]);
        let (a, b) = msg.split_at(rand::random_range(0..=msg.len()));
        let mut ctx = crate::digest::Context::new(&ASCON_HASH256);
        ctx.update(a);
        ctx.update(b);
        assert_eq!(ctx.finish().as_ref(), kat["MD"]);
    }
    for kat in lwc("ascon/LWC_XOF_KAT_128_512.txt") {
        let ctx = AsconXofContext::new_xof128();
        assert_eq!(xof(ctx, &kat["Msg"], 64), kat["MD"]);
    }
    for kat in lwc("ascon/LWC_CXOF_KAT_128_512.txt") {
        let ctx = AsconXofContext::new_cxof128(&kat["Z"]).unwrap();
        assert_eq!(xof(ctx, &kat["Msg"], 64), kat["MD"]);
    }
    assert!(AsconXofContext::new_cxof128(&[0; 257]).is_err());
}

/// Whether `tag` is the leftmost `bits` of `full` (§4.2.1; Appendix A's
/// order puts a byte's first bits in its low end).
fn truncation_of(full: &[u8], tag: &[u8], bits: usize) -> bool {
    let (bytes, rest) = (bits >> 3, bits & 7);
    let mask = (1u8 << rest).wrapping_sub(1);
    full[..bytes] == tag[..bytes] && (rest == 0 || (full[bytes] ^ tag[bytes]) & mask == 0)
}

fn field(v: &Value, k: &str) -> Vec<u8> {
    hex(v[k].as_str().unwrap())
}

fn len(v: &Value, k: &str) -> usize {
    usize::try_from(v[k].as_u64().unwrap_or(0)).unwrap()
}

/// NIST's ACVP vectors for whole-byte inputs, with and without nonce
/// masking, at every tag length ACVP truncates to, valid and invalid.
#[test]
fn aead_acvp() {
    let mut checked = 0;
    for case in Acvp::load("Ascon-AEAD128-SP800-232").cases() {
        let (test, expected) = (case.test, case.expected);
        if !len(test, "payloadLen").is_multiple_of(8) || !len(test, "adLen").is_multiple_of(8) {
            continue;
        }
        let nonce = field(test, "nonce").try_into().unwrap();
        let aad = field(test, "ad");
        let tag_bits = len(test, "tagLen");
        let crypt = |data: &mut Vec<u8>, direction| match test.get("secondKey") {
            None => Key::<16>::new(&field(test, "key"), 16)
                .unwrap()
                .crypt(&nonce, &aad, data, direction),
            Some(_) => Key::<32>::new(&[field(test, "key"), field(test, "secondKey")].concat(), 16)
                .unwrap()
                .crypt(&nonce, &aad, data, direction),
        };
        if case.group["direction"] == "encrypt" {
            let mut data = field(test, "pt");
            let tag = crypt(&mut data, Direction::Encrypt);
            assert_eq!(data, field(expected, "ct"));
            assert!(truncation_of(&tag, &field(expected, "tag"), tag_bits));
        } else {
            let mut data = field(test, "ct");
            let tag = crypt(&mut data, Direction::Decrypt);
            let valid = truncation_of(&tag, &field(test, "tag"), tag_bits);
            assert_eq!(valid, expected["testPassed"].as_bool().unwrap_or(true));
            if valid {
                assert_eq!(data, field(expected, "pt"));
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 14);
}

/// NIST's ACVP vectors for whole-byte messages and customization strings,
/// at every output length (in bits) ACVP asks for.
#[test]
fn hash_and_xof_acvp() {
    let mut checked = 0;
    for case in Acvp::load("Ascon-Hash256-SP800-232").cases() {
        if len(case.test, "len").is_multiple_of(8) {
            let md = field(case.expected, "md");
            assert_eq!(
                digest(&ASCON_HASH256, &field(case.test, "msg")).as_ref(),
                md
            );
            checked += 1;
        }
    }
    for (set, customized) in [
        ("Ascon-XOF128-SP800-232", false),
        ("Ascon-CXOF128-SP800-232", true),
    ] {
        for case in Acvp::load(set).cases() {
            let test = case.test;
            if !len(test, "len").is_multiple_of(8) || !len(test, "csLen").is_multiple_of(8) {
                continue;
            }
            let ctx = if customized {
                AsconXofContext::new_cxof128(&field(test, "cs")).unwrap()
            } else {
                AsconXofContext::new_xof128()
            };
            let bits = len(test, "outLen");
            let out = xof(ctx, &field(test, "msg"), bits.div_ceil(8));
            assert!(truncation_of(&out, &field(case.expected, "md"), bits));
            checked += 1;
        }
    }
    assert_eq!(checked, 12 + 13 + 2);
}
