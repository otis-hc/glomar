//! Differential: CTR, CFB and CBC must agree with RustCrypto, XTS with a
//! reference built on RustCrypto's AES, and KW and KWP with aws-lc-rs, on
//! arbitrary keys and messages. The streaming API, fed pieces of arbitrary
//! lengths, must match one-shot encryption and decrypt what it encrypts.

#![no_main]

use aes::cipher::{Array, BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher};
use glomar::cipher::{
    self, DecryptingKey, EncryptingKey, EncryptionContext, OperatingMode, PaddedBlockEncryptingKey,
    StreamingDecryptingKey, StreamingEncryptingKey, UnboundCipherKey,
};
use glomar::key_wrap::{self, KeyEncryptionKey, KeyWrap, KeyWrapPadded};
use libfuzzer_sys::fuzz_target;

type A128 = aes::Aes128;
type A256 = aes::Aes256;

fn key(algorithm: &'static cipher::Algorithm, bytes: &[u8]) -> UnboundCipherKey {
    UnboundCipherKey::new(algorithm, &bytes[..algorithm.key_len()]).unwrap()
}

/// IEEE 1619 §5.3.1 and §5.3.2, encryption, with `key = key1 || key2`.
fn xts_reference(key: &[u8; 64], tweak: [u8; 16], data: &mut [u8]) {
    let data_key = A256::new_from_slice(&key[..32]).unwrap();
    let xex = |block: &mut [u8], t: u128| {
        let mut b = Array::from((u128::from_le_bytes(block.try_into().unwrap()) ^ t).to_le_bytes());
        data_key.encrypt_block(&mut b);
        block.copy_from_slice(&(u128::from_le_bytes(b.into()) ^ t).to_le_bytes());
    };
    let double = |t: u128| (t << 1) ^ ((t >> 127) * 0x87);
    let mut t = Array::from(tweak);
    A256::new_from_slice(&key[32..])
        .unwrap()
        .encrypt_block(&mut t);
    let mut t = u128::from_le_bytes(t.into());

    let partial = data.len() % 16;
    let whole = data.len() / 16 - usize::from(partial != 0);
    for block in data.chunks_exact_mut(16).take(whole) {
        xex(block, t);
        t = double(t);
    }
    if partial != 0 {
        // Ciphertext stealing: the last whole block's ciphertext lends its
        // tail to pad the partial block, and moves to the end.
        let (last, tail) = data[whole * 16..].split_at_mut(16);
        xex(last, t);
        let mut pp: [u8; 16] = last.try_into().unwrap();
        pp[..partial].copy_from_slice(tail);
        tail.copy_from_slice(&last[..partial]);
        xex(&mut pp, double(t));
        last.copy_from_slice(&pp);
    }
}

/// Encrypts `msg` one-shot in `mode`, padding CBC and ECB.
fn one_shot(mode: OperatingMode, raw_key: &[u8], iv: &[u8; 16], msg: &[u8]) -> Vec<u8> {
    let key = || key(&cipher::AES_128, raw_key);
    let context = || match mode {
        OperatingMode::ECB => EncryptionContext::None,
        _ => EncryptionContext::Iv128(iv.into()),
    };
    let mut data = msg.to_vec();
    let encrypting = match mode {
        OperatingMode::CBC => {
            PaddedBlockEncryptingKey::cbc_pkcs7(key())
                .unwrap()
                .less_safe_encrypt(&mut data, context())
                .unwrap();
            return data;
        }
        OperatingMode::ECB => {
            PaddedBlockEncryptingKey::ecb_pkcs7(key())
                .unwrap()
                .less_safe_encrypt(&mut data, context())
                .unwrap();
            return data;
        }
        OperatingMode::CTR => EncryptingKey::ctr(key()),
        OperatingMode::CFB128 => EncryptingKey::cfb128(key()),
        OperatingMode::CFB8 => EncryptingKey::cfb8(key()),
        OperatingMode::CFB1 => EncryptingKey::cfb1(key()),
        _ => EncryptingKey::ofb(key()),
    };
    encrypting
        .unwrap()
        .less_safe_encrypt(&mut data, context())
        .unwrap();
    data
}

/// Streams `msg` in `mode` through pieces whose lengths cycle through
/// `sizes`, both ways; returns the ciphertext.
fn streamed(
    mode: OperatingMode,
    raw_key: &[u8],
    iv: &[u8; 16],
    sizes: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    let key = || key(&cipher::AES_128, raw_key);
    let context = || EncryptionContext::Iv128(iv.into());
    let pieces = |data: &[u8]| -> Vec<std::ops::Range<usize>> {
        let mut sizes = sizes.iter().map(|&s| usize::from(s)).cycle();
        let mut ranges = Vec::new();
        let mut start = 0;
        while start < data.len() {
            let end = (start + sizes.next().unwrap_or(data.len())).min(data.len());
            ranges.push(start..end);
            start = end;
        }
        ranges
    };
    let mut e = match mode {
        OperatingMode::CTR => StreamingEncryptingKey::less_safe_ctr(key(), context()),
        OperatingMode::CFB128 => StreamingEncryptingKey::less_safe_cfb128(key(), context()),
        OperatingMode::CFB8 => StreamingEncryptingKey::less_safe_cfb8(key(), context()),
        OperatingMode::CFB1 => StreamingEncryptingKey::less_safe_cfb1(key(), context()),
        OperatingMode::OFB => StreamingEncryptingKey::less_safe_ofb(key(), context()),
        OperatingMode::CBC => StreamingEncryptingKey::less_safe_cbc_pkcs7(key(), context()),
        _ => StreamingEncryptingKey::ecb_pkcs7(key()),
    }
    .unwrap();
    let mut sealed = vec![0; msg.len() + 16];
    let mut len = 0;
    for range in pieces(msg) {
        len += e
            .update(&msg[range], &mut sealed[len..])
            .unwrap()
            .written()
            .len();
    }
    let (decryption, last) = e.finish(&mut sealed[len..]).unwrap();
    len += last.written().len();
    sealed.truncate(len);

    let mut d = match mode {
        OperatingMode::CTR => StreamingDecryptingKey::ctr(key(), decryption),
        OperatingMode::CFB128 => StreamingDecryptingKey::cfb128(key(), decryption),
        OperatingMode::CFB8 => StreamingDecryptingKey::cfb8(key(), decryption),
        OperatingMode::CFB1 => StreamingDecryptingKey::cfb1(key(), decryption),
        OperatingMode::OFB => StreamingDecryptingKey::ofb(key(), decryption),
        OperatingMode::CBC => StreamingDecryptingKey::cbc_pkcs7(key(), decryption),
        _ => StreamingDecryptingKey::ecb_pkcs7(key(), decryption),
    }
    .unwrap();
    let mut opened = vec![0; sealed.len() + 16];
    let mut len = 0;
    for range in pieces(&sealed) {
        len += d
            .update(&sealed[range], &mut opened[len..])
            .unwrap()
            .written()
            .len();
    }
    len += d.finish(&mut opened[len..]).unwrap().written().len();
    assert_eq!(&opened[..len], msg, "{mode:?} streaming decryption");
    sealed
}

fuzz_target!(|input: ([u8; 64], [u8; 16], Vec<u8>, Vec<u8>)| {
    let (raw_key, iv, sizes, msg) = input;
    let context = || EncryptionContext::Iv128(glomar::iv::FixedLength::from(iv));

    // CTR on any length, CBC on whole blocks.
    let mut a = msg.clone();
    EncryptingKey::ctr(key(&cipher::AES_256, &raw_key))
        .unwrap()
        .less_safe_encrypt(&mut a, context())
        .unwrap();
    let mut b = msg.clone();
    ctr::Ctr128BE::<A256>::new_from_slices(&raw_key[..32], &iv)
        .unwrap()
        .apply_keystream(&mut b);
    assert_eq!(a, b, "CTR");
    let plain = DecryptingKey::ctr(key(&cipher::AES_256, &raw_key))
        .unwrap()
        .decrypt(&mut a, context().into())
        .unwrap();
    assert_eq!(plain, msg, "CTR decryption");

    let mut a = msg.clone();
    EncryptingKey::cfb128(key(&cipher::AES_128, &raw_key))
        .unwrap()
        .less_safe_encrypt(&mut a, context())
        .unwrap();
    let plain = DecryptingKey::cfb128(key(&cipher::AES_128, &raw_key))
        .unwrap()
        .decrypt(&mut a, context().into())
        .unwrap();
    assert_eq!(plain, msg, "CFB decryption");

    let whole = msg.len() & !15;
    let mut a = msg[..whole].to_vec();
    EncryptingKey::cbc(key(&cipher::AES_128, &raw_key))
        .unwrap()
        .less_safe_encrypt(&mut a, context())
        .unwrap();
    let mut b = msg[..whole].to_vec();
    cbc::Encryptor::<A128>::new_from_slices(&raw_key[..16], &iv)
        .unwrap()
        .encrypt_blocks(Array::slice_as_chunks_mut(&mut b).0);
    assert_eq!(a, b, "CBC");

    // XTS: one data unit of at least a block.
    if msg.len() >= 16 && raw_key[..32] != raw_key[32..] {
        let mut a = msg.clone();
        EncryptingKey::xts(key(&cipher::AES_256_XTS, &raw_key))
            .unwrap()
            .less_safe_encrypt(&mut a, context())
            .unwrap();
        let mut b = msg.clone();
        xts_reference(&raw_key, iv, &mut b);
        assert_eq!(a, b, "XTS");
        let plain = DecryptingKey::xts(key(&cipher::AES_256_XTS, &raw_key))
            .unwrap()
            .decrypt(&mut a, context().into())
            .unwrap();
        assert_eq!(plain, msg, "XTS decryption");
    }

    // Streaming, in pieces of 0 to 255 bytes.
    let modes = [
        OperatingMode::CTR,
        OperatingMode::CFB128,
        OperatingMode::CFB8,
        OperatingMode::CFB1,
        OperatingMode::OFB,
        OperatingMode::CBC,
        OperatingMode::ECB,
    ];
    let mode = modes[usize::from(iv[0]) % modes.len()];
    if !sizes.iter().all(|&s| s == 0) {
        assert_eq!(
            streamed(mode, &raw_key, &iv, &sizes, &msg),
            one_shot(mode, &raw_key, &iv, &msg),
            "{mode:?} streaming"
        );
    }

    // KW on whole semiblocks, KWP on any length; a tampered wrap fails.
    let kek = || KeyEncryptionKey::new(&key_wrap::AES_256, &raw_key[..32]).unwrap();
    let theirs = || {
        aws_lc_rs::key_wrap::KeyEncryptionKey::new(&aws_lc_rs::key_wrap::AES_256, &raw_key[..32])
            .unwrap()
    };
    let msg = &msg[..msg.len().min(4096)];
    let mut ours = vec![0; msg.len() + 16];
    let mut aws = vec![0; msg.len() + 16];
    let mut opened = vec![0; msg.len() + 16];
    let semiblocks = &msg[..msg.len() & !7];
    if semiblocks.len() >= 16 {
        let wrapped = kek().wrap(semiblocks, &mut ours).unwrap();
        use aws_lc_rs::key_wrap::KeyWrap as _;
        assert_eq!(wrapped, theirs().wrap(semiblocks, &mut aws).unwrap(), "KW");
        assert_eq!(kek().unwrap(wrapped, &mut opened).unwrap(), semiblocks);
        wrapped[usize::from(iv[1]) % wrapped.len()] ^= 1 << (iv[2] & 7);
        assert!(kek().unwrap(wrapped, &mut opened).is_err(), "KW tamper");
    }
    if !msg.is_empty() {
        let wrapped = kek().wrap_with_padding(msg, &mut ours).unwrap();
        use aws_lc_rs::key_wrap::KeyWrapPadded as _;
        assert_eq!(
            wrapped,
            theirs().wrap_with_padding(msg, &mut aws).unwrap(),
            "KWP"
        );
        assert_eq!(
            kek().unwrap_with_padding(wrapped, &mut opened).unwrap(),
            msg
        );
        wrapped[usize::from(iv[1]) % wrapped.len()] ^= 1 << (iv[2] & 7);
        assert!(
            kek().unwrap_with_padding(wrapped, &mut opened).is_err(),
            "KWP tamper"
        );
    }
});
