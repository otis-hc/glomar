//! glomar-ssh's key, certificate and private-key-file parsers on untrusted
//! input. Nothing may panic or hang; a public key or certificate that parses
//! must encode and parse again to an equal one.

#![no_main]

use glomar_ssh::keys::{self, Certificate, PublicKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let text = core::str::from_utf8(data);
    match mode % 6 {
        0 => {
            if let Ok(key) = PublicKey::from_bytes(data) {
                let again = PublicKey::from_bytes(&key.to_bytes().expect("a parsed key encodes"));
                assert_eq!(again.expect("an encoded key parses"), key);
            }
        }
        1 => {
            if let Ok(text) = text {
                let _ = PublicKey::from_openssh(text);
                let _ = keys::parse_public_key_base64(text);
                let _ = Certificate::from_openssh(text);
            }
        }
        2 => {
            if let Ok(cert) = Certificate::from_bytes(data) {
                let again = Certificate::from_bytes(
                    &cert.to_bytes().expect("a parsed certificate encodes"),
                );
                assert_eq!(again.expect("an encoded certificate parses"), cert);
            }
        }
        3 => {
            if let Ok(text) = text {
                let _ = keys::decode_secret_key(text, None);
            }
        }
        4 => {
            let _ = keys::decode_openssh(data, None);
        }
        _ => {
            let _ = keys::pkcs8::decode_pkcs8(data, None);
        }
    }
});
