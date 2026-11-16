//! glomar-pgp on untrusted input: messages (binary and armored, with
//! decompression and password decryption), keys, detached and cleartext
//! signatures. Nothing may panic, hang or allocate without bound; a key that
//! parses must serialize and parse again to the same bytes.

#![no_main]

use glomar_pgp::composed::{
    CleartextSignedMessage, Deserializable, DetachedSignature, Esk, Message, SignedPublicKey,
    SignedSecretKey,
};
use glomar_pgp::ser::Serialize;
use glomar_pgp::types::{Password, StringToKey};
use libfuzzer_sys::fuzz_target;
use std::io::Read;

/// Past any honest fuzz input's expansion; a streaming reader may yield more.
const MAX_OUTPUT: usize = 8 << 20;
const MAX_NESTING: usize = 8;

fn read_all(mut message: Message<'_>) {
    for _ in 0..MAX_NESTING {
        message = match message.decompress() {
            Ok(inner) => inner,
            Err(_) => return,
        };
    }
    let mut sink = [0u8; 4096];
    let mut total = 0;
    while total < MAX_OUTPUT {
        match message.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

/// Whether a passphrase's key derivation fits a fuzz run: Argon2 is accepted
/// up to 2 GiB, which is a parameter doing its job, not a finding.
fn cheap_to_derive(message: &Message<'_>) -> bool {
    let Message::Encrypted { esk, .. } = message else {
        return true;
    };
    esk.iter().all(|esk| match esk {
        Esk::SymKeyEncryptedSessionKey(skesk) => {
            !matches!(skesk.s2k(), Some(StringToKey::Argon2 { m_enc, .. }) if *m_enc > 12)
        }
        Esk::PublicKeyEncryptedSessionKey(_) => true,
    })
}

fn message(parsed: glomar_pgp::errors::Result<Message<'_>>, decrypt: bool) {
    let Ok(parsed) = parsed else { return };
    if decrypt {
        if !cheap_to_derive(&parsed) {
            return;
        }
        if let Ok(plain) = parsed.decrypt_with_password(&Password::from("fuzz")) {
            read_all(plain);
        }
    } else {
        read_all(parsed);
    }
}

/// Every key up to the first that fails to parse.
fn keys<'a, K: Deserializable + 'a>(data: &'a [u8]) -> impl Iterator<Item = K> + 'a {
    K::from_bytes_many(data)
        .into_iter()
        .flatten()
        .map_while(Result::ok)
}

fn reparses<K: Deserializable + Serialize>(key: &K) {
    let Ok(bytes) = key.to_bytes() else { return };
    let again = K::from_bytes(bytes.as_slice()).expect("a serialized key parses");
    assert_eq!(again.to_bytes().expect("it serialized before"), bytes);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let text = core::str::from_utf8(data);
    match mode % 8 {
        0 => message(Message::from_bytes(data), false),
        1 => message(Message::from_bytes(data), true),
        2 => {
            if let Ok(text) = text {
                message(Message::from_string(text).map(|(m, _)| m), mode & 8 != 0);
            }
        }
        3 => {
            for key in keys::<SignedPublicKey>(data) {
                let _ = key.verify_bindings();
                reparses(&key);
            }
        }
        4 => {
            for key in keys::<SignedSecretKey>(data) {
                let _ = key.verify_bindings();
                reparses(&key);
            }
        }
        5 => {
            if let Ok(text) = text {
                let _ = SignedPublicKey::from_string(text);
                let _ = SignedSecretKey::from_string(text);
            }
        }
        6 => {
            let _ = DetachedSignature::from_bytes(data);
        }
        _ => {
            if let Ok(text) = text {
                let _ = CleartextSignedMessage::from_string(text);
            }
        }
    }
});
