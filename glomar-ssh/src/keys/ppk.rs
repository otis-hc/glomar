//! `PuTTY`'s private keys, versions 2 and 3 (the `PuTTY` manual's appendix C),
//! read only.

use glomar::argon2::{self, Argon2, Block, Params};
use glomar::cipher::{self, DecryptingKey, DecryptionContext, UnboundCipherKey};
use glomar::zeroize::Zeroizing;
use glomar::{digest, hmac};

use super::pem::hex;
use super::{Error, PrivateKey, PublicKey};
use crate::wire::{Reader, Writer as _};

pub(super) const MAGIC: &str = "PuTTY-User-Key-File-";
/// 256 MiB; puttygen's default is 8 MiB.
const MAX_MEMORY_KIB: u32 = 1 << 18;
/// puttygen picks the passes that take 100 ms on the machine writing the
/// key.
const MAX_PASSES: u32 = 1 << 10;

/// Reads a `.ppk` file, decrypting it with `password` if needed.
///
/// # Errors
///
/// [`Error::KeyIsEncrypted`] for an encrypted key without `password` or
/// with a wrong one, [`Error::UnsupportedKeyType`] for version 1, DSA keys
/// and unknown ciphers, and [`Error::InvalidParameters`] for an Argon2
/// cost over 256 MiB or 1024 passes.
pub(super) fn decode(text: &str, password: Option<&[u8]>) -> Result<PrivateKey, Error> {
    let mut lines = Lines(text.lines());
    let (head, algorithm) = lines
        .next()?
        .trim_end()
        .split_once(": ")
        .ok_or(Error::CouldNotReadKey)?;
    let v3 = match head.strip_prefix(MAGIC) {
        Some("3") => true,
        Some("2") => false,
        _ => return Err(Error::unsupported(head.as_bytes())),
    };
    let encryption = lines.field("Encryption")?;
    let encrypted = match encryption {
        "none" => false,
        "aes256-cbc" => true,
        _ => return Err(Error::unsupported(encryption.as_bytes())),
    };
    // The MAC covers its trailing blanks too.
    let comment = lines.value("Comment")?;
    let public_blob = lines.blob("Public-Lines")?;
    let argon2 = if v3 && encrypted {
        Some(lines.argon2()?)
    } else {
        None
    };
    let mut private = lines.blob("Private-Lines")?;
    let mac = hex(lines.field("Private-MAC")?).ok_or(Error::CouldNotReadKey)?;
    if lines.0.any(|line| !line.trim().is_empty()) {
        return Err(Error::CouldNotReadKey);
    }

    let password = match (encrypted, password) {
        (false, _) => &[][..],
        (true, Some(password)) => password,
        (true, None) => return Err(Error::KeyIsEncrypted),
    };
    let (mac_key, mac_alg) = if let Some((alg, params, salt)) = argon2 {
        let mut memory = vec![Block::ZERO; params.block_count()];
        let mut okm = Zeroizing::new([0; 80]);
        Argon2::new(alg, params)
            .derive(&salt, password, okm.as_mut_slice(), &mut memory)
            .map_err(|_| Error::InvalidParameters)?;
        let (key, rest) = okm.split_at(32);
        let (iv, mac_key) = rest.split_at(16);
        aes256_cbc_decrypt(key, iv, &mut private)?;
        (Zeroizing::new(mac_key.to_vec()), &hmac::HMAC_SHA256)
    } else if v3 {
        (Zeroizing::new(Vec::new()), &hmac::HMAC_SHA256)
    } else {
        if encrypted {
            let mut key = Zeroizing::new(Vec::with_capacity(2 * digest::SHA1_OUTPUT_LEN));
            for counter in [0u32, 1] {
                let mut sha1 = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
                sha1.update(&counter.to_be_bytes());
                sha1.update(password);
                key.extend_from_slice(sha1.finish().as_ref());
            }
            aes256_cbc_decrypt(key.get(..32).unwrap_or_default(), &[0; 16], &mut private)?;
        }
        let mut sha1 = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        sha1.update(b"putty-private-key-file-mac-key");
        sha1.update(password);
        let mac_key = Zeroizing::new(sha1.finish().as_ref().to_vec());
        (mac_key, &hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY)
    };

    let parts = [
        algorithm.as_bytes(),
        encryption.as_bytes(),
        comment.as_bytes(),
        &public_blob,
        &private,
    ];
    let len = parts.iter().map(|part| part.len().saturating_add(4)).sum();
    let mut signed = Zeroizing::new(Vec::with_capacity(len));
    for part in parts {
        signed.put_string(part);
    }
    hmac::verify(&hmac::Key::new(*mac_alg, &mac_key), &signed, &mac).map_err(|_| {
        if encrypted {
            Error::KeyIsEncrypted
        } else {
            Error::KeyIsCorrupt
        }
    })?;

    let public = PublicKey::from_bytes(&public_blob)?;
    if public.algorithm().as_str() != algorithm {
        return Err(Error::KeyIsCorrupt);
    }
    // What's left is padding to the cipher block, covered by the MAC.
    let mut key = PrivateKey::from_putty(&public, &mut Reader::new(&private))?;
    key.set_comment(comment);
    Ok(key)
}

fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), Error> {
    let failed = |_| Error::KeyIsCorrupt;
    let key = DecryptingKey::cbc(UnboundCipherKey::new(&cipher::AES_256, key).map_err(failed)?)
        .map_err(failed)?;
    let iv = DecryptionContext::Iv128(iv.try_into().map_err(failed)?);
    key.decrypt(data, iv).map_err(failed)?;
    Ok(())
}

struct Lines<'a>(core::str::Lines<'a>);

impl<'a> Lines<'a> {
    fn next(&mut self) -> Result<&'a str, Error> {
        self.0.next().ok_or(Error::CouldNotReadKey)
    }

    /// The value of the next line, which must be `name: value`, exactly.
    fn value(&mut self, name: &str) -> Result<&'a str, Error> {
        let rest = self.next()?.strip_prefix(name);
        match rest.and_then(|rest| rest.strip_prefix(':')) {
            Some("") => Ok(""),
            Some(rest) => rest.strip_prefix(' ').ok_or(Error::CouldNotReadKey),
            None => Err(Error::CouldNotReadKey),
        }
    }

    fn field(&mut self, name: &str) -> Result<&'a str, Error> {
        self.value(name).map(str::trim_end)
    }

    /// `name: <n>` and the base64 of the next `n` lines.
    fn blob(&mut self, name: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let count: usize = self
            .field(name)?
            .parse()
            .map_err(|_| Error::CouldNotReadKey)?;
        let len = self.0.clone().take(count).map(str::len).sum();
        let mut text = Zeroizing::new(String::with_capacity(len));
        for _ in 0..count {
            text.push_str(self.next()?.trim_end());
        }
        let blob = crate::base64::decode(text.as_bytes()).ok_or(Error::CouldNotReadKey)?;
        Ok(Zeroizing::new(blob))
    }

    fn argon2(&mut self) -> Result<(&'static argon2::Algorithm, Params, Vec<u8>), Error> {
        let alg = match self.field("Key-Derivation")? {
            "Argon2id" => &argon2::ARGON2ID,
            "Argon2i" => &argon2::ARGON2I,
            "Argon2d" => &argon2::ARGON2D,
            other => return Err(Error::unsupported(other.as_bytes())),
        };
        let mut number = |name| {
            self.field(name)?
                .parse::<u32>()
                .map_err(|_| Error::CouldNotReadKey)
        };
        let (memory, passes) = (number("Argon2-Memory")?, number("Argon2-Passes")?);
        let lanes = number("Argon2-Parallelism")?;
        if memory > MAX_MEMORY_KIB || passes > MAX_PASSES {
            return Err(Error::InvalidParameters);
        }
        let params = Params::new(memory, passes, lanes).map_err(|_| Error::InvalidParameters)?;
        let salt = hex(self.field("Argon2-Salt")?).ok_or(Error::CouldNotReadKey)?;
        Ok((alg, params, salt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PuTTY 0.85's test/cryptsuite.py, testPPKLoadSave: one key, four files.
    const FILES: [&str; 4] = [
        "PuTTY-User-Key-File-3: ssh-ed25519
Encryption: none
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
AAAAIGvvIpl8jyqn8Xufkw6v3FnEGtXF3KWw55AP3/AGEBpY
Private-MAC: 816c84093fc4877e8411b8e5139c5ce35d8387a2630ff087214911d67417a54d
",
        "PuTTY-User-Key-File-3: ssh-ed25519
Encryption: aes256-cbc
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Key-Derivation: Argon2id
Argon2-Memory: 8192
Argon2-Passes: 13
Argon2-Parallelism: 1
Argon2-Salt: 37c3911bfefc8c1d11ec579627d2b3d9
Private-Lines: 1
amviz4sVUBN64jLO3gt4HGXJosUArghc4Soi7aVVLb2Tir5Baj0OQClorycuaPRd
Private-MAC: 6f5e588e475e55434106ec2c3569695b03f423228b44993a9e97d52ffe7be5a8
",
        "PuTTY-User-Key-File-2: ssh-ed25519
Encryption: none
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
AAAAIGvvIpl8jyqn8Xufkw6v3FnEGtXF3KWw55AP3/AGEBpY
Private-MAC: 2a629acfcfbe28488a1ba9b6948c36406bc28422
",
        "PuTTY-User-Key-File-2: ssh-ed25519
Encryption: aes256-cbc
Comment: ed25519-key-20200105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F
JH1W
Private-Lines: 1
4/jKlTgC652oa9HLVGrMjHZw7tj0sKRuZaJPOuLhGTvb25Jzpcqpbi+Uf+y+uo+Z
Private-MAC: 5b1f6f4cc43eb0060d2c3e181bc0129343adba2b
",
    ];
    const PASSWORD: &[u8] = b"test-passphrase";

    #[test]
    fn reads_putty_files() {
        let keys = FILES.map(|file| decode(file, Some(PASSWORD)).unwrap());
        for key in &keys {
            assert_eq!(key.comment(), "ed25519-key-20200105");
            assert_eq!(
                *key.to_pkcs8_der().unwrap(),
                *keys[0].to_pkcs8_der().unwrap()
            );
        }
        assert_eq!(
            keys[0].public_key().blob(),
            hex(
                "0000000b7373682d65643235353139000000207242b33387688f57ff218bb639\
                 f6d9fd213ba54f3100d5b5cb64ca6e85247d56"
            )
            .unwrap()
        );

        for encrypted in [FILES[1], FILES[3]] {
            for wrong in [None, Some(&b"test-passphrasf"[..])] {
                assert!(matches!(
                    decode(encrypted, wrong),
                    Err(Error::KeyIsEncrypted)
                ));
            }
        }
        // The MAC covers a comment's every space.
        let spaced = format!(" {:x}  ", rand::random::<u32>());
        let header = format!("Comment: {spaced}\nComment:\n");
        let mut lines = Lines(header.lines());
        assert_eq!(lines.value("Comment").unwrap(), spaced);
        assert_eq!(lines.value("Comment").unwrap(), "");

        // Any change to what the MAC covers.
        let file = FILES[rand::random_range(0..4)];
        let at = file.find("Comment: ").unwrap() + 9 + rand::random_range(0..20);
        let mut tampered = file.as_bytes().to_vec();
        tampered[at] ^= 1;
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(decode(&tampered, Some(PASSWORD)).is_err());

        // Argon2 costs past the caps fail before any work.
        let costly = if rand::random() {
            let memory = rand::random_range(MAX_MEMORY_KIB + 1..=u32::MAX);
            FILES[1].replace("Memory: 8192", &format!("Memory: {memory}"))
        } else {
            let passes = rand::random_range(MAX_PASSES + 1..=u32::MAX);
            FILES[1].replace("Passes: 13", &format!("Passes: {passes}"))
        };
        assert!(matches!(
            decode(&costly, Some(PASSWORD)),
            Err(Error::InvalidParameters)
        ));
    }
}
