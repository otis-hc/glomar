//! OpenSSH's `known_hosts` files, as `sshd(8)` describes them.

use std::io::{BufRead as _, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use glomar::hmac;

use super::{Error, PublicKey};

/// Whether `pubkey` is `host`'s key in `~/.ssh/known_hosts`.
///
/// # Errors
///
/// As [`check_known_hosts_path`], and [`Error::NoHomeDir`].
pub fn check_known_hosts(host: &str, port: u16, pubkey: &PublicKey) -> Result<bool, Error> {
    check_known_hosts_path(host, port, pubkey, known_hosts_path()?)
}

/// Whether `pubkey` is `host`'s key in the file at `path`: `Ok(false)` if
/// the file lists no key of its type for the host.
///
/// `Ok(false)` doesn't mean the host is new: it may be known by a key of
/// another type, which a man in the middle can choose not to offer. See
/// [`known_host_keys_path`] before trusting on first use.
///
/// # Errors
///
/// [`Error::KeyChanged`] with the line of an `@revoked` entry for `pubkey`,
/// or, if no line lists `pubkey`, of the first with another key of its
/// type: as `sshd(8)` says, any line that matches will do. [`Error::IO`]
/// if the file exists but can't be read.
pub fn check_known_hosts_path<P: AsRef<Path>>(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    path: P,
) -> Result<bool, Error> {
    let entries = entries(host, port, path.as_ref())?;
    if let Some(revoked) = entries.iter().find(|e| e.revoked && e.key.same_key(pubkey)) {
        return Err(Error::KeyChanged { line: revoked.line });
    }
    let mut changed = None;
    for entry in entries
        .iter()
        .filter(|e| !e.revoked && e.key.algorithm() == pubkey.algorithm())
    {
        if entry.key.same_key(pubkey) {
            return Ok(true);
        }
        changed.get_or_insert(entry.line);
    }
    changed.map_or(Ok(false), |line| Err(Error::KeyChanged { line }))
}

/// `host`'s keys in `~/.ssh/known_hosts`, with their 1-based lines.
///
/// # Errors
///
/// As [`known_host_keys_path`], and [`Error::NoHomeDir`].
pub fn known_host_keys(host: &str, port: u16) -> Result<Vec<(usize, PublicKey)>, Error> {
    known_host_keys_path(host, port, known_hosts_path()?)
}

/// `host`'s keys in the file at `path`, with their 1-based lines; none if
/// the file doesn't exist. Revoked keys, certificate authorities and keys
/// of types not supported here are left out.
///
/// # Errors
///
/// [`Error::IO`] if the file exists but can't be read.
pub fn known_host_keys_path<P: AsRef<Path>>(
    host: &str,
    port: u16,
    path: P,
) -> Result<Vec<(usize, PublicKey)>, Error> {
    Ok(entries(host, port, path.as_ref())?
        .into_iter()
        .filter(|e| !e.revoked)
        .map(|e| (e.line, e.key))
        .collect())
}

/// Adds `pubkey` for `host` to `~/.ssh/known_hosts`.
///
/// # Errors
///
/// As [`learn_known_hosts_path`], and [`Error::NoHomeDir`].
pub fn learn_known_hosts(host: &str, port: u16, pubkey: &PublicKey) -> Result<(), Error> {
    learn_known_hosts_path(host, port, pubkey, known_hosts_path()?)
}

/// Appends `pubkey` for `host` to the file at `path`, creating it and its
/// directory (mode 0700 on Unix) if needed. The host name is written in
/// lowercase, not hashed.
///
/// # Errors
///
/// [`Error::InvalidParameters`] if `host` wouldn't read back as that one
/// name: if it's empty, has whitespace, control characters or any of
/// `,*?!`, starts with `|`, `#` or `@`, or has the form `[name]:port`.
/// [`Error::IO`] if the file can't be written.
pub fn learn_known_hosts_path<P: AsRef<Path>>(
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    path: P,
) -> Result<(), Error> {
    if !is_plain_name(host) {
        return Err(Error::InvalidParameters);
    }
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        // As `ssh` makes `~/.ssh`.
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)?;
    let mut last = [0; 1];
    let newline = file.seek(SeekFrom::End(-1)).is_ok()
        && file.read_exact(&mut last).is_ok()
        && last != *b"\n";
    let mut line = String::new();
    if newline {
        line.push('\n');
    }
    line.push_str(&host_pattern(host, port));
    line.push(' ');
    let mut key = pubkey.clone();
    key.set_comment("");
    line.push_str(&key.to_openssh()?);
    line.push('\n');
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn known_hosts_path() -> Result<PathBuf, Error> {
    std::env::home_dir()
        .map(|home| home.join(".ssh").join("known_hosts"))
        .ok_or(Error::NoHomeDir)
}

/// How a host is written and hashed: in lowercase as `ssh` does, and as
/// `[host]:port` unless the port is 22.
fn host_pattern(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

/// Whether `host`, as the file's first field, is that name and nothing else.
fn is_plain_name(host: &str) -> bool {
    let special = |c: char| c.is_whitespace() || c.is_control() || ",*?!".contains(c);
    let with_port = host.starts_with('[') && host.contains("]:");
    !host.is_empty() && !with_port && !host.starts_with(['|', '#', '@']) && !host.contains(special)
}

struct Entry {
    line: usize,
    revoked: bool,
    key: PublicKey,
}

/// The file's entries for `host`; none if it doesn't exist.
fn entries(host: &str, port: u16, path: &Path) -> Result<Vec<Entry>, Error> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let name = host_pattern(host, port);
    let mut found = Vec::new();
    for (i, line) in std::io::BufReader::new(file).split(b'\n').enumerate() {
        let line = line?;
        // As OpenSSH, one stray byte doesn't take the file's other keys.
        let line = String::from_utf8_lossy(&line);
        let mut fields = line.split_whitespace();
        let (revoked, hosts) = match fields.next() {
            Some("@revoked") => (true, fields.next()),
            Some("@cert-authority") => continue,
            Some(first) if !first.starts_with('#') => (false, Some(first)),
            _ => continue,
        };
        let (Some(hosts), Some(kind), Some(encoded)) = (hosts, fields.next(), fields.next()) else {
            continue;
        };
        if !hosts_match(&name, hosts) {
            continue;
        }
        let Ok(key) = PublicKey::from_openssh(&format!("{kind} {encoded}")) else {
            continue;
        };
        found.push(Entry {
            line: i.saturating_add(1),
            revoked,
            key,
        });
    }
    Ok(found)
}

/// Whether `name` matches a comma-separated list of patterns: a hashed
/// name, or `*` and `?` wildcards; any negated (`!`) match excludes.
fn hosts_match(name: &str, patterns: &str) -> bool {
    let mut matched = false;
    for pattern in patterns.split(',') {
        if let Some(hashed) = pattern.strip_prefix("|1|") {
            matched |= hashed_match(name, hashed);
        } else if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_match(name.as_bytes(), negated.as_bytes()) {
                return false;
            }
        } else {
            matched |= wildcard_match(name.as_bytes(), pattern.as_bytes());
        }
    }
    matched
}

/// `|1|<base64 salt>|<base64 HMAC-SHA1(salt, name)>`, as `ssh-keygen -H`.
fn hashed_match(name: &str, hashed: &str) -> bool {
    let Some((salt, mac)) = hashed.split_once('|') else {
        return false;
    };
    let (Some(salt), Some(mac)) = (
        crate::base64::decode(salt.as_bytes()),
        crate::base64::decode(mac.as_bytes()),
    ) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
    hmac::verify(&key, name.as_bytes(), &mac).is_ok()
}

/// OpenSSH's `match_pattern`: `*` any run, `?` any one character,
/// case-insensitive as host names.
fn wildcard_match(name: &[u8], pattern: &[u8]) -> bool {
    let (mut n, mut p) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p = p.saturating_add(1);
            }
            Some(&c) if c == b'?' || name.get(n).is_some_and(|b| b.eq_ignore_ascii_case(&c)) => {
                n = n.saturating_add(1);
                p = p.saturating_add(1);
            }
            _ => match star {
                Some((sp, sn)) => {
                    p = sp.saturating_add(1);
                    n = sn.saturating_add(1);
                    star = Some((sp, n));
                }
                None => return false,
            },
        }
    }
    pattern
        .get(p..)
        .unwrap_or_default()
        .iter()
        .all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ssh_key::rand_core::OsRng;
    use crate::keys::{Algorithm, EcdsaCurve, PrivateKey};

    struct TempFile(PathBuf);

    impl Drop for TempFile {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(self.0.parent().unwrap()));
        }
    }

    fn temp_file() -> TempFile {
        let dir = std::env::temp_dir().join(format!("glomar-kh-{:016x}", rand::random::<u64>()));
        TempFile(dir.join("ssh").join("known_hosts"))
    }

    fn key(alg: Algorithm) -> PublicKey {
        PrivateKey::random(&mut OsRng, alg)
            .unwrap()
            .public_key()
            .clone()
    }

    #[test]
    fn learn_check_and_patterns() {
        let file = temp_file();
        let ed = key(Algorithm::Ed25519);
        let ecdsa = key(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        });
        let port = rand::random_range(1..=u16::MAX);
        let host = format!("h{:08x}.example", rand::random::<u32>());

        assert!(!check_known_hosts_path(&host, port, &ed, &file.0).unwrap());
        for bad in ["a\nb", "a,b", "*", "@revoked", "[a]:22", ""] {
            assert!(matches!(
                learn_known_hosts_path(bad, port, &ed, &file.0),
                Err(Error::InvalidParameters)
            ));
        }
        learn_known_hosts_path(&host.to_uppercase(), port, &ed, &file.0).unwrap();
        assert!(std::fs::read_to_string(&file.0).unwrap().contains(&host));
        assert!(check_known_hosts_path(&host, port, &ed, &file.0).unwrap());
        // Another type isn't known, and another key of the type changed.
        assert!(!check_known_hosts_path(&host, port, &ecdsa, &file.0).unwrap());
        let other = key(Algorithm::Ed25519);
        assert!(matches!(
            check_known_hosts_path(&host, port, &other, &file.0),
            Err(Error::KeyChanged { line: 1 })
        ));
        // A host may have several keys of a type: any line will do.
        learn_known_hosts_path(&host, port, &other, &file.0).unwrap();
        assert!(check_known_hosts_path(&host, port, &other, &file.0).unwrap());
        assert!(matches!(
            check_known_hosts_path(&host, port, &key(Algorithm::Ed25519), &file.0),
            Err(Error::KeyChanged { line: 1 })
        ));

        // Hashed, wildcard and negated names; comments; revocation.
        let salt: Vec<u8> = (0..20).map(|_| rand::random()).collect();
        let mac = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt),
            b"hashed.example",
        );
        let hashed = format!(
            "|1|{}|{}",
            crate::base64::encode(&salt),
            crate::base64::encode(mac.as_ref())
        );
        let line = |hosts: &str, k: &PublicKey| format!("{hosts} {}\n", k.to_openssh().unwrap());
        let mut text = b"# a comment in Latin-1: caf\xe9\n".to_vec();
        for entry in [
            line(&hashed, &ecdsa),
            line("*.wild.example,!bad.wild.example", &ecdsa),
            format!("@revoked {}", line("*.example", &other)),
        ] {
            text.extend_from_slice(entry.as_bytes());
        }
        std::fs::write(&file.0, text).unwrap();
        assert!(check_known_hosts_path("hashed.example", 22, &ecdsa, &file.0).unwrap());
        assert!(!check_known_hosts_path("other.example", 22, &ecdsa, &file.0).unwrap());
        assert!(check_known_hosts_path("a.WILD.example", 22, &ecdsa, &file.0).unwrap());
        assert!(!check_known_hosts_path("bad.wild.example", 22, &ecdsa, &file.0).unwrap());
        assert!(matches!(
            check_known_hosts_path("any.example", 22, &other, &file.0),
            Err(Error::KeyChanged { line: 4 })
        ));
        let keys = known_host_keys_path("x.wild.example", 22, &file.0).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, 3);
    }
}
