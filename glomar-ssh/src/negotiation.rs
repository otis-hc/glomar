//! Algorithm negotiation (RFC 4253 §7.1).

use std::borrow::Cow;

use crate::keys::certificate;
use crate::keys::{Algorithm, Certificate, EcdsaCurve, HashAlg, PrivateKey};
use crate::wire::{Reader, Writer as _};
use crate::{AlgorithmKind, Error, cipher, compression, kex, mac, msg};

/// Algorithms in order of preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preferred {
    /// Key exchange methods. Extension markers such as `ext-info-c` are
    /// added automatically.
    pub kex: Cow<'static, [kex::Name]>,
    /// Host key and signature algorithms. `Algorithm::Rsa { hash: None }`
    /// (`ssh-rsa`, SHA-1) and [`Algorithm::Dsa`] are not in
    /// [`Self::DEFAULT`]; listed, peers' signatures with them verify, but
    /// glomar never signs with them.
    pub key: Cow<'static, [Algorithm]>,
    /// Host key algorithms whose OpenSSH certificate types a client also
    /// offers, ahead of [`Self::key`]. Empty by default: a client should
    /// offer them only once its `check_server_key` knows which authorities
    /// to trust. Servers offer their certificates from
    /// `server::Config::certificates` instead.
    pub host_key_certificates: Cow<'static, [Algorithm]>,
    /// Ciphers.
    pub cipher: Cow<'static, [cipher::Name]>,
    /// MACs, for non-AEAD ciphers.
    pub mac: Cow<'static, [mac::Name]>,
    /// Compression.
    pub compression: Cow<'static, [compression::Name]>,
    /// Whether to go on with a peer that lacks strict key exchange
    /// (OpenSSH's `PROTOCOL` §1.10, in every OpenSSH since 9.6) when the
    /// exchange settles on `chacha20-poly1305@openssh.com`, or on a CBC
    /// cipher with an `-etm` MAC. The Terrapin attack (CVE-2023-48795)
    /// lets a man in the middle delete messages unnoticed from the start
    /// of such a session, such as the `EXT_INFO` that announces
    /// `server-sig-algs`. `false` by default: the exchange then fails with
    /// [`Error::TerrapinVulnerable`]. A peer without strict key exchange
    /// still connects over AES-GCM or CTR.
    pub allow_terrapin_vulnerable: bool,
}

const DEFAULT_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::MLKEM1024NISTP384_SHA384,
    kex::MLKEM768NISTP256_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::CURVE448_SHA512,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
];

pub(crate) const DEFAULT_KEYS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ed448,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    // Last, as in OpenSSH: a server adding a composite host key must not
    // displace the key clients already have in `known_hosts`.
    Algorithm::MlDsa44Ed25519,
    Algorithm::MlDsa87P384,
];

const DEFAULT_CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];

const DEFAULT_MACS: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
    mac::HMAC_SHA1_ETM,
    mac::HMAC_SHA1,
];

impl Preferred {
    /// The modern algorithms, post-quantum key exchange first. The legacy
    /// ones are in [`cipher::ALL_CIPHERS`] and [`mac::ALL_MAC_ALGORITHMS`].
    pub const DEFAULT: Self = Self {
        kex: Cow::Borrowed(DEFAULT_KEX),
        key: Cow::Borrowed(DEFAULT_KEYS),
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Borrowed(DEFAULT_CIPHERS),
        mac: Cow::Borrowed(DEFAULT_MACS),
        compression: Cow::Borrowed(&[compression::NONE]),
        allow_terrapin_vulnerable: false,
    };

    /// [`Self::DEFAULT`] with compression first, `zlib@openssh.com` before
    /// `zlib`. Servers never offer `zlib`, which compresses before
    /// authentication. Without the `zlib` feature, the same as
    /// [`Self::DEFAULT`].
    pub const COMPRESSED: Self = Self {
        compression: Cow::Borrowed(COMPRESSED),
        ..Self::DEFAULT
    };
}

const COMPRESSED: &[compression::Name] = &[
    #[cfg(feature = "zlib")]
    compression::ZLIB_LEGACY,
    #[cfg(feature = "zlib")]
    compression::ZLIB,
    compression::NONE,
];

impl Default for Preferred {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The algorithms a key exchange settled on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    /// Key exchange.
    pub kex: kex::Name,
    /// Host key signature algorithm.
    pub key: Algorithm,
    /// Cipher, client to server. Each direction may differ; see
    /// `server_cipher`.
    pub cipher: cipher::Name,
    /// Cipher, server to client.
    pub server_cipher: cipher::Name,
    /// MAC, client to server; [`mac::NONE`] with an AEAD cipher.
    pub client_mac: mac::Name,
    /// MAC, server to client.
    pub server_mac: mac::Name,
    /// Compression, server to client.
    pub server_compression: compression::Compression,
    /// Compression, client to server.
    pub client_compression: compression::Compression,
    /// Whether the peer's guessed first key exchange packet is ignored.
    pub ignore_guessed: bool,
    /// Whether a guessed packet was already ignored.
    pub guessed_ignored: bool,
    pub(crate) extensions: Extensions,
    /// Whether the host key is a certificate; [`Self::key`] is then the
    /// algorithm of the key in it.
    pub(crate) host_key_certificate: bool,
}

/// What the peer's `KEXINIT` markers enable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Extensions {
    /// Strict key exchange (OpenSSH's `PROTOCOL` §1.10, against Terrapin).
    pub(crate) strict_kex: bool,
    /// `SSH_MSG_EXT_INFO` (RFC 8308).
    pub(crate) peer_ext_info: bool,
}

impl Names {
    /// Whether strict key exchange (OpenSSH's `PROTOCOL` §1.10, against
    /// the Terrapin attack) is in force.
    #[must_use]
    pub const fn strict_kex(&self) -> bool {
        self.extensions.strict_kex
    }

    /// Whether, without strict key exchange, either direction is open to
    /// the Terrapin attack: ChaCha20-Poly1305, or CBC under an
    /// encrypt-then-MAC MAC (Bäumer et al., USENIX Security 2024, §5).
    pub(crate) fn terrapin_prone(&self) -> bool {
        [
            (self.cipher, self.client_mac),
            (self.server_cipher, self.server_mac),
        ]
        .into_iter()
        .any(|(cipher, mac)| match cipher.mode() {
            Some(cipher::Mode::ChaCha20Poly1305) => true,
            Some(cipher::Mode::Cbc(_)) => mac.mac().is_some_and(|m| m.etm),
            _ => false,
        })
    }
}

/// The name lists of a `KEXINIT`.
pub(crate) struct KexInit<'a> {
    pub(crate) kex: Vec<&'a str>,
    pub(crate) key: Vec<&'a str>,
    pub(crate) cipher: [Vec<&'a str>; 2],
    pub(crate) mac: [Vec<&'a str>; 2],
    pub(crate) compression: [Vec<&'a str>; 2],
    pub(crate) first_kex_follows: bool,
}

impl<'a> KexInit<'a> {
    pub(crate) fn parse(payload: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(payload);
        if r.u8()? != msg::KEXINIT {
            return Err(Error::KexInit);
        }
        r.bytes(16)?;
        let mut list = || r.name_list();
        let kex = list()?;
        let key = list()?;
        let cipher = [list()?, list()?];
        let mac = [list()?, list()?];
        let compression = [list()?, list()?];
        let _languages = [list()?, list()?];
        let first_kex_follows = r.bool()?;
        let _reserved = r.u32()?;
        Ok(Self {
            kex,
            key,
            cipher,
            mac,
            compression,
            first_kex_follows,
        })
    }
}

/// [`Preferred::key`] without `ssh-rsa`, whose SHA-1 signatures are never
/// made: what a server can sign with.
pub(crate) fn signature_algorithms(preferred: &Preferred) -> impl Iterator<Item = &Algorithm> {
    preferred
        .key
        .iter()
        .filter(|alg| **alg != Algorithm::Rsa { hash: None })
}

/// The host key algorithms a server can offer with `keys`, in `preferred`'s
/// order.
pub(crate) fn host_key_algorithms(preferred: &Preferred, keys: &[PrivateKey]) -> Vec<Algorithm> {
    signature_algorithms(preferred)
        .filter(|alg| keys.iter().any(|k| k.algorithm() == alg.key_type()))
        .copied()
        .collect()
}

/// The certificate types a server can offer: each certificate with its
/// private key, under the algorithms `preferred` allows for that key.
pub(crate) fn server_certificate_names(
    preferred: &Preferred,
    keys: &[PrivateKey],
    certificates: &[Certificate],
) -> Vec<String> {
    let mut names = Vec::new();
    for cert in certificates {
        if !keys
            .iter()
            .any(|k| k.public_key().same_key(cert.public_key()))
        {
            continue;
        }
        for alg in signature_algorithms(preferred) {
            let name = alg.to_certificate_type();
            if alg.key_type() == cert.algorithm() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Our `KEXINIT` payload. `first` adds the markers only the first one
/// carries.
pub(crate) fn kexinit(
    preferred: &Preferred,
    server: Option<(&[PrivateKey], &[Certificate])>,
    first: bool,
) -> Result<Vec<u8>, Error> {
    let server_keys = server.map(|(keys, _)| keys);
    let mut cookie = [0u8; 16];
    glomar::rand::fill(&mut cookie)?;
    let mut kex = usable("kex", &preferred.kex, kex::Name::is_supported)?;
    // RFC 8308 §2.1: the client's marker goes in every KEXINIT; strict key
    // exchange's only in the first.
    let (ext, strict) = if server_keys.is_some() {
        (
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        )
    } else {
        (
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        )
    };
    if first || server_keys.is_none() {
        kex.push(ext.as_ref());
    }
    if first {
        kex.push(strict.as_ref());
    }
    // Certificates first, so a peer that can takes one.
    let keys: Vec<String> = match server {
        None => preferred
            .host_key_certificates
            .iter()
            .map(Algorithm::to_certificate_type)
            .chain(preferred.key.iter().map(|a| a.as_str().to_owned()))
            .collect(),
        Some((keys, certificates)) => server_certificate_names(preferred, keys, certificates)
            .into_iter()
            .chain(
                host_key_algorithms(preferred, keys)
                    .iter()
                    .map(|a| a.as_str().to_owned()),
            )
            .collect(),
    };
    if keys.is_empty() {
        return Err(Error::InvalidConfig("no usable host key algorithm".into()));
    }
    let ciphers = usable("cipher", &preferred.cipher, |n| n.mode().is_some())?;
    // AEAD ciphers carry their own MAC, so only the others, and RFC 5647's
    // GCM names, need one.
    let needs_mac = preferred
        .cipher
        .iter()
        .any(|n| n.mode().is_some_and(|m| !m.is_aead() || m.is_rfc5647()));
    let macs = match usable("mac", &preferred.mac, |n| {
        n.mac().is_some() || n.is_rfc5647()
    }) {
        Err(_) if !needs_mac => Vec::new(),
        macs => macs?,
    };
    // A server inflates nothing before authentication: no `zlib`, as
    // OpenSSH's sshd since 7.4.
    let compression = usable("compression", &preferred.compression, |n| {
        compression::ALL_COMPRESSION_ALGORITHMS.contains(&&n)
            && (server_keys.is_none() || n != compression::ZLIB)
    })?;

    let mut out = vec![msg::KEXINIT];
    out.extend_from_slice(&cookie);
    out.put_name_list(&kex);
    out.put_name_list(&keys);
    for _ in 0..2 {
        out.put_name_list(&ciphers);
    }
    for _ in 0..2 {
        out.put_name_list(&macs);
    }
    for _ in 0..2 {
        out.put_name_list(&compression);
    }
    out.put_name_list::<&str>(&[]);
    out.put_name_list::<&str>(&[]);
    out.put_bool(false);
    out.put_u32(0);
    Ok(out)
}

/// The names of `preferred` this build implements, or
/// [`Error::InvalidConfig`] if there are none: such a list can only fail to
/// negotiate. russh never filters, since every name it has it implements.
fn usable<'a, N: Copy + AsRef<str>>(
    list: &str,
    preferred: &'a [N],
    supported: impl Fn(N) -> bool,
) -> Result<Vec<&'a str>, Error> {
    let names: Vec<&str> = preferred
        .iter()
        .filter(|n| supported(**n))
        .map(AsRef::as_ref)
        .collect();
    if names.is_empty() {
        let given: Vec<&str> = preferred.iter().map(AsRef::as_ref).collect();
        return Err(Error::InvalidConfig(format!(
            "no supported {list} algorithm in {given:?}"
        )));
    }
    Ok(names)
}

fn first_common<'a>(
    kind: AlgorithmKind,
    client: &[&'a str],
    server: &[&str],
    we_are_server: bool,
) -> Result<&'a str, Error> {
    client
        .iter()
        .find(|c| server.contains(c))
        .copied()
        .ok_or_else(|| {
            let owned = |names: &[&str]| names.iter().map(|s| (*s).to_owned()).collect();
            let (ours, theirs) = if we_are_server {
                (owned(server), owned(client))
            } else {
                (owned(client), owned(server))
            };
            Error::NoCommonAlgo { kind, ours, theirs }
        })
}

fn is_marker(name: &str) -> bool {
    [
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_SUPPORT_AS_SERVER,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ]
    .iter()
    .any(|m| m.as_ref() == name)
}

/// Picks the client's first choice the server supports, in each list.
pub(crate) fn negotiate(
    client: &KexInit<'_>,
    server: &KexInit<'_>,
    we_are_server: bool,
) -> Result<Names, Error> {
    let client_kex: Vec<&str> = client
        .kex
        .iter()
        .copied()
        .filter(|n| !is_marker(n))
        .collect();
    let kex = first_common(AlgorithmKind::Kex, &client_kex, &server.kex, we_are_server)?;
    let kex = kex::Name::try_from(kex).map_err(|()| Error::UnknownAlgo)?;
    let key = first_common(AlgorithmKind::Key, &client.key, &server.key, we_are_server)?;
    let host_key_certificate = certificate::certified(key.as_bytes()).is_some();
    let key = if host_key_certificate {
        Algorithm::new_certificate(key)
    } else {
        Algorithm::new(key)
    }
    .map_err(|_| Error::UnknownAlgo)?;

    let mut ciphers = [cipher::NONE; 2];
    let mut macs = [mac::NONE; 2];
    let mut compressions = [compression::Compression::None; 2];
    for dir in 0..2 {
        let (Some(c), Some(s)) = (client.cipher.get(dir), server.cipher.get(dir)) else {
            return Err(Error::KexInit);
        };
        let name = first_common(AlgorithmKind::Cipher, c, s, we_are_server)?;
        let cipher = cipher::Name::try_from(name).map_err(|()| Error::UnknownAlgo)?;
        let mode = cipher.mode().ok_or(Error::UnknownAlgo)?;
        if !mode.is_aead() || mode.is_rfc5647() {
            let (Some(c), Some(s)) = (client.mac.get(dir), server.mac.get(dir)) else {
                return Err(Error::KexInit);
            };
            let name = first_common(AlgorithmKind::Mac, c, s, we_are_server)?;
            let mac = mac::Name::try_from(name).map_err(|()| Error::UnknownAlgo)?;
            // RFC 5647 §5.1: its GCM names are chosen as both or neither.
            if mode.is_rfc5647() != mac.is_rfc5647()
                || (mode.is_rfc5647() && mac.as_ref() != cipher.as_ref())
            {
                return Err(Error::NoCommonAlgo {
                    kind: AlgorithmKind::Mac,
                    ours: vec![cipher.to_string()],
                    theirs: vec![mac.to_string()],
                });
            }
            if let Some(slot) = macs.get_mut(dir) {
                *slot = mac;
            }
        }
        let (Some(c), Some(s)) = (client.compression.get(dir), server.compression.get(dir)) else {
            return Err(Error::KexInit);
        };
        let name = first_common(AlgorithmKind::Compression, c, s, we_are_server)?;
        let name = compression::Name::try_from(name).map_err(|()| Error::UnknownAlgo)?;
        if let (Some(c), Some(z)) = (ciphers.get_mut(dir), compressions.get_mut(dir)) {
            *c = cipher;
            *z = compression::Compression::new(&name);
        }
    }

    let theirs = if we_are_server { client } else { server };
    let marked = |init: &KexInit<'_>, m: kex::Name| init.kex.contains(&m.as_ref());
    let strict_kex = marked(client, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT)
        && marked(server, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER);
    let peer_ext_info = if we_are_server {
        marked(client, kex::EXTENSION_SUPPORT_AS_CLIENT)
    } else {
        marked(server, kex::EXTENSION_SUPPORT_AS_SERVER)
    };
    // RFC 4253 §7.1: a guess is wrong unless both first choices match.
    let guess_right =
        client.kex.first() == server.kex.first() && client.key.first() == server.key.first();
    let [cipher, server_cipher] = ciphers;
    let [client_mac, server_mac] = macs;
    let [client_compression, server_compression] = compressions;
    Ok(Names {
        kex,
        key,
        cipher,
        server_cipher,
        client_mac,
        server_mac,
        server_compression,
        client_compression,
        ignore_guessed: theirs.first_kex_follows && !guess_right,
        guessed_ignored: false,
        extensions: Extensions {
            strict_kex,
            peer_ext_info,
        },
        host_key_certificate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejects(preferred: &Preferred) -> bool {
        matches!(kexinit(preferred, None, true), Err(Error::InvalidConfig(_)))
    }

    #[test]
    fn lists_without_an_implemented_algorithm_are_rejected() {
        assert!(rejects(&Preferred {
            kex: Cow::Borrowed(&[kex::NONE]),
            ..Preferred::DEFAULT
        }));
        assert!(rejects(&Preferred {
            cipher: Cow::Borrowed(&[cipher::AES_256_CTR]),
            mac: Cow::Borrowed(&[]),
            ..Preferred::DEFAULT
        }));
        // An AEAD cipher needs no MAC.
        assert!(!rejects(&Preferred {
            cipher: Cow::Borrowed(&[cipher::CHACHA20_POLY1305]),
            mac: Cow::Borrowed(&[]),
            ..Preferred::DEFAULT
        }));
    }
}
