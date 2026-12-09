# Glomar SSH

[![docs.rs](https://img.shields.io/docsrs/glomar-ssh)](https://docs.rs/glomar-ssh)
[![MSRV](https://img.shields.io/crates/msrv/glomar-ssh)](https://crates.io/crates/glomar-ssh)
[![License](https://img.shields.io/crates/l/glomar-ssh)](https://crates.io/crates/glomar-ssh)

> [!CAUTION]
> Nobody independent has audited this code yet, and while it's on 0.x any
> release may break the API.

An SSH client and server with [russh]'s API, on tokio, backed by [glomar].
All of the cryptography comes from glomar: key exchange, signatures, packet
ciphers, MACs and randomness. It interoperates with OpenSSH, and reads and
writes OpenSSH's key formats. It's pure Rust: no C, no assembly
but glomar's formally proven curve code, and no build script.

Code written for russh 0.65 ports with a dependency rename, within the limits
below:

```toml
russh = { package = "glomar-ssh", version = "0.5" }
```

The protocol core is a state machine without I/O; the tokio session tasks
only move bytes and messages.

[russh]: https://github.com/Eugeny/russh
[glomar]: https://crates.io/crates/glomar

## Usage

```rust
let config = Arc::new(client::Config::default());
let mut session = client::connect(config, ("example.com", 22), handler).await?;
let key = Arc::new(keys::load_secret_key("/home/me/.ssh/id_ed25519", None)?);
session
    .authenticate_publickey("me", PrivateKeyWithHashAlg::new(key, None))
    .await?;

let mut channel = session.channel_open_session().await?;
channel.exec(true, "uname -a").await?;
while let Some(msg) = channel.wait().await {
    if let ChannelMsg::Data { data } = msg {
        print!("{}", String::from_utf8_lossy(&data));
    }
}
```

`handler` implements `client::Handler`, whose `check_server_key` rejects
every host key by default. Servers implement `server::Handler` and run with
`server::run_stream` or a `server::Server`. The
[crate docs](https://docs.rs/glomar-ssh) have a full example.

## Algorithms

`Preferred::DEFAULT` offers these, in this order:

| Kind | Algorithms |
|---|---|
| Key exchange | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512` |
| Keys | `ssh-ed25519`, `ssh-ed448`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256`, `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` |
| Ciphers | `chacha20-poly1305@openssh.com`, `aes256/128-gcm@openssh.com`, `aes256/192/128-ctr` |
| MACs | `hmac-sha2-512/256-etm@openssh.com`, `hmac-sha2-512/256`, `hmac-sha1(-etm)` |
| Compression | `none` |

These negotiate only when listed in `Preferred`, for peers that offer nothing
better (`kex::ALL_KEX_ALGORITHMS`, `cipher::ALL_CIPHERS` and
`mac::ALL_MAC_ALGORITHMS` have them all):

| Kind | Algorithms |
|---|---|
| Key exchange | `curve25519-sha256`, `curve448-sha512`, `ecdh-sha2-nistp256/384/521`; `mlkem1024-sha384`, `mlkem768-sha256`, `mlkem512-sha256` (ML-KEM alone) |
| Keys | `ssh-rsa` (SHA-1) and `ssh-dss`, verification only |
| Ciphers | `AEAD_AES_256/128_GCM`; `aes256/192/128-cbc`; Twofish, 3DES, Blowfish, CAST-128 and IDEA in CTR and CBC; `des-cbc` |
| MACs | `umac-128/64(-etm)@openssh.com`; `hmac-sha1-96`, `hmac-md5(-96)`, `hmac-ripemd160`, each also `-etm@openssh.com` |
| Compression | `zlib@openssh.com` and `zlib`, with the `zlib` feature |

Key exchange is post-quantum only by default; every OpenSSH since 9.0 offers
`sntrup761x25519`. Add the classical methods to `Preferred::kex` for older
peers.

Strict key exchange (against the Terrapin attack) is used whenever the peer
offers it. Servers announce `server-sig-algs` (RFC 8308).

Compression is opt-in twice: the `zlib` feature builds it, and
`Preferred::COMPRESSED` offers it. Compressing before encrypting lets packet
lengths reveal how compressible the data is, as CRIME showed for TLS.
`zlib@openssh.com` starts only after authentication, so unauthenticated
peers never reach the decompressor; it's the only one OpenSSH still offers.

## Differences from russh

`scripts/api-compat.sh` checks the API against russh's;
`tools/allow/api-compat-ssh.allow` lists every difference.

Left out on purpose:

- Signing with SHA-1 (`ssh-rsa`) or DSA (`ssh-dss`). An RSA key with no hash
  signs with `rsa-sha2-256`, where russh falls back to SHA-1. Peers'
  `ssh-rsa` and `ssh-dss` host and user keys verify when `Preferred::key`
  lists `Algorithm::Rsa { hash: None }` or `Algorithm::Dsa`, which the
  defaults don't; DSA private keys are refused.
- Compression by default: `Preferred::DEFAULT` offers only `none`, where
  russh's accepts zlib from a peer that asks. The feature is `zlib`, not
  `flate2`, and isn't on by default.
- The shared secret: `kex_done` always gets `None`.
- Caller-supplied randomness: `PrivateKey::random` takes only
  `ssh_key::rand_core::OsRng`, standing for glomar's system RNG.
- Names that would only be ignored: the finite-field DH key exchange names,
  `client::Config::anonymous`, and `query_extension`'s contents. Code using
  them fails to compile.
- Types of other crates (ssh-key, ssh-encoding, flate2, pkcs8 and such) in the
  API, and the internals behind them: `client::Msg` and `server::Msg` are
  opaque, and one `ChannelOpenHandle` serves both sides.

Not supported:

- Finite-field Diffie-Hellman and group exchange.
- `chacha20-poly1305@openssh.com`-encrypted OpenSSH keys, PuTTY's version 1
  keys, and writing `.ppk` or legacy PEM.

Beyond russh: `sntrup761x25519-sha512`, `mlkem768nistp256-sha256`,
`mlkem1024nistp384-sha384`, ML-KEM alone, `curve448-sha512`, `ssh-ed448`,
the post-quantum composite keys `ssh-mldsa44-ed25519` (OpenSSH 10.6) and
`ssh-mldsa87-p384` with their `-cert` certificates,
`.ppk` and legacy PEM keys, [limits] against hostile peers, UMAC, RFC 5647's
`AEAD_AES_*_GCM`, the Twofish, Blowfish, CAST-128, IDEA and DES ciphers, the
truncated, MD5 and RIPEMD-160 MACs, and writing encrypted OpenSSH keys
(`PrivateKey::to_openssh_encrypted`). Private keys are read in OpenSSH's
format (encrypted as `ssh-keygen` does), PKCS#8 (plain or PBES2), PKCS#1
and RFC 5915 (both also under OpenSSL's legacy encryption, whose key
derivation is one MD5), and PuTTY's `.ppk` versions 2 and 3.

[limits]: https://docs.rs/glomar-ssh/latest/glomar_ssh/#limits

## Testing against OpenSSH

`tests/openssh.rs` runs OpenSSH's `ssh` against our server and our client
against `sshd -i`, over the key exchanges, cipher families and host key
types both have,
and the legacy ciphers and MACs OpenSSH still builds (CBC, 3DES, UMAC, the
truncated and MD5 HMACs).
With `--features zlib`, every other run is compressed (`zlib@openssh.com`).
It also trades encrypted keys with `ssh-keygen` and PKCS#8 keys with
`openssl`, and skips what isn't installed. `sshd` is looked up under `$GLOMAR_SSHD_ROOT`
(default `/`), so an extracted package works without installing it:

```sh
apt-get download openssh-server libwtmpdb0
for deb in *.deb; do dpkg -x "$deb" root; done
GLOMAR_SSHD_ROOT=$PWD/root cargo test -p glomar-ssh --features zlib
```

## See also

- [`glomar`](https://crates.io/crates/glomar): the cryptography underneath, with the `ring` and `aws-lc-rs` APIs
- [`glomar-rustls`](https://crates.io/crates/glomar-rustls): a rustls provider
- [`glomar-pgp`](https://crates.io/crates/glomar-pgp): OpenPGP with rPGP's API

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
