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
writes OpenSSH's key formats.

Code written for russh 0.65 ports with a dependency rename, within the limits
below:

```toml
russh = { package = "glomar-ssh", version = "0.3" }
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

| Kind | Algorithms |
|---|---|
| Key exchange | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512`, `curve25519-sha256`, `curve448-sha512`, `ecdh-sha2-nistp256/384/521` |
| Keys | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256` |
| Ciphers | `chacha20-poly1305@openssh.com`, `aes256/128-gcm@openssh.com`, `aes256/192/128-ctr` |
| MACs | `hmac-sha2-512/256-etm@openssh.com`, `hmac-sha2-512/256`, `hmac-sha1(-etm)` |
| Compression | `none`; `zlib@openssh.com` and `zlib` with the `zlib` feature |

Strict key exchange (against the Terrapin attack) is used whenever the peer
offers it. Servers announce `server-sig-algs` (RFC 8308).

Compression is opt-in twice: the `zlib` feature builds it, and
`Preferred::COMPRESSED` offers it. Compressing before encrypting lets packet
lengths reveal how compressible the data is, as CRIME showed for TLS.
`zlib@openssh.com` starts only after authentication, so unauthenticated
peers never reach the decompressor; it's the only one OpenSSH still offers.

## Differences from russh

`scripts/api-compat.sh` checks the API against russh's;
`tools/api-compat-ssh.allow` lists every difference.

Left out on purpose:

- SHA-1 RSA signatures (`ssh-rsa`), CBC packet ciphers and 3DES. An RSA key
  with no hash signs with `rsa-sha2-256`, where russh falls back to SHA-1.
- DSA signing: `ssh-dss` (1024-bit DSA with SHA-1) verifies peers' host and
  user keys when `Preferred::key` lists `Algorithm::Dsa`, which the defaults
  don't; DSA private keys are refused.
- Compression by default: `Preferred::DEFAULT` offers only `none`, where
  russh's accepts zlib from a peer that asks. The feature is `zlib`, not
  `flate2`, and isn't on by default.
- The shared secret: `kex_done` always gets `None`.
- Caller-supplied randomness: `PrivateKey::random` takes only
  `ssh_key::rand_core::OsRng`, standing for glomar's system RNG.
- Names that would only be ignored: the CBC, 3DES and finite-field DH names,
  `client::Config::anonymous`, and `query_extension`'s contents. Code using
  them fails to compile.
- Types of other crates (ssh-key, ssh-encoding, flate2, pkcs8 and such) in the
  API, and the internals behind them: `client::Msg` and `server::Msg` are
  opaque, and one `ChannelOpenHandle` serves both sides.
- Finite-field Diffie-Hellman and group exchange.
- OpenSSL's legacy PKCS#5 key encryption (its key derivation is MD5),
  `chacha20-poly1305@openssh.com`-encrypted OpenSSH keys, and PuTTY keys.

Beyond russh: `sntrup761x25519-sha512`, `mlkem768nistp256-sha256`,
`mlkem1024nistp384-sha384`, `curve448-sha512`, and writing encrypted OpenSSH keys
(`PrivateKey::to_openssh_encrypted`). Private keys are read in OpenSSH's
format (encrypted as `ssh-keygen` does), PKCS#8 (plain or PBES2), PKCS#1
and RFC 5915.

## Testing against OpenSSH

`tests/openssh.rs` runs OpenSSH's `ssh` against our server and our client
against `sshd -i`, over every key exchange, cipher family and host key type.
With `--features zlib`, every other run is compressed (`zlib@openssh.com`).
It also trades encrypted keys with `ssh-keygen` and PKCS#8 keys with
`openssl`, and skips what isn't installed. `sshd` is looked up under `$GLOMAR_SSHD_ROOT`
(default `/`), so an extracted package works without installing it:

```sh
apt-get download openssh-server libwtmpdb0
for deb in *.deb; do dpkg -x "$deb" root; done
GLOMAR_SSHD_ROOT=$PWD/root cargo test -p glomar-ssh --features zlib
```

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.
