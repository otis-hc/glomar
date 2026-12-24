# Glomar SSH

[![docs.rs](https://img.shields.io/docsrs/glomar-ssh)](https://docs.rs/glomar-ssh)
[![MSRV](https://img.shields.io/crates/msrv/glomar-ssh)](https://crates.io/crates/glomar-ssh)
[![License](https://img.shields.io/crates/l/glomar-ssh)](https://crates.io/crates/glomar-ssh)

An SSH client and server with [russh]'s API, on tokio, backed by [glomar].
Pure Rust, no C, no build script.

> [!CAUTION]
> Not independently audited. Any 0.x release may break the API.

## Features

- Drop-in for russh 0.65.
- Interoperates with OpenSSH; reads and writes its key formats.
- Post-quantum key exchange only, by default (ML-KEM hybrids,
  `sntrup761x25519`).
- Post-quantum composite keys: `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`.
- Strict key exchange (Terrapin) whenever the peer offers it.
- Built-in [limits] against hostile peers.
- Reads PKCS#8, PKCS#1, RFC 5915, legacy PEM and PuTTY `.ppk` keys.
- Protocol core is a state machine without I/O.

## Install

```toml
russh = { package = "glomar-ssh", version = "0.6" }
```

Or as itself: `glomar-ssh = "0.6"`.
Some russh APIs differ on purpose:
[list](https://docs.rs/glomar-ssh/latest/glomar_ssh/#differences-from-russh).

## Example

```rust
let config = Arc::new(client::Config::default());
let mut session =
    client::connect(config, ("example.com", 22), handler).await?;

let key = keys::load_secret_key("/home/me/.ssh/id_ed25519", None)?;
let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
session.authenticate_publickey("me", key).await?;

let mut channel = session.channel_open_session().await?;
channel.exec(true, "uname -a").await?;
while let Some(msg) = channel.wait().await {
    if let ChannelMsg::Data { data } = msg {
        print!("{}", String::from_utf8_lossy(&data));
    }
}
```

`handler` implements `client::Handler`. Its default `check_server_key`
rejects every host key. The
[full example](https://docs.rs/glomar-ssh/latest/glomar_ssh/#example) checks
a known key.

Servers implement `server::Handler` and run with `server::run_stream` or
`server::Server`.

## Default algorithms

| Kind | `Preferred::DEFAULT` |
|---|---|
| Key exchange | `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512` |
| Keys | Ed25519, Ed448, ECDSA, RSA (SHA-2), ML-DSA composites |
| Ciphers | ChaCha20-Poly1305, AES-GCM, AES-CTR |
| MACs | HMAC-SHA2 (ETM first), HMAC-SHA1 |
| Compression | `none` |

Classical key exchange, legacy ciphers and MACs, and zlib are opt-in.
[Full list](https://docs.rs/glomar-ssh/latest/glomar_ssh/#supported-algorithms).

## See also

- [`glomar`](https://crates.io/crates/glomar): the cryptography, with the
  `ring` and `aws-lc-rs` APIs
- [`glomar-rustls`](https://crates.io/crates/glomar-rustls): a rustls provider
- [`glomar-pgp`](https://crates.io/crates/glomar-pgp): OpenPGP with rPGP's API

## License

Licensed under either [0BSD](https://opensource.org/license/0bsd) or
[Apache-2.0](https://opensource.org/license/apache-2-0), at your option. Unless
you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this crate shall be licensed as above, without any additional
terms or conditions.

[russh]: https://github.com/Eugeny/russh
[glomar]: https://crates.io/crates/glomar
[limits]: https://docs.rs/glomar-ssh/latest/glomar_ssh/#limits
