//! The Cleartext Signature Framework (RFC 9580 §7).

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};

use super::ArmorOptions;
use super::message::MAX_SIGNATURES;
use crate::armor::{self, BlockType, DearmorOptions, Headers};
use crate::crypto::hash::HashAlgorithm;
use crate::errors::{Error, Result, backtrace};
use crate::packet::{
    Packet, PacketParser, PacketTrait, Signature, SignatureConfig, SignatureType, SignatureVersion,
    Subpacket, SubpacketData, V5Literal,
};
use crate::ser::Serialize;
use crate::types::{KeyVersion, Password, SigningKey, Timestamp, VerifyingKey};

const HEADER_LINE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";

/// A message signed in the clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleartextSignedMessage {
    csf_encoded_text: String,
    hashes: Vec<HashAlgorithm>,
    signatures: Vec<Signature>,
}

impl CleartextSignedMessage {
    /// Signs `text` with `key` under `config`.
    ///
    /// # Errors
    ///
    /// If the signature type is not text or signing fails.
    pub fn new(
        text: &str,
        config: SignatureConfig,
        key: &impl SigningKey,
        key_pw: &Password,
    ) -> Result<Self> {
        ensure!(
            config.typ() == SignatureType::Text,
            "expected a text signature"
        );
        let hash = config.hash_alg;
        let csf_encoded_text = dash_escape(text);
        let signed = signed_text(&csf_encoded_text);
        let mut hasher = config.into_hasher()?;
        hasher.update(signed.as_bytes());
        let signature = hasher.sign_document(key, key_pw, V5Literal::Cleartext)?;
        Ok(Self {
            csf_encoded_text,
            hashes: vec![hash],
            signatures: vec![signature],
        })
    }

    /// Signs `text` with `key`, its default hash and rPGP's subpackets.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn sign<R>(rng: R, text: &str, key: &impl SigningKey, key_pw: &Password) -> Result<Self>
    where
        R: rand_core::CryptoRng + rand_core::RngCore,
    {
        let mut config = SignatureConfig::from_key(rng, key, SignatureType::Text)?;
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint()))?,
        ];
        if key.version() <= KeyVersion::V4 {
            config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
                key.legacy_key_id(),
            ))?];
        }
        Self::new(text, config, key, key_pw)
    }

    /// `text` with the signatures `signer` makes over its signed form.
    ///
    /// # Errors
    ///
    /// If the signer fails or returns an invalid number or type of signatures.
    pub fn new_many<F>(text: &str, signer: F) -> Result<Self>
    where
        F: FnOnce(&str) -> Result<Vec<Signature>>,
    {
        let csf_encoded_text = dash_escape(text);
        let signatures = signer(&signed_text(&csf_encoded_text))?;
        ensure!(
            (1..=MAX_SIGNATURES).contains(&signatures.len()),
            "invalid signature count"
        );
        let mut hashes = BTreeSet::new();
        for sig in &signatures {
            ensure!(
                sig.typ() == Some(SignatureType::Text),
                "expected a text signature"
            );
            hashes.insert(u8::from(sig.hash_alg().ok_or(Error::InvalidInput {
                backtrace: backtrace(),
            })?));
        }
        Ok(Self {
            csf_encoded_text,
            hashes: hashes.into_iter().map(HashAlgorithm::from).collect(),
            signatures,
        })
    }

    /// The signatures.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The first signature `key` verifies.
    ///
    /// # Errors
    ///
    /// If none does.
    pub fn verify(&self, key: &impl VerifyingKey) -> Result<&Signature> {
        let text = self.signed_text();
        self.signatures
            .iter()
            .find(|sig| {
                sig.verify_document(key, text.as_bytes(), V5Literal::Cleartext)
                    .is_ok()
            })
            .ok_or_else(|| format_err!("No matching signature found"))
    }

    /// Runs `verifier` on each signature with the signed text.
    ///
    /// # Errors
    ///
    /// The first error `verifier` returns.
    pub fn verify_many<F>(&self, verifier: F) -> Result<()>
    where
        F: Fn(usize, &Signature, &[u8]) -> Result<()>,
    {
        let text = self.signed_text();
        self.signatures
            .iter()
            .enumerate()
            .try_for_each(|(i, sig)| verifier(i, sig, text.as_bytes()))
    }

    /// The text as signed: unescaped, trailing blanks removed, CR LF line
    /// endings.
    #[must_use]
    pub fn signed_text(&self) -> String {
        signed_text(&self.csf_encoded_text)
    }

    /// The dash-escaped text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.csf_encoded_text
    }

    /// Reads an armored message.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn from_armor<R: Read>(bytes: R) -> Result<(Self, Headers)> {
        Self::from_armor_buf(BufReader::new(bytes), DearmorOptions::default())
    }

    /// Reads an armored message.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn from_string(input: &str) -> Result<(Self, Headers)> {
        Self::from_armor_buf(input.as_bytes(), DearmorOptions::default())
    }

    /// Reads an armored message with `opt`.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn from_armor_buf<R: BufRead>(b: R, opt: DearmorOptions) -> Result<(Self, Headers)> {
        let (typ, headers, leading, rest) =
            armor::Dearmor::with_options(b, opt).read_only_header()?;
        ensure!(typ == BlockType::CleartextMessage, "unexpected block type");
        ensure!(
            !leading,
            "must not have leading data for a cleartext message"
        );
        Self::from_armor_after_header(rest, headers, opt)
    }

    /// Reads the text and signature after the header.
    ///
    /// # Errors
    ///
    /// If it is malformed.
    pub fn from_armor_after_header<R: BufRead>(
        mut b: R,
        headers: Headers,
        opt: DearmorOptions,
    ) -> Result<(Self, Headers)> {
        let hashes = validate_headers(headers)?;
        let (csf_encoded_text, prefix) = read_cleartext_body(&mut b, opt.limit)?;
        let mut dearmor = armor::Dearmor::with_options(std::io::Cursor::new(prefix).chain(b), opt);
        dearmor.read_header()?;
        ensure!(
            dearmor.typ == Some(BlockType::Signature),
            "invalid block type"
        );
        let mut signatures = Vec::new();
        for packet in PacketParser::new(BufReader::new(&mut dearmor)) {
            match packet? {
                Packet::Signature(_) if signatures.len() >= MAX_SIGNATURES => {
                    bail!("more than {MAX_SIGNATURES} signatures on one message")
                }
                Packet::Signature(sig) => {
                    ensure!(
                        sig.typ() == Some(SignatureType::Text),
                        "expected a text signature"
                    );
                    signatures.push(sig);
                }
                p => bail!("unexpected packet {:?}", p.tag()),
            }
        }
        ensure!(!signatures.is_empty(), "missing cleartext signature");
        let (_, headers, _, rest) = dearmor.into_parts();
        ensure!(!has_rest(rest)?, "unexpected trailing data");
        Ok((
            Self {
                csf_encoded_text,
                hashes,
                signatures,
            },
            headers,
        ))
    }

    /// Writes the message armored.
    ///
    /// # Errors
    ///
    /// If writing fails.
    pub fn to_armored_writer(&self, writer: &mut impl Write, opts: ArmorOptions<'_>) -> Result<()> {
        writeln!(writer, "{HEADER_LINE}")?;
        let legacy = self
            .signatures
            .iter()
            .any(|s| matches!(s.version(), SignatureVersion::V4 | SignatureVersion::V5));
        if legacy {
            // GnuPG refuses names in lower case (RFC 9580 §9.5 has them in
            // upper case), and signatures without the header.
            for hash in &self.hashes {
                writeln!(writer, "Hash: {}", hash.to_string().to_uppercase())?;
            }
        }
        writeln!(writer)?;
        writer.write_all(self.csf_encoded_text.as_bytes())?;
        // Keep a final lone CR separate from the unsigned line ending.
        if self.csf_encoded_text.ends_with('\r') {
            writer.write_all(b"\r")?;
        }
        writer.write_all(b"\n")?;
        armor::write(
            &Signatures(&self.signatures),
            BlockType::Signature,
            writer,
            opts.headers,
            opts.include_checksum && legacy,
        )
    }

    /// The message armored.
    ///
    /// # Errors
    ///
    /// If serializing fails.
    pub fn to_armored_bytes(&self, opts: ArmorOptions<'_>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.to_armored_writer(&mut out, opts)?;
        Ok(out)
    }

    /// The message armored.
    ///
    /// # Errors
    ///
    /// If serializing fails.
    pub fn to_armored_string(&self, opts: ArmorOptions<'_>) -> Result<String> {
        Ok(String::from_utf8(self.to_armored_bytes(opts)?).map_err(|e| e.utf8_error())?)
    }
}

struct Signatures<'a>(&'a [Signature]);

impl Serialize for Signatures<'_> {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.0
            .iter()
            .try_for_each(|sig| sig.to_writer_with_header(w))
    }

    fn write_len(&self) -> usize {
        self.0
            .iter()
            .map(PacketTrait::write_len_with_header)
            .fold(0, usize::saturating_add)
    }
}

fn validate_headers(headers: Headers) -> Result<Vec<HashAlgorithm>> {
    let mut hashes = Vec::new();
    for (name, values) in headers {
        ensure!(name == "Hash", "unexpected header {name}");
        for value in values {
            let hash = value
                .parse::<HashAlgorithm>()
                .map_err(|_| format_err!("unknown hash algorithm {value}"))?;
            ensure!(
                hash.digest_size().is_some(),
                "invalid hash algorithm {value}"
            );
            hashes.push(hash);
        }
    }
    Ok(hashes)
}

fn dash_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.starts_with('-') || line.starts_with("From ") {
            out.push_str("- ");
        }
        out.push_str(line);
    }
    out
}

fn signed_text(csf: &str) -> String {
    let mut out = String::with_capacity(csf.len().saturating_add(csf.len().div_ceil(32)));
    for line in csf.split_inclusive('\n') {
        let content = line
            .strip_suffix('\n')
            .map_or(line, |l| l.strip_suffix('\r').unwrap_or(l));
        out.push_str(
            content
                .strip_prefix("- ")
                .unwrap_or(content)
                .trim_end_matches([' ', '\t']),
        );
        match line.get(content.len()..) {
            // A CR the trimmed blanks separated from the LF joins it.
            Some("\n") if out.ends_with('\r') => out.push('\n'),
            Some("\n" | "\r\n") => out.push_str("\r\n"),
            _ => {}
        }
    }
    out
}

fn has_rest<R: BufRead>(mut b: R) -> Result<bool> {
    let mut buf = [0; 64];
    loop {
        let n = b.read(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        if buf
            .get(..n)
            .unwrap_or_default()
            .iter()
            .any(|c| !c.is_ascii_whitespace())
        {
            return Ok(true);
        }
    }
}

/// The dash-escaped text, without the line ending before the signature,
/// and the signature's first line.
fn read_cleartext_body<B: BufRead>(b: &mut B, limit: usize) -> Result<(String, String)> {
    let mut b = b.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1));
    let mut text = String::new();
    loop {
        let start = text.len();
        ensure!(b.read_line(&mut text)? > 0, "unexpected early end");
        ensure!(text.len() <= limit, "cleartext too large");
        if text
            .get(start..)
            .is_some_and(|line| line.starts_with("-----"))
        {
            let rest = text.split_off(start);
            ensure!(
                rest.trim_end_matches(['\r', '\n', ' ', '\t']) == "-----BEGIN PGP SIGNATURE-----",
                "invalid signature delimiter"
            );
            if text.ends_with("\r\n") {
                text.truncate(text.len().saturating_sub(2));
            } else if text.ends_with('\n') {
                text.truncate(text.len().saturating_sub(1));
            }
            return Ok((text, rest));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::line_writer::LineBreak;
    use crate::normalize_lines::normalize_lines;

    /// The signed text is each line unescaped and trimmed, then line
    /// endings normalized.
    #[test]
    fn signed_text_trims_then_normalizes() {
        for _ in 0..2000 {
            let csf: String = (0..rand::random_range(0..24))
                .filter_map(|_| "a- \t\r\n".chars().nth(rand::random_range(0..6)))
                .collect();
            let trimmed: String = csf
                .split_inclusive('\n')
                .map(|line| {
                    let ending = ["\r\n", "\n", ""]
                        .into_iter()
                        .find(|ending| line.ends_with(ending))
                        .unwrap_or_default();
                    let content = line.strip_suffix(ending).unwrap_or(line);
                    let text = content.strip_prefix("- ").unwrap_or(content);
                    [text.trim_end_matches([' ', '\t']), ending].concat()
                })
                .collect();
            let expected = normalize_lines(&trimmed, LineBreak::Crlf);
            assert_eq!(signed_text(&csf), expected, "{csf:?}");
        }
    }
}
