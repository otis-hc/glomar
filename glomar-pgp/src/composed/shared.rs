//! Reading composed objects from packets, bytes, armor or files.

use std::io::{BufRead, BufReader, Read};
use std::iter::Peekable;
use std::path::Path;

use crate::armor::{self, BlockType, DearmorOptions};
use crate::errors::{Error, Result, backtrace};
use crate::packet::{Packet, PacketParser};

/// The iterator `Deserializable` returns.
pub(crate) type Many<'a, T> = Box<dyn Iterator<Item = Result<T>> + 'a>;

fn no_match() -> Error {
    Error::NoMatchingPacket {
        backtrace: backtrace(),
    }
}

/// Composed objects read from packets.
pub trait Deserializable: Sized {
    /// The objects of `packets`.
    fn from_packets<'a, I: Iterator<Item = Result<Packet>> + 'a>(
        packets: Peekable<I>,
    ) -> Many<'a, Self>;

    /// Whether armor of `typ` may hold this object.
    fn matches_block_type(typ: BlockType) -> bool;

    /// The first object of binary `bytes`.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_bytes<R: BufRead>(bytes: R) -> Result<Self> {
        Self::from_bytes_many(bytes)?.next().ok_or_else(no_match)?
    }

    /// The first object of armored `input`.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_string(input: &str) -> Result<(Self, armor::Headers)> {
        let (mut many, headers) = Self::from_string_many(input)?;
        Ok((many.next().ok_or_else(no_match)??, headers))
    }

    /// The objects of armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    fn from_string_many(input: &str) -> Result<(Many<'_, Self>, armor::Headers)> {
        Self::from_armor_many_buf(input.as_bytes())
    }

    /// The first object of armored `input`.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_armor_single<R: Read>(input: R) -> Result<(Self, armor::Headers)> {
        let (mut many, headers) = Self::from_armor_many(input)?;
        Ok((many.next().ok_or_else(no_match)??, headers))
    }

    /// The first object of armored `input`.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_armor_single_buf<R: BufRead>(input: R) -> Result<(Self, armor::Headers)> {
        Self::from_armor_single_buf_with_options(input, DearmorOptions::default())
    }

    /// The first object of armored `input`, dearmored with `opt`.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_armor_single_buf_with_options<R: BufRead>(
        input: R,
        opt: DearmorOptions,
    ) -> Result<(Self, armor::Headers)> {
        let (mut many, headers) = Self::from_armor_many_buf_with_options(input, opt)?;
        Ok((many.next().ok_or_else(no_match)??, headers))
    }

    /// The objects of armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    fn from_armor_many<'a, R: Read + 'a>(input: R) -> Result<(Many<'a, Self>, armor::Headers)> {
        Self::from_armor_many_buf(BufReader::new(input))
    }

    /// The objects of armored `input`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    fn from_armor_many_buf<'a, R: BufRead + 'a>(
        input: R,
    ) -> Result<(Many<'a, Self>, armor::Headers)> {
        Self::from_armor_many_buf_with_options(input, DearmorOptions::default())
    }

    /// The objects of armored `input`, dearmored with `opt`.
    ///
    /// # Errors
    ///
    /// If the armor is invalid or of another type.
    fn from_armor_many_buf_with_options<'a, R: BufRead + 'a>(
        input: R,
        opt: DearmorOptions,
    ) -> Result<(Many<'a, Self>, armor::Headers)> {
        let mut dearmor = armor::Dearmor::with_options(input, opt);
        dearmor.read_header()?;
        let typ = dearmor
            .typ
            .ok_or_else(|| format_err!("dearmor failed to retrieve armor type"))?;
        match typ {
            BlockType::PublicKey
            | BlockType::PrivateKey
            | BlockType::Message
            | BlockType::MultiPartMessage(..)
            | BlockType::Signature
            | BlockType::CleartextMessage
            | BlockType::File => {
                ensure!(
                    Self::matches_block_type(typ),
                    "unexpected block type: {typ}"
                );
                let headers = dearmor.headers.clone();
                Ok((Self::from_bytes_many(BufReader::new(dearmor))?, headers))
            }
            _ => Err(unimplemented_err!("key format {typ:?}")),
        }
    }

    /// The objects of binary `bytes`.
    ///
    /// # Errors
    ///
    /// Never; errors come from the iterator.
    fn from_bytes_many<'a, R: BufRead + 'a>(bytes: R) -> Result<Many<'a, Self>> {
        let packets = PacketParser::new(bytes)
            .filter_map(filter_parsed_packet_results)
            .peekable();
        Ok(Self::from_packets(packets))
    }

    /// The first object of the binary file at `path`.
    ///
    /// # Errors
    ///
    /// If the file cannot be read, or holds no object.
    fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::from_file_many(path)?.next().ok_or_else(no_match)?
    }

    /// The first object of the armored file at `path`.
    ///
    /// # Errors
    ///
    /// If the file cannot be read, or holds no object.
    fn from_armor_file<P: AsRef<Path>>(path: P) -> Result<(Self, armor::Headers)> {
        let (mut many, headers) = Self::from_armor_file_many(path)?;
        Ok((many.next().ok_or_else(no_match)??, headers))
    }

    /// The objects of the armored file at `path`.
    ///
    /// # Errors
    ///
    /// If the file cannot be read.
    fn from_armor_file_many<P: AsRef<Path>>(
        path: P,
    ) -> Result<(Many<'static, Self>, armor::Headers)> {
        Self::from_armor_many_buf(BufReader::new(std::fs::File::open(path)?))
    }

    /// The objects of the binary file at `path`.
    ///
    /// # Errors
    ///
    /// If the file cannot be read.
    fn from_file_many<P: AsRef<Path>>(path: P) -> Result<Many<'static, Self>> {
        Self::from_bytes_many(BufReader::new(std::fs::File::open(path)?))
    }

    /// The first object of `input`, armored or not.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_reader_single<'a, R: Read + 'a>(input: R) -> Result<(Self, Option<armor::Headers>)> {
        Self::from_reader_single_buf(BufReader::new(input))
    }

    /// The first object of `input`, armored or not.
    ///
    /// # Errors
    ///
    /// If there is none, or it does not parse.
    fn from_reader_single_buf<'a, R: BufRead + 'a>(
        mut input: R,
    ) -> Result<(Self, Option<armor::Headers>)> {
        if is_binary(&mut input)? {
            let (mut many, headers) = Self::from_reader_many_buf(input)?;
            Ok((many.next().ok_or_else(no_match)??, headers))
        } else {
            let (one, headers) = Self::from_armor_single(input)?;
            Ok((one, Some(headers)))
        }
    }

    /// The objects of `input`, armored or not.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    fn from_reader_many<'a, R: Read + 'a>(
        input: R,
    ) -> Result<(Many<'a, Self>, Option<armor::Headers>)> {
        Self::from_reader_many_buf(BufReader::new(input))
    }

    /// The objects of `input`, armored or not.
    ///
    /// # Errors
    ///
    /// If the armor is invalid.
    fn from_reader_many_buf<'a, R: BufRead + 'a>(
        mut input: R,
    ) -> Result<(Many<'a, Self>, Option<armor::Headers>)> {
        if is_binary(&mut input)? {
            Ok((Self::from_bytes_many(input)?, None))
        } else {
            let (many, headers) = Self::from_armor_many_buf(input)?;
            Ok((many, Some(headers)))
        }
    }
}

/// Drops Marker and Padding packets and skippable errors: unsupported
/// content, curves this crate lacks and truncated packets, as rPGP does.
pub(crate) fn filter_parsed_packet_results(p: Result<Packet>) -> Option<Result<Packet>> {
    match p {
        Ok(Packet::Marker(_) | Packet::Padding(_))
        | Err(Error::Unsupported { .. } | Error::PacketIncomplete { .. }) => None,
        Err(Error::InvalidPacketContent { source })
            if matches!(
                *source,
                Error::Unsupported { .. } | Error::EllipticCurve { .. }
            ) =>
        {
            None
        }
        other => Some(other),
    }
}

/// Whether `input` starts like a binary packet.
pub(crate) fn is_binary<R: BufRead>(input: &mut R) -> Result<bool> {
    let first = *input
        .fill_buf()?
        .first()
        .ok_or_else(|| format_err!("empty input"))?;
    Ok(first & 0x80 != 0)
}
