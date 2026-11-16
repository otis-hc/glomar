//! zlib streams (RFC 1950) carried across packets, each packet flushed.

use deflate_turbo::{CompressStream, DecompressStream, Flush, Format, Level, Status};

use super::Codec;
use crate::Error;
use crate::packet::MAX_PACKET_LEN;

pub(crate) struct Deflate(Box<CompressStream>);

impl Codec for Deflate {
    fn start() -> Option<Self> {
        Some(Self(Box::new(CompressStream::new(
            Level::DEFAULT,
            Format::Zlib,
        ))))
    }

    /// Ends each packet with a sync flush rather than OpenSSH's partial
    /// one: either decodes, and only a sync flush ends byte-aligned.
    fn run(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        // Stored blocks, the worst case, add 5 bytes per 64 KiB.
        let mut out = vec![
            0;
            payload
                .len()
                .saturating_add(payload.len() >> 10)
                .saturating_add(64)
        ];
        let (mut read, mut written) = (0, 0);
        loop {
            let (Some(input), Some(output)) = (payload.get(read..), out.get_mut(written..)) else {
                return Err(Error::Compress);
            };
            let step = self.0.compress(input, output, Flush::Sync);
            read = read.saturating_add(step.consumed);
            written = written.saturating_add(step.written);
            if written < out.len() {
                break;
            }
            out.resize(out.len().saturating_mul(2), 0);
        }
        if read != payload.len() {
            return Err(Error::Compress);
        }
        out.truncate(written);
        Ok(out)
    }
}

pub(crate) struct Inflate(Box<DecompressStream>);

impl Codec for Inflate {
    fn start() -> Option<Self> {
        Some(Self(Box::new(DecompressStream::new(Format::Zlib))))
    }

    /// Inflates at most [`MAX_PACKET_LEN`] bytes, against decompression
    /// bombs.
    fn run(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let cap = MAX_PACKET_LEN.saturating_add(1);
        let mut out = vec![0; payload.len().saturating_mul(4).clamp(256, cap)];
        let (mut read, mut written) = (0, 0);
        loop {
            if written == out.len() {
                if written == cap {
                    return Err(Error::PacketSize(written));
                }
                out.resize(out.len().saturating_mul(2).min(cap), 0);
            }
            let (Some(input), Some(output)) = (payload.get(read..), out.get_mut(written..)) else {
                return Err(Error::Decompress);
            };
            let step = self
                .0
                .decompress(input, output)
                .map_err(|_| Error::Decompress)?;
            // The stream never ends while the keys last.
            if step.status == Status::StreamEnd {
                return Err(Error::Decompress);
            }
            read = read.saturating_add(step.consumed);
            written = written.saturating_add(step.written);
            // Room to spare: the decoder stopped for want of input.
            if written < out.len() {
                break;
            }
        }
        if read != payload.len() {
            return Err(Error::Decompress);
        }
        out.truncate(written);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_round_trip_on_one_stream() {
        let (mut deflate, mut inflate) = (Deflate::start().unwrap(), Inflate::start().unwrap());
        for _ in 0..64 {
            // Random bytes don't compress; runs of a few symbols do.
            let len = rand::random_range(0..70_000);
            let payload: Vec<u8> = if rand::random() {
                (0..len).map(|_| rand::random()).collect()
            } else {
                (0..len).map(|_| rand::random_range(b'a'..b'd')).collect()
            };
            let packet = deflate.run(&payload).unwrap();
            assert_eq!(inflate.run(&packet).unwrap(), payload);
        }
    }

    #[test]
    fn inflate_stops_bombs_and_garbage() {
        let (mut deflate, mut inflate) = (Deflate::start().unwrap(), Inflate::start().unwrap());
        let bomb = deflate.run(&vec![0; MAX_PACKET_LEN + 1]).unwrap();
        assert!(matches!(inflate.run(&bomb), Err(Error::PacketSize(_))));

        let (mut deflate, mut inflate) = (Deflate::start().unwrap(), Inflate::start().unwrap());
        inflate.run(&deflate.run(b"hello").unwrap()).unwrap();
        // A block of the reserved type 3, where the flushed stream resumes.
        let mut garbage = vec![0b110];
        garbage.extend((0..64).map(|_| rand::random::<u8>()));
        assert!(inflate.run(&garbage).is_err());
    }
}
