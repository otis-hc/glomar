//! The readers a message is streamed through.

mod compressed;
mod literal;
mod packet_body;
mod signed_many;
mod sym_encrypted;
mod sym_encrypted_protected;

pub use compressed::CompressedDataReader;
pub use literal::LiteralDataReader;
pub use packet_body::{LimitedReader, PacketBodyReader};
pub use signed_many::{FullSignaturePacket, SignatureManyReader, SignaturePacket};
pub use sym_encrypted::SymEncryptedDataReader;
pub use sym_encrypted_protected::SymEncryptedProtectedDataReader;

use std::io::{self, BufRead, Read};

use super::types::{DebugBufRead, MessageReader};

fn read_buffered(reader: &mut impl BufRead, buf: &mut [u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let n = reader.fill_buf()?.read(buf)?;
    reader.consume(n);
    Ok(n)
}
