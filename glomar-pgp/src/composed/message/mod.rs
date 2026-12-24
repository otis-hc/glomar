//! Messages (RFC 9580 §10.3).

mod builder;
mod decrypt;
mod parser;

pub(crate) use parser::MAX_SIGNATURES;
mod reader;
mod types;

pub use builder::{
    DEFAULT_PARTIAL_CHUNK_SIZE, DummyReader, Encryption, EncryptionGnupgOcb, EncryptionSeipdV1,
    EncryptionSeipdV2, MessageBuilder, NoEncryption,
};
pub use decrypt::decrypt_session_key_with_password;
pub use reader::{
    CompressedDataReader, FullSignaturePacket, LimitedReader, LiteralDataReader, PacketBodyReader,
    SignatureManyReader, SignaturePacket, SymEncryptedDataReader, SymEncryptedProtectedDataReader,
};
pub use types::{
    ArmorOptions, DebugBufRead, DecryptionOptions, Edata, Esk, InnerRingResult, Message,
    MessageReader, RingResult, TheRing, VerificationResult,
};
