//! Streaming encryption and decryption, as in `aws-lc-rs`: the input arrives
//! in pieces, and each call writes what it can.
//!
//! CTR, CFB128 and OFB write each byte as it arrives, keeping the unused part
//! of the last keystream block; CFB8 and CFB1 keep only their shift register.
//! CBC and ECB with PKCS#7 padding keep a partial
//! block; decryption also holds back the last whole block until
//! [`StreamingDecryptingKey::finish`], which removes the padding.

use super::{Bound, DecryptionContext, EncryptionContext, Key, OperatingMode, UnboundCipherKey};
use crate::block::{BLOCK_LEN, Block, BlockCipher, Counter, Direction};
use crate::error::Unspecified;
use crate::modes::{pkcs7, sp800_38a as modes};
use crate::platform::array::copy;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::Zeroize;
use core::fmt;

/// The output of a streaming call: the bytes written, and the rest of the
/// output buffer.
pub struct BufferUpdate<'a> {
    written: &'a [u8],
    remainder: &'a mut [u8],
}

impl<'a> BufferUpdate<'a> {
    fn new(output: &'a mut [u8], written: usize) -> Self {
        let (written, remainder) = output.split_at_mut(written.min(output.len()));
        Self { written, remainder }
    }
}

impl BufferUpdate<'_> {
    /// The bytes written.
    #[must_use]
    pub const fn written(&self) -> &[u8] {
        self.written
    }

    /// The rest of the output buffer.
    #[must_use]
    pub const fn remainder(&self) -> &[u8] {
        self.remainder
    }

    /// The rest of the output buffer, for the next call.
    #[must_use]
    pub const fn remainder_mut(&mut self) -> &mut [u8] {
        self.remainder
    }
}

impl fmt::Debug for BufferUpdate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufferUpdate")
            .field("written", &self.written.len())
            .field("remainder", &self.remainder.len())
            .finish()
    }
}

/// Runs `$body` with `$cipher` bound to the key's block cipher, whichever
/// it is: a `match`, not a trait object, as asm-audit cannot follow
/// indirect calls. Streaming takes no XTS keys and no 64-bit ciphers.
macro_rules! with_cipher {
    ($inner:expr, |$cipher:ident| $body:block) => {
        match &$inner.key.key {
            Key::Aes($cipher) => $body,
            Key::Camellia($cipher) => $body,
            Key::Twofish($cipher) => $body,
            Key::Sm4($cipher) => $body,
            Key::Aria($cipher) => $body,
            Key::Seed($cipher) => $body,
            Key::Kuznyechik($cipher) => $body,
            Key::Magma(_)
            | Key::Des(_)
            | Key::TripleDes(_)
            | Key::Cast5(_)
            | Key::Idea(_)
            | Key::Blowfish(_)
            | Key::Xts(_)
            | Key::Unusable => Err(Unspecified),
        }
    };
}

/// The state both directions share.
struct Stream {
    inner: Bound,
    direction: Direction,
    /// CBC's last ciphertext block, CFB's feedback register, OFB's last
    /// output block, or CTR's next counter block; the IV at first.
    chain: Block,
    /// Unused keystream (CTR, CFB128, OFB) from `pos` on, or buffered input
    /// (CBC, ECB) up to `pos`.
    buffer: Block,
    pos: usize,
    output_offset: usize,
}

impl Stream {
    fn new(
        inner: Bound,
        direction: Direction,
        context: &EncryptionContext,
    ) -> Result<Self, Unspecified> {
        if inner.key.algorithm.block_len != BLOCK_LEN {
            return Err(Unspecified);
        }
        let chain = match inner.iv(context)? {
            Some(iv) => iv.try_into().map_err(|_| Unspecified)?,
            None => [0; BLOCK_LEN],
        };
        let pos = if inner.is_block_mode() { 0 } else { BLOCK_LEN };
        Ok(Self {
            inner,
            direction,
            chain,
            buffer: [0; BLOCK_LEN],
            pos,
            output_offset: 0,
        })
    }

    /// `update`'s bound: whatever the state, the output fits.
    fn update<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        let min = input.len().checked_add(BLOCK_LEN - 1).ok_or(Unspecified)?;
        self.update_within(input, output, min)
    }

    /// `less_safe_update`'s bound: enough to reach the next block boundary
    /// of the output so far.
    fn less_safe_update<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        let next_total = self.output_offset.wrapping_add(input.len());
        let to_boundary = next_total.wrapping_neg() & (BLOCK_LEN - 1);
        let min = input.len().checked_add(to_boundary).ok_or(Unspecified)?;
        self.update_within(input, output, min)
    }

    fn update_within<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
        min: usize,
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        scrubbed::<{ stack::AES_OP }, _>(|| {
            let out_len = self.output_len(input.len())?;
            if output.len() < min || output.len() < out_len {
                return Err(Unspecified);
            }
            let out = output.get_mut(..out_len).ok_or(Unspecified)?;
            if self.inner.is_block_mode() {
                self.update_blocks(input, out)?;
            } else {
                copy(out, input);
                self.update_keystream(out)?;
            }
            self.output_offset = self.output_offset.wrapping_add(out_len) & (BLOCK_LEN - 1);
            Ok(BufferUpdate::new(output, out_len))
        })
    }

    /// What an update with `input_len` bytes writes. Decryption in a block
    /// mode holds back the last whole block, which may be padding.
    fn output_len(&self, input_len: usize) -> Result<usize, Unspecified> {
        if !self.inner.is_block_mode() {
            return Ok(input_len);
        }
        let total = self.pos.checked_add(input_len).ok_or(Unspecified)?;
        Ok(match self.direction {
            Direction::Encrypt => total & !(BLOCK_LEN - 1),
            Direction::Decrypt => total.saturating_sub(1) & !(BLOCK_LEN - 1),
        })
    }

    /// CBC or ECB: the buffered bytes and the start of `input` through the
    /// cipher into `out`, a whole number of blocks; the rest of `input` is
    /// buffered.
    fn update_blocks(&mut self, input: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
        let pos = self.pos;
        if out.is_empty() {
            let free = self.buffer.get_mut(pos..).ok_or(Unspecified)?;
            copy(free, input);
            self.pos = pos.checked_add(input.len()).ok_or(Unspecified)?;
            return Ok(());
        }
        let used = out.len().checked_sub(pos).ok_or(Unspecified)?;
        let (head, rest) = out.split_at_mut_checked(pos).ok_or(Unspecified)?;
        copy(head, &self.buffer);
        copy(rest, input);
        self.blocks(out)?;
        let carry = input.get(used..).ok_or(Unspecified)?;
        copy(&mut self.buffer, carry);
        self.pos = carry.len();
        Ok(())
    }

    /// Whole blocks through CBC or ECB in place, carrying CBC's chain.
    fn blocks(&mut self, data: &mut [u8]) -> Result<(), Unspecified> {
        let last = |data: &[u8]| data.last_chunk::<BLOCK_LEN>().copied().ok_or(Unspecified);
        with_cipher!(self.inner, |cipher| {
            match (self.inner.mode, self.direction) {
                (OperatingMode::ECB, Direction::Encrypt) => {
                    modes::ecb_encrypt::<BLOCK_LEN, _>(cipher, data)?;
                }
                (OperatingMode::ECB, Direction::Decrypt) => {
                    modes::ecb_decrypt::<BLOCK_LEN, _>(cipher, data)?;
                }
                (_, Direction::Encrypt) => {
                    modes::cbc_encrypt(cipher, self.chain, data)?;
                    self.chain = last(data)?;
                }
                (_, Direction::Decrypt) => {
                    let next = last(data)?;
                    modes::cbc_decrypt(cipher, self.chain, data)?;
                    self.chain = next;
                }
            }
            Ok(())
        })
    }

    /// The stream modes in place: CFB8 and CFB1 carry only their register.
    fn update_keystream(&mut self, data: &mut [u8]) -> Result<(), Unspecified> {
        let (mode, direction) = (self.inner.mode, self.direction);
        if !matches!(mode, OperatingMode::CFB8 | OperatingMode::CFB1) {
            return self.update_block_keystream(data);
        }
        with_cipher!(self.inner, |cipher| {
            if mode == OperatingMode::CFB8 {
                modes::cfb8(cipher, &mut self.chain, data, direction);
            } else {
                modes::cfb1(cipher, &mut self.chain, data, direction);
            }
            Ok(())
        })
    }

    /// CTR, CFB128 or OFB: the leftover keystream first, then whole blocks,
    /// then a fresh keystream block for a partial tail.
    fn update_block_keystream(&mut self, data: &mut [u8]) -> Result<(), Unspecified> {
        let mode = self.inner.mode;
        let cfb = mode == OperatingMode::CFB128;
        let leftover = BLOCK_LEN.saturating_sub(self.pos).min(data.len());
        let (head, rest) = data.split_at_mut(leftover);
        self.xor_keystream(head, cfb);
        let (whole, tail) = rest.as_chunks_mut::<BLOCK_LEN>();
        let whole = whole.as_flattened_mut();
        with_cipher!(self.inner, |cipher| {
            if !whole.is_empty() {
                match (mode, self.direction) {
                    (OperatingMode::OFB, _) => modes::ofb(cipher, &mut self.chain, whole),
                    (OperatingMode::CFB128, Direction::Encrypt) => {
                        modes::cfb_encrypt(cipher, self.chain, whole);
                        self.chain = whole.last_chunk().copied().ok_or(Unspecified)?;
                    }
                    (OperatingMode::CFB128, Direction::Decrypt) => {
                        let next = whole.last_chunk().copied().ok_or(Unspecified)?;
                        modes::cfb_decrypt(cipher, self.chain, whole);
                        self.chain = next;
                    }
                    _ => cipher.ctr(&mut self.chain, Counter::Be128, whole),
                }
            }
            if !tail.is_empty() {
                self.buffer = cipher.encrypt_block(self.chain);
            }
            Ok::<(), Unspecified>(())
        })?;
        if !tail.is_empty() {
            match mode {
                OperatingMode::OFB => self.chain = self.buffer,
                OperatingMode::CTR => Counter::Be128.advance(&mut self.chain, 1),
                _ => {}
            }
            self.pos = 0;
            self.xor_keystream(tail, cfb);
        }
        Ok(())
    }

    /// XORs `data` with the keystream from `pos`, which must cover it; CFB
    /// feeds the ciphertext back into the chain.
    fn xor_keystream(&mut self, data: &mut [u8], cfb: bool) {
        let start = self.pos;
        let keystream = self.buffer.get(start..).unwrap_or_default();
        let feedback = self.chain.get_mut(start..).unwrap_or_default();
        for ((byte, &k), f) in data.iter_mut().zip(keystream).zip(feedback) {
            let input = *byte;
            *byte ^= k;
            if cfb {
                *f = if self.direction == Direction::Encrypt {
                    *byte
                } else {
                    input
                };
            }
        }
        self.pos = start.saturating_add(data.len());
    }

    /// The padded last block for encryption, or the unpadded last block for
    /// decryption; nothing for the stream modes.
    fn finish<'a>(&mut self, output: &'a mut [u8]) -> Result<BufferUpdate<'a>, Unspecified> {
        scrubbed::<{ stack::AES_OP }, _>(|| {
            if output.len() < BLOCK_LEN {
                return Err(Unspecified);
            }
            if !self.inner.is_block_mode() {
                return Ok(BufferUpdate::new(output, 0));
            }
            let mut block = self.buffer;
            let len = match self.direction {
                Direction::Encrypt => {
                    let pad = pkcs7::padding(self.pos, BLOCK_LEN);
                    copy(block.get_mut(self.pos..).unwrap_or_default(), pad.as_ref());
                    self.blocks(&mut block)?;
                    BLOCK_LEN
                }
                Direction::Decrypt => {
                    if self.pos != BLOCK_LEN {
                        return Err(Unspecified);
                    }
                    self.blocks(&mut block)?;
                    let (valid, mut len) = pkcs7::unpad(&block, BLOCK_LEN);
                    crate::platform::ct::keep_or_wipe(&mut block, valid);
                    if !valid.declassify() {
                        block.zeroize();
                        return Err(Unspecified);
                    }
                    // Valid padding: the caller gets the length.
                    crate::platform::ct::declassify(&mut len);
                    len
                }
            };
            copy(output, block.get(..len).unwrap_or_default());
            block.zeroize();
            Ok(BufferUpdate::new(output, len))
        })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.buffer.zeroize();
        self.chain.zeroize();
    }
}

impl Bound {
    const fn is_block_mode(&self) -> bool {
        matches!(self.mode, OperatingMode::CBC | OperatingMode::ECB)
    }
}

/// A key for encrypting a stream: CTR, CFB128, CFB8, CFB1, OFB, or CBC or
/// ECB with PKCS#7 padding. As in `aws-lc-rs`.
pub struct StreamingEncryptingKey {
    stream: Stream,
    context: EncryptionContext,
}

impl StreamingEncryptingKey {
    fn new(
        key: UnboundCipherKey,
        mode: OperatingMode,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::bound(key.bind(mode)?, context)
    }

    fn with_random_context(
        key: UnboundCipherKey,
        mode: OperatingMode,
    ) -> Result<Self, Unspecified> {
        let inner = key.bind(mode)?;
        let context = inner.new_context()?;
        Self::bound(inner, context)
    }

    fn bound(inner: Bound, context: EncryptionContext) -> Result<Self, Unspecified> {
        let stream = Stream::new(inner, Direction::Encrypt, &context)?;
        Ok(Self { stream, context })
    }

    /// CTR with a random IV.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key's algorithm does not suit the mode or the
    /// random number generator fails.
    pub fn ctr(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::CTR)
    }

    /// CTR with the caller's IV, which must never repeat under the key.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key or context does not suit the mode.
    pub fn less_safe_ctr(
        key: UnboundCipherKey,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CTR, context)
    }

    /// CBC with PKCS#7 padding and a random IV.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cbc_pkcs7(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::CBC)
    }

    /// CBC with PKCS#7 padding and the caller's IV, which must be
    /// unpredictable.
    ///
    /// # Errors
    ///
    /// As [`Self::less_safe_ctr`].
    pub fn less_safe_cbc_pkcs7(
        key: UnboundCipherKey,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CBC, context)
    }

    /// CFB128 with a random IV.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cfb128(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::CFB128)
    }

    /// CFB128 with the caller's IV, which must be unpredictable.
    ///
    /// # Errors
    ///
    /// As [`Self::less_safe_ctr`].
    pub fn less_safe_cfb128(
        key: UnboundCipherKey,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CFB128, context)
    }

    /// CFB8 with a random IV.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cfb8(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::CFB8)
    }

    /// CFB8 with the caller's IV, which must be unpredictable.
    ///
    /// # Errors
    ///
    /// As [`Self::less_safe_ctr`].
    pub fn less_safe_cfb8(
        key: UnboundCipherKey,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CFB8, context)
    }

    /// CFB1 with a random IV.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cfb1(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::CFB1)
    }

    /// CFB1 with the caller's IV, which must be unpredictable.
    ///
    /// # Errors
    ///
    /// As [`Self::less_safe_ctr`].
    pub fn less_safe_cfb1(
        key: UnboundCipherKey,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CFB1, context)
    }

    /// OFB with a random IV.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn ofb(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::OFB)
    }

    /// OFB with the caller's IV, which must never repeat under the key.
    ///
    /// # Errors
    ///
    /// As [`Self::less_safe_ctr`].
    pub fn less_safe_ofb(
        key: UnboundCipherKey,
        context: EncryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::OFB, context)
    }

    /// ECB with PKCS#7 padding. It leaks which plaintext blocks are equal.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key's algorithm does not suit the mode.
    pub fn ecb_pkcs7(key: UnboundCipherKey) -> Result<Self, Unspecified> {
        Self::with_random_context(key, OperatingMode::ECB)
    }

    /// Encrypts `input`, writing what it can to `output`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output` is shorter than `input.len() + 15`.
    pub fn update<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        self.stream.update(input, output)
    }

    /// As [`Self::update`], with `output` only as long as the next block
    /// boundary of all output so far needs: `input.len()` plus the bytes
    /// from the total to the next multiple of 16.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output` is shorter than that.
    pub fn less_safe_update<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        self.stream.less_safe_update(input, output)
    }

    /// Writes the padded last block (CBC, ECB) and returns the context to
    /// decrypt with.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output` is shorter than a block.
    pub fn finish(
        mut self,
        output: &mut [u8],
    ) -> Result<(DecryptionContext, BufferUpdate<'_>), Unspecified> {
        let update = self.stream.finish(output)?;
        Ok((self.context.into(), update))
    }

    /// The key's mode.
    #[must_use]
    pub const fn mode(&self) -> OperatingMode {
        self.stream.inner.mode
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static super::Algorithm {
        self.stream.inner.key.algorithm
    }
}

impl fmt::Debug for StreamingEncryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingEncryptingKey")
            .field("algorithm", self.algorithm())
            .field("mode", &self.mode())
            .finish_non_exhaustive()
    }
}

/// A key for decrypting a stream from [`StreamingEncryptingKey`]. As in
/// `aws-lc-rs`.
pub struct StreamingDecryptingKey {
    stream: Stream,
}

impl StreamingDecryptingKey {
    fn new(
        key: UnboundCipherKey,
        mode: OperatingMode,
        context: DecryptionContext,
    ) -> Result<Self, Unspecified> {
        let stream = Stream::new(key.bind(mode)?, Direction::Decrypt, &context.into())?;
        Ok(Self { stream })
    }

    /// CTR.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if the key or context does not suit the mode.
    pub fn ctr(key: UnboundCipherKey, context: DecryptionContext) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CTR, context)
    }

    /// CBC with PKCS#7 padding.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cbc_pkcs7(
        key: UnboundCipherKey,
        context: DecryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CBC, context)
    }

    /// CFB128.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cfb128(key: UnboundCipherKey, context: DecryptionContext) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CFB128, context)
    }

    /// CFB8.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cfb8(key: UnboundCipherKey, context: DecryptionContext) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CFB8, context)
    }

    /// CFB1.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn cfb1(key: UnboundCipherKey, context: DecryptionContext) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::CFB1, context)
    }

    /// OFB.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn ofb(key: UnboundCipherKey, context: DecryptionContext) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::OFB, context)
    }

    /// ECB with PKCS#7 padding.
    ///
    /// # Errors
    ///
    /// As [`Self::ctr`].
    pub fn ecb_pkcs7(
        key: UnboundCipherKey,
        context: DecryptionContext,
    ) -> Result<Self, Unspecified> {
        Self::new(key, OperatingMode::ECB, context)
    }

    /// Decrypts `input`, writing what it can to `output`.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output` is shorter than `input.len() + 15`.
    pub fn update<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        self.stream.update(input, output)
    }

    /// As [`StreamingEncryptingKey::less_safe_update`].
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output` is too short.
    pub fn less_safe_update<'a>(
        &mut self,
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<BufferUpdate<'a>, Unspecified> {
        self.stream.less_safe_update(input, output)
    }

    /// Writes the last block without its padding (CBC, ECB). A padding
    /// error must not be observable to an attacker: authenticate first.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if `output` is shorter than a block, or the
    /// ciphertext's length or padding is invalid.
    pub fn finish(mut self, output: &mut [u8]) -> Result<BufferUpdate<'_>, Unspecified> {
        self.stream.finish(output)
    }

    /// The key's mode.
    #[must_use]
    pub const fn mode(&self) -> OperatingMode {
        self.stream.inner.mode
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static super::Algorithm {
        self.stream.inner.key.algorithm
    }
}

impl fmt::Debug for StreamingDecryptingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingDecryptingKey")
            .field("algorithm", self.algorithm())
            .field("mode", &self.mode())
            .finish_non_exhaustive()
    }
}

#[test]
fn streaming_output_offset_wraps_at_block_boundary() {
    let key = UnboundCipherKey::new(&super::AES_128, &rand::random::<[u8; 16]>()).unwrap();
    let mut key = StreamingEncryptingKey::ctr(key).unwrap();
    let input: [u8; BLOCK_LEN] = rand::random();
    let mut out = [0; 2 * BLOCK_LEN];
    key.update(&input[..BLOCK_LEN - 1], &mut out).unwrap();
    key.less_safe_update(&input[BLOCK_LEN - 1..], &mut out[..1])
        .unwrap();
    assert_eq!(key.stream.output_offset, 0);
}
