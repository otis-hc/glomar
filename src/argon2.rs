//! Argon2d, Argon2i and Argon2id (RFC 9106), version 0x13: memory-hard
//! password hashing and key derivation. Neither `ring` nor `aws-lc-rs` has
//! it.
//!
//! Prefer [`ARGON2ID`] (RFC 9106 §4). Argon2d, and Argon2id after the first
//! half of its first pass, pick the blocks they read from the password, so
//! their memory accesses depend on it, by design: a spy on the same machine
//! watching the cache learns enough to test guesses offline much faster.
//! Argon2i's accesses depend only on the parameters, and its whole
//! computation is constant time.
//!
//! glomar allocates nothing, so the caller passes the memory: at least
//! [`Params::block_count`] [`Block`]s, wiped before returning. Lanes run one
//! after another, giving the same result as RFC 9106's parallel lanes but
//! not their speed.
//!
//! # Example
//!
//! ```
//! use glomar::argon2::{self, Argon2, Block, Params};
//!
//! let params = Params::new(19 * 1024, 2, 1)?; // OWASP's minimum
//! # let params = Params::new(64, 1, 1)?;
//! let mut memory = vec![Block::default(); params.block_count()];
//! let argon2 = Argon2::new(&argon2::ARGON2ID, params);
//!
//! let salt = b"per-user random salt";
//! let mut hash = [0; 32];
//! argon2.derive(salt, b"password", &mut hash, &mut memory)?;
//!
//! argon2.verify(salt, b"password", &hash, &mut memory)?;
//! assert!(argon2.verify(salt, b"guess", &hash, &mut memory).is_err());
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

use crate::blake2::engine::Blake2b;
use crate::error::Unspecified;
use crate::platform::array::copy;
use crate::platform::cpu::Blake2Tier;
use crate::platform::ct::Choice;
use crate::platform::stack::{self, scrubbed};
use crate::platform::zeroize::{Zeroize, overwrite};
use core::fmt;

/// RFC 9106's only version, `0x13`.
const VERSION: u32 = 0x13;
/// Words in a block, and addresses in an address block.
const WORDS: usize = 128;
const SYNC_POINTS: usize = 4;
/// §3.1: the shortest tag and salt.
const MIN_TAG_LEN: usize = 4;
const MIN_SALT_LEN: usize = 8;

/// An Argon2 variant: its type `y` (§3.1).
pub struct Algorithm {
    name: &'static str,
    y: u32,
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.y == other.y
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// Argon2d: data-dependent memory access throughout.
pub static ARGON2D: Algorithm = Algorithm {
    name: "ARGON2D",
    y: 0,
};

/// Argon2i: data-independent memory access, constant time.
pub static ARGON2I: Algorithm = Algorithm {
    name: "ARGON2I",
    y: 1,
};

/// Argon2id: Argon2i for the first half of the first pass, then Argon2d.
/// RFC 9106's choice.
pub static ARGON2ID: Algorithm = Algorithm {
    name: "ARGON2ID",
    y: 2,
};

/// The cost parameters (§3.1): memory `m` in KiB, passes `t`, and lanes
/// `p`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
}

impl Params {
    /// RFC 9106 §4's first recommended option: 2 GiB, one pass, four lanes.
    pub const FIRST_RECOMMENDED: Self = Self {
        memory_kib: 1 << 21,
        iterations: 1,
        lanes: 4,
    };

    /// RFC 9106 §4's second recommended option, for less memory: 64 MiB,
    /// three passes, four lanes.
    pub const SECOND_RECOMMENDED: Self = Self {
        memory_kib: 1 << 16,
        iterations: 3,
        lanes: 4,
    };

    /// `memory_kib` KiB of memory, `iterations` passes over it, in `lanes`
    /// lanes.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] unless `1 <= lanes < 2^24`, `iterations >= 1` and
    /// `memory_kib >= 8 * lanes` (§3.1).
    pub const fn new(memory_kib: u32, iterations: u32, lanes: u32) -> Result<Self, Unspecified> {
        if lanes == 0 || lanes >= 1 << 24 || iterations == 0 || memory_kib < lanes << 3 {
            return Err(Unspecified);
        }
        Ok(Self {
            memory_kib,
            iterations,
            lanes,
        })
    }

    /// How many [`Block`]s the memory must hold: `memory_kib` rounded down
    /// to a multiple of `4 * lanes` (§3.2 step 4), or `usize::MAX` if that
    /// cannot be addressed here.
    #[must_use]
    pub fn block_count(&self) -> usize {
        match Layout::new(*self) {
            Some(layout) if core::alloc::Layout::array::<Block>(layout.blocks).is_ok() => {
                layout.blocks
            }
            _ => usize::MAX,
        }
    }
}

/// One 1 KiB block of memory.
#[derive(Clone, Copy)]
pub struct Block([u64; WORDS]);

impl Block {
    /// A zeroed block.
    pub const ZERO: Self = Self([0; WORDS]);

    fn xor(&mut self, other: &Self) {
        self.0.iter_mut().zip(other.0).for_each(|(a, b)| *a ^= b);
    }

    fn wipe(&mut self) {
        overwrite(&mut self.0, [0; WORDS]);
    }
}

impl Default for Block {
    fn default() -> Self {
        Self::ZERO
    }
}

impl fmt::Debug for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Block")
    }
}

/// Argon2 with one variant and cost, and optionally the secret key `K`
/// and associated data `X` of §3.1.
#[derive(Clone, Copy)]
pub struct Argon2<'a> {
    algorithm: &'static Algorithm,
    params: Params,
    secret_key: &'a [u8],
    associated_data: &'a [u8],
}

impl<'a> Argon2<'a> {
    /// `algorithm` at the cost `params`.
    #[must_use]
    pub const fn new(algorithm: &'static Algorithm, params: Params) -> Self {
        Self {
            algorithm,
            params,
            secret_key: &[],
            associated_data: &[],
        }
    }

    /// Also hashes in `secret_key` (`K`, a pepper), kept apart from the
    /// stored hashes. At most `2^32 - 1` bytes.
    #[must_use]
    pub const fn with_secret_key(self, secret_key: &'a [u8]) -> Self {
        Self { secret_key, ..self }
    }

    /// Also hashes in `associated_data` (`X`). At most `2^32 - 1` bytes.
    #[must_use]
    pub const fn with_associated_data(self, associated_data: &'a [u8]) -> Self {
        Self {
            associated_data,
            ..self
        }
    }

    /// Fills `out` (the tag) with the hash of `password` and `salt`, using
    /// `memory` as scratch.
    ///
    /// # Errors
    ///
    /// [`Unspecified`], with `out` zeroed, if `out` is shorter than 4
    /// bytes, `salt` shorter than 8, an input longer than `2^32 - 1`, or
    /// `memory` shorter than [`Params::block_count`].
    pub fn derive(
        &self,
        salt: &[u8],
        password: &[u8],
        out: &mut [u8],
        memory: &mut [Block],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            out.fill(0);
            let mut at = 0usize;
            self.hash(salt, password, out.len(), memory, |piece| {
                copy(out.get_mut(at..).unwrap_or_default(), piece);
                at = at.wrapping_add(piece.len());
            })
        })
    }

    /// Checks in constant time that `previously_derived` is what
    /// [`Self::derive`] gives for these inputs.
    ///
    /// # Errors
    ///
    /// [`Unspecified`] if it is not, or as [`Self::derive`] fails.
    pub fn verify(
        &self,
        salt: &[u8],
        password: &[u8],
        previously_derived: &[u8],
        memory: &mut [Block],
    ) -> Result<(), Unspecified> {
        scrubbed::<{ stack::KEY }, _>(|| {
            let (mut at, mut differs) = (0usize, 0u8);
            let expected = previously_derived;
            self.hash(salt, password, expected.len(), memory, |piece| {
                let against = expected.get(at..).unwrap_or_default();
                differs = piece
                    .iter()
                    .zip(against)
                    .fold(differs, |d, (x, y)| d | (x ^ y));
                at = at.wrapping_add(piece.len());
            })?;
            if Choice::is_zero(u64::from(differs)).declassify() {
                Ok(())
            } else {
                Err(Unspecified)
            }
        })
    }

    /// §3.2: the tag of `tag_len` bytes, to `sink` in pieces.
    fn hash(
        &self,
        salt: &[u8],
        password: &[u8],
        tag_len: usize,
        memory: &mut [Block],
        sink: impl FnMut(&[u8]),
    ) -> Result<(), Unspecified> {
        let inputs = [password, salt, self.secret_key, self.associated_data];
        if tag_len < MIN_TAG_LEN
            || salt.len() < MIN_SALT_LEN
            || u32::try_from(tag_len).is_err()
            || inputs.iter().any(|i| u32::try_from(i.len()).is_err())
        {
            return Err(Unspecified);
        }
        let layout = Layout::new(self.params).ok_or(Unspecified)?;
        let memory = memory.get_mut(..layout.blocks).ok_or(Unspecified)?;

        // Step 1: H_0.
        let p = &self.params;
        let mut h = Blake2b::unkeyed(64);
        for word in [p.lanes, len32(tag_len), p.memory_kib, p.iterations] {
            h.update(&word.to_le_bytes());
        }
        h.update(&VERSION.to_le_bytes());
        h.update(&self.algorithm.y.to_le_bytes());
        for input in inputs {
            h.update(&len32(input.len()).to_le_bytes());
            h.update(input);
        }
        let mut h0 = h.finish();

        let filled = self.fill(&layout, &h0, memory);
        h0.zeroize();
        // Steps 7 and 8: XOR the lanes' last blocks, then H'.
        let mut last = Block::ZERO;
        let mut bytes = [0u8; 1024];
        if filled.is_some() {
            for lane in memory.chunks(layout.lane_len.max(1)) {
                last.xor(lane.last().unwrap_or(&Block::ZERO));
            }
            for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(last.0) {
                *chunk = word.to_le_bytes();
            }
            h_prime(tag_len, &[&bytes], sink);
        }
        last.wipe();
        bytes.zeroize();
        // The caller's memory, so no store to it is dead. LLVM makes this one
        // `memset`, which streams past the cache.
        for block in memory.iter_mut() {
            block.0.fill(0);
        }
        filled.ok_or(Unspecified)
    }

    /// Steps 3 to 6: the first two blocks of each lane, then every pass.
    fn fill(&self, layout: &Layout, h0: &[u8; 64], memory: &mut [Block]) -> Option<()> {
        for (lane, blocks) in (0..=u32::MAX).zip(memory.chunks_mut(layout.lane_len.max(1))) {
            for (j, block) in (0..=u32::MAX).zip(blocks.iter_mut().take(2)) {
                *block = initial_block(h0, j, lane);
            }
        }
        let p = &self.params;
        for pass in 0..p.iterations {
            for slice in 0..SYNC_POINTS {
                for lane in 0..layout.lanes {
                    let position = Position { pass, slice, lane };
                    self.fill_segment(layout, position, memory)?;
                }
            }
        }
        Some(())
    }

    /// §3.4: one segment, as the reference implementation's
    /// `fill_segment`.
    fn fill_segment(&self, layout: &Layout, at: Position, memory: &mut [Block]) -> Option<()> {
        let independent = self.algorithm.y == ARGON2I.y
            || (self.algorithm.y == ARGON2ID.y && at.pass == 0 && at.slice < SYNC_POINTS >> 1);
        let first = at.pass == 0 && at.slice == 0;
        let mut input = Block::ZERO;
        let mut addresses = Block::ZERO;
        if independent {
            // §3.4.1.2: `Z`, then a counter.
            let z = [
                u64::from(at.pass),
                u64::try_from(at.lane).ok()?,
                u64::try_from(at.slice).ok()?,
                u64::try_from(layout.blocks).ok()?,
                u64::from(self.params.iterations),
                u64::from(self.algorithm.y),
            ];
            copy(&mut input.0, &z);
            if first {
                next_addresses(&mut input, &mut addresses);
            }
        }
        let lane_start = at.lane.checked_mul(layout.lane_len)?;
        let tier = Blake2Tier::get();
        // The first two blocks of each lane are already there.
        for index in usize::from(first).wrapping_mul(2)..layout.segment {
            let column = at.slice.wrapping_mul(layout.segment).wrapping_add(index);
            let current = lane_start.wrapping_add(column);
            let previous = if column == 0 {
                lane_start.wrapping_add(layout.lane_len).wrapping_sub(1)
            } else {
                current.wrapping_sub(1)
            };
            let pseudo_random = if independent {
                if index & (WORDS - 1) == 0 {
                    next_addresses(&mut input, &mut addresses);
                }
                *addresses.0.get(index & (WORDS - 1))?
            } else {
                *memory.get(previous)?.0.first()?
            };
            let j1 = pseudo_random & 0xffff_ffff;
            let j2 = u32::try_from(pseudo_random >> 32).ok()?;
            let ref_lane = if first {
                at.lane
            } else {
                usize::try_from(layout.lane_of(j2)).ok()?
            };
            let ref_column = layout.reference_column(at, index, ref_lane == at.lane, j1);
            let reference = ref_lane
                .wrapping_mul(layout.lane_len)
                .wrapping_add(ref_column);
            let (current, previous, reference) = split(memory, current, previous, reference)?;
            compress_with(tier, previous, reference, current, at.pass != 0);
        }
        Some(())
    }
}

impl fmt::Debug for Argon2<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Argon2")
            .field("algorithm", self.algorithm)
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
struct Position {
    pass: u32,
    slice: usize,
    lane: usize,
}

/// The memory's shape (§3.2 step 4), from public parameters only.
struct Layout {
    lanes: usize,
    /// `q / 4`, the columns of a segment.
    segment: usize,
    /// `q`, the columns of a lane.
    lane_len: usize,
    /// `m'`.
    blocks: usize,
    /// `ceil(2^64 / p)`, wrapping to 0 for `p = 1`, for [`Self::lane_of`].
    reciprocal: u64,
}

impl Layout {
    fn new(params: Params) -> Option<Self> {
        let lanes = u64::from(params.lanes);
        let (segment, _) = div_rem(u64::from(params.memory_kib), lanes << 2);
        let (reciprocal, _) = div_rem(u64::MAX, lanes);
        Some(Self {
            lanes: usize::try_from(lanes).ok()?,
            segment: usize::try_from(segment).ok()?,
            lane_len: usize::try_from(segment << 2).ok()?,
            blocks: usize::try_from((segment << 2).checked_mul(lanes)?).ok()?,
            reciprocal: reciprocal.wrapping_add(1),
        })
    }

    /// `j2 mod p` by multiplication (Lemire, Kaser and Kurz, "Faster
    /// remainder by direct computation", 2019): exact for 32-bit `j2` and
    /// `p`, and free of `div`, whose time depends on `j2`.
    fn lane_of(&self, j2: u32) -> u32 {
        let low = self.reciprocal.wrapping_mul(u64::from(j2));
        let lanes = u128::try_from(self.lanes).unwrap_or(1);
        let lane = u128::from(low).wrapping_mul(lanes) >> 64;
        u32::try_from(lane & 0xffff_ffff).unwrap_or(0)
    }

    /// §3.4.2: the column of the reference block in its lane, as the
    /// reference implementation's `index_alpha`.
    fn reference_column(&self, at: Position, index: usize, same_lane: bool, j1: u64) -> usize {
        // The finished segments, then in this lane the current one's blocks
        // so far, all but the previous block.
        let base = if at.pass == 0 {
            at.slice.wrapping_mul(self.segment)
        } else {
            self.lane_len.wrapping_sub(self.segment)
        };
        let area = if same_lane {
            base.wrapping_add(index).wrapping_sub(1)
        } else {
            base.wrapping_sub(usize::from(index == 0))
        };
        let area64 = u64::try_from(area).unwrap_or(0);
        let x = j1.wrapping_mul(j1) >> 32;
        let y = area64.wrapping_mul(x) >> 32;
        let relative = usize::try_from(area64.wrapping_sub(1).wrapping_sub(y)).unwrap_or(0);
        let start = if at.pass == 0 || at.slice == SYNC_POINTS - 1 {
            0
        } else {
            at.slice.wrapping_add(1).wrapping_mul(self.segment)
        };
        // Below `2 q`, so one subtraction reduces it mod `q`.
        let column = start.wrapping_add(relative);
        if column >= self.lane_len {
            column.wrapping_sub(self.lane_len)
        } else {
            column
        }
    }
}

/// `(n / d, n mod d)` for `0 < d < 2^63`, a bit at a time: `div` is
/// variable time, and asm-audit rejects it even on public operands.
fn div_rem(n: u64, d: u64) -> (u64, u64) {
    let (mut quotient, mut rem) = (0u64, 0u64);
    for bit in (0..64).rev() {
        rem = rem << 1 | (n >> bit) & 1;
        let take = rem >= d;
        if take {
            rem = rem.wrapping_sub(d);
        }
        quotient = quotient << 1 | u64::from(take);
    }
    (quotient, rem)
}

/// A length already checked to fit.
fn len32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// §3.2 step 3: `B[i][j] = H'^(1024)(H_0 || LE32(j) || LE32(i))`.
fn initial_block(h0: &[u8; 64], j: u32, lane: u32) -> Block {
    let mut bytes = [0u8; 1024];
    let mut at = 0usize;
    h_prime(
        1024,
        &[h0, &j.to_le_bytes(), &lane.to_le_bytes()],
        |piece| {
            copy(bytes.get_mut(at..).unwrap_or_default(), piece);
            at = at.wrapping_add(piece.len());
        },
    );
    let mut block = Block::ZERO;
    for (word, chunk) in block.0.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*chunk);
    }
    bytes.zeroize();
    block
}

/// §3.3 `H'^T(A)`, for `4 <= T < 2^32`: to `sink` in pieces, in order.
fn h_prime(len: usize, inputs: &[&[u8]], mut sink: impl FnMut(&[u8])) {
    let blake2b = |out_len: usize, first: &[u8], rest: &[&[u8]]| {
        let mut h = Blake2b::unkeyed(out_len);
        h.update(first);
        for input in rest {
            h.update(input);
        }
        h.finish()
    };
    let t = len32(len).to_le_bytes();
    if len <= 64 {
        let mut v = blake2b(len, &t, inputs);
        sink(v.get(..len).unwrap_or_default());
        v.zeroize();
        return;
    }
    // `V_1`, then the first half of each `V_i` while more than 64 bytes
    // remain, and the last `V_(r+1)` whole.
    let mut v = blake2b(64, &t, inputs);
    let mut rest = len;
    while rest > 64 {
        sink(v.get(..32).unwrap_or_default());
        rest = rest.wrapping_sub(32);
        if rest > 64 {
            v = blake2b(64, &v, &[]);
        }
    }
    let mut last = blake2b(rest, &v, &[]);
    sink(last.get(..rest).unwrap_or_default());
    v.zeroize();
    last.zeroize();
}

/// §3.4.1.2: the counter in `Z` advanced, and the next 128 addresses,
/// `G(0, G(0, Z))`.
fn next_addresses(input: &mut Block, addresses: &mut Block) {
    if let Some(counter) = input.0.get_mut(6) {
        *counter = counter.wrapping_add(1);
    }
    let mut once = Block::ZERO;
    let tier = Blake2Tier::get();
    compress_with(tier, &Block::ZERO, input, &mut once, false);
    compress_with(tier, &Block::ZERO, &once, addresses, false);
}

/// `out = G(x, y)`, or `out ^= G(x, y)` if `xor`.
fn compress_with(tier: Blake2Tier, x: &Block, y: &Block, out: &mut Block, xor: bool) {
    match tier {
        #[cfg(target_feature = "sse2")]
        Blake2Tier::Blake2Avx2(tier) => x86::compress(tier, x, y, out, xor),
        #[cfg(target_feature = "sse2")]
        Blake2Tier::Blake2Ssse3(tier) => x86::compress_ssse3(tier, x, y, out, xor),
        #[cfg(target_feature = "sse2")]
        Blake2Tier::Blake2Sse2(tier) => x86::compress_sse2(tier, x, y, out, xor),
        Blake2Tier::SoftBlake2(_) => {
            let block = compress(x, y);
            if xor {
                out.xor(&block);
            } else {
                *out = block;
            }
        }
    }
}

/// `memory[current]` to write and `memory[a]`, `memory[b]` to read, or
/// `None` if either is `current`.
fn split(
    memory: &mut [Block],
    current: usize,
    a: usize,
    b: usize,
) -> Option<(&mut Block, &Block, &Block)> {
    let (before, rest) = memory.split_at_mut_checked(current)?;
    let (current_block, after) = rest.split_first_mut()?;
    let (before, after) = (&*before, &*after);
    let get = |i: usize| {
        if i < current {
            before.get(i)
        } else {
            after.get(i.checked_sub(current)?.checked_sub(1)?)
        }
    };
    Some((current_block, get(a)?, get(b)?))
}

/// §3.5 `G(X, Y) = P` over rows, then columns, of `R = X ^ Y`, XOR `R`.
fn compress(x: &Block, y: &Block) -> Block {
    let mut r = *x;
    r.xor(y);
    let mut q = r;
    for row in q.0.as_chunks_mut::<16>().0 {
        permute(row);
    }
    // Column `i` is words `2i` and `2i + 1` of each row.
    let word = |i: usize, k: usize| (k >> 1 << 4) | i << 1 | k & 1;
    for i in 0..8 {
        let mut column: [u64; 16] =
            core::array::from_fn(|k| q.0.get(word(i, k)).copied().unwrap_or(0));
        permute(&mut column);
        for (k, value) in column.into_iter().enumerate() {
            if let Some(w) = q.0.get_mut(word(i, k)) {
                *w = value;
            }
        }
    }
    q.xor(&r);
    q
}

/// §3.6 `P`: `BLAKE2b`'s round without a message, on `GB`.
fn permute(v: &mut [u64; 16]) {
    let [
        v0,
        v1,
        v2,
        v3,
        v4,
        v5,
        v6,
        v7,
        v8,
        v9,
        v10,
        v11,
        v12,
        v13,
        v14,
        v15,
    ] = v;
    gb(v0, v4, v8, v12);
    gb(v1, v5, v9, v13);
    gb(v2, v6, v10, v14);
    gb(v3, v7, v11, v15);
    gb(v0, v5, v10, v15);
    gb(v1, v6, v11, v12);
    gb(v2, v7, v8, v13);
    gb(v3, v4, v9, v14);
}

/// §3.6 `GB`: `BLAKE2b`'s `G` with `a + b + 2 * trunc(a) * trunc(b)`.
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    let blamka = |x: u64, y: u64| x.wrapping_add(y).wrapping_add(mul_low(x, y) << 1);
    *a = blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(32);
    *c = blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(24);
    *a = blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(16);
    *c = blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(63);
}

/// `trunc(x) * trunc(y)`: the 64-bit product of the low halves.
#[cfg(any(target_family = "wasm", not(target_pointer_width = "32")))]
const fn mul_low(x: u64, y: u64) -> u64 {
    (x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff)
}

#[cfg(all(not(target_family = "wasm"), target_pointer_width = "32"))]
use mul_low_16 as mul_low;

/// [`mul_low`] from 16-bit limbs, by 32×32→32 multiplies only: some 32-bit
/// cores' 32×32→64 multiply is variable time. Not on WebAssembly, which
/// gives no timing guarantee and whose `i64.mul` engines run natively on
/// 64-bit hosts: 2.1 times as fast in Node 26.
#[cfg(any(test, all(not(target_family = "wasm"), target_pointer_width = "32")))]
fn mul_low_16(x: u64, y: u64) -> u64 {
    const fn limbs(v: u64) -> (u32, u32) {
        let [b0, b1, b2, b3, ..] = v.to_le_bytes();
        (
            u32::from_le_bytes([b0, b1, 0, 0]),
            u32::from_le_bytes([b2, b3, 0, 0]),
        )
    }
    let ((x0, x1), (y0, y1)) = (limbs(x), limbs(y));
    let (low, high) = (x0.wrapping_mul(y0), x1.wrapping_mul(y1));
    let (mid0, mid1) = (x0.wrapping_mul(y1), x1.wrapping_mul(y0));
    let mid = u64::from(mid0).wrapping_add(u64::from(mid1));
    u64::from(low)
        .wrapping_add(mid << 16)
        .wrapping_add(u64::from(high) << 32)
}

#[cfg(test)]
mod tests;
#[cfg(target_feature = "sse2")]
mod x86;
