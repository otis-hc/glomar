//! SHA-1 with collision detection (Stevens and Shumow, USENIX Security
//! 2017), as sha1collisiondetection's `sha1.c`, which Git uses. Each block
//! is checked against the 32 disturbance vectors behind every known SHA-1
//! collision attack (`SHAttered`, `SHA-mbles`): for each vector whose
//! unavoidable bit conditions the block meets, the block with the vector's
//! message difference is recompressed from the state where the attack's
//! differences cancel, and a matching output means the block is half of a
//! near-collision. False positives are below `2^-90`.
//!
//! The checks branch on the message, so this is for public data only.

#[path = "../../vendor/sha1dc/ubc_check.rs"]
#[rustfmt::skip]
mod ubc;

use super::{IV, f, k, round, rounds80};
use crate::platform::buffer::BlockBuffer;
use crate::platform::cpu::Sha1Avx2;

/// The SHA-1 engine with detection. The rounds always run on general
/// registers: detection needs the expanded message and two intermediate
/// states, which SHA-NI never exposes; AVX2 only expands the messages.
#[derive(Clone)]
pub(crate) struct Sha1Dc {
    state: [u32; 5],
    collision: bool,
    buffer: BlockBuffer<64>,
    total: u64,
}

impl Sha1Dc {
    pub(crate) const fn new() -> Self {
        Self {
            state: IV,
            collision: false,
            buffer: BlockBuffer::new(),
            total: 0,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total = self
            .total
            .wrapping_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let (state, collision) = (&mut self.state, &mut self.collision);
        self.buffer.update_runs(data, |blocks| {
            *collision |= compress_blocks(avx2(), state, blocks);
        });
    }

    /// The digest, and whether any block was part of a collision attack.
    pub(crate) fn finish(mut self) -> ([u8; 20], bool) {
        let (tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_be_bytes());
        let tail = tail.get(..blocks).unwrap_or_default();
        self.collision |= compress_blocks(avx2(), &mut self.state, tail);
        let mut out = [0; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        (out, self.collision)
    }
}

/// FIPS 180-4 §6.1.2's steps on the expanded message `$w`, added into the
/// chaining value `$ihv`. To the working variables before steps 58 and 65,
/// kept as the rounds leave them: round `t`'s `a` in `v[(5 - t % 5) % 5]`.
macro_rules! forward {
    ($ihv:ident, $w:ident) => {{
        let mut v = *$ihv;
        let mut states = [[0; 5]; 2];
        rounds80!(saving_step, v, $w, states);
        for (word, add) in $ihv.iter_mut().zip(v) {
            *word = word.wrapping_add(add);
        }
        states
    }};
}
#[cfg(target_feature = "sse2")]
pub(super) use forward;

macro_rules! saving_step {
    ($v:ident, $w:ident, $states:ident, $t:expr; $a:literal, $b:literal, $c:literal, $d:literal, $e:literal) => {
        match $t {
            58 => $states[0] = $v,
            65 => $states[1] = $v,
            _ => {}
        }
        round!($v, $t, k($t).wrapping_add($w[$t]); $a, $b, $c, $d, $e);
    };
}
#[cfg(target_feature = "sse2")]
pub(super) use saving_step;

/// The AVX2 token as the SHA-1 family picks it: by the target alone under
/// `glomar_static_dispatch`.
#[allow(
    clippy::missing_const_for_fn,
    reason = "runtime detection is not `const`; only the static forms are"
)]
fn avx2() -> Option<Sha1Avx2> {
    #[cfg(not(glomar_static_dispatch))]
    {
        Sha1Avx2::get()
    }
    #[cfg(glomar_static_dispatch)]
    {
        Sha1Avx2::target()
    }
}

/// Whether any of `blocks` is an attack's, compressing them all into
/// `ihv`. AVX2 expands two blocks' messages at once.
fn compress_blocks(avx2: Option<Sha1Avx2>, ihv: &mut [u32; 5], blocks: &[[u8; 64]]) -> bool {
    #[cfg(target_feature = "sse2")]
    if let Some(token) = avx2 {
        return super::avx2::sha1dc(token, ihv, blocks);
    }
    let _ = avx2;
    blocks.iter().fold(false, |collision, block| {
        let w = expand(block);
        let states = forward!(ihv, w);
        collision | detect(ihv, &w, &states)
    })
}

/// `sha1_process`'s check of the block expanded to `w`, given `forward!`'s
/// output `ihv` and states: whether the block is an attack's.
pub(super) fn detect(ihv: &[u32; 5], w: &[u32; 80], states: &[[u32; 5]; 2]) -> bool {
    let mask = ubc::ubc_check(w);
    mask != 0
        && ubc::DVS.iter().any(|dv| {
            if mask.wrapping_shr(dv.mask_bit) & 1 == 0 {
                return false;
            }
            let state = if dv.test_step == 58 {
                recompress::<58>(states[0], w, &dv.dm)
            } else {
                recompress::<65>(states[1], w, &dv.dm)
            };
            state == *ihv
        })
}

/// `sha1_recompression_step`: from `state`, `forward!`'s before step `T`,
/// the steps before it backwards to the input chaining value, and the rest
/// forwards to the output, under the message `w ^ dm`.
fn recompress<const T: usize>(state: [u32; 5], w: &[u32; 80], dm: &[u32; 80]) -> [u32; 5] {
    let mut v = state;
    macro_rules! back {
        ($t:expr; $a:literal, $b:literal, $c:literal, $d:literal, $e:literal) => {
            if $t < T {
                let x = k($t).wrapping_add(w[$t] ^ dm[$t]);
                let b = v[$b].rotate_right(30);
                v[$b] = b;
                v[$e] = v[$e]
                    .wrapping_sub(x)
                    .wrapping_sub(f($t, b, v[$c], v[$d]))
                    .wrapping_sub(v[$a].rotate_left(5));
            }
        };
    }
    rounds80!(rev back);
    let mut ihv = v;
    let mut v = state;
    macro_rules! forth {
        ($t:expr; $($x:literal),+) => {
            if $t >= T {
                round!(v, $t, k($t).wrapping_add(w[$t] ^ dm[$t]); $($x),+);
            }
        };
    }
    rounds80!(forth);
    for (word, add) in ihv.iter_mut().zip(v) {
        *word = word.wrapping_add(add);
    }
    ihv
}

/// FIPS 180-4 §6.1.2 step 1. From `t = 32` on, the equivalent
/// `W_t = ROTL^2(W_{t-6} ^ W_{t-16} ^ W_{t-28} ^ W_{t-32})` leaves no
/// dependency inside a group of four, which the compiler vectorizes. Spelt
/// out so that every index is a constant.
fn expand(block: &[u8; 64]) -> [u32; 80] {
    let mut w = [0u32; 80];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    macro_rules! words {
        ($($t:literal)+) => {$(
            w[$t] = (w[$t - 3] ^ w[$t - 8] ^ w[$t - 14] ^ w[$t - 16]).rotate_left(1);
        )+};
        (by 2: $($t:literal)+) => {$(
            w[$t] = (w[$t - 6] ^ w[$t - 16] ^ w[$t - 28] ^ w[$t - 32]).rotate_left(2);
        )+};
    }
    words!(16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
    words!(by 2: 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55);
    words!(by 2: 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79);
    w
}

#[cfg(test)]
mod tests;
