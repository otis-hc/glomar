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

use super::{IV, K, ch, maj, parity};
use crate::platform::buffer::BlockBuffer;

/// The SHA-1 engine with detection. Always portable: detection needs the
/// expanded message and two intermediate states, which SHA-NI never
/// exposes.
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
            for block in blocks {
                *collision |= compress(state, block);
            }
        });
    }

    /// The digest, and whether any block was part of a collision attack.
    pub(crate) fn finish(mut self) -> ([u8; 20], bool) {
        let (tail, blocks) = self
            .buffer
            .md_tail(&self.total.wrapping_mul(8).to_be_bytes());
        for block in tail.get(..blocks).unwrap_or_default() {
            self.collision |= compress(&mut self.state, block);
        }
        let mut out = [0; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        (out, self.collision)
    }
}

/// FIPS 180-4 §6.1.2 on `block`, keeping the states before steps 58 and
/// 65; then `sha1_process`'s check. Whether the block is an attack's.
fn compress(ihv: &mut [u32; 5], block: &[u8; 64]) -> bool {
    let w = expand(block);
    let mut v = *ihv;
    let mut states = [[0; 5]; 2];
    for (t, &w_t) in (0..80).zip(&w) {
        match t {
            58 => states[0] = v,
            65 => states[1] = v,
            _ => {}
        }
        v = step(v, t, w_t);
    }
    *ihv = add(*ihv, v);

    let mask = ubc::ubc_check(&w);
    mask != 0
        && ubc::DVS.iter().any(|dv| {
            if mask.wrapping_shr(dv.mask_bit) & 1 == 0 {
                return false;
            }
            let mut m2 = w;
            m2.iter_mut().zip(dv.dm).for_each(|(m, d)| *m ^= d);
            let state = if dv.test_step == 58 {
                states[0]
            } else {
                states[1]
            };
            recompress(dv.test_step, state, &m2) == *ihv
        })
}

/// `sha1_recompression_step`: from the state before step `t`, the steps
/// before it backwards to the input chaining value, and the rest forwards
/// to the output, under the message `m2`.
fn recompress(t: usize, state: [u32; 5], m2: &[u32; 80]) -> [u32; 5] {
    let mut v = state;
    for (i, &w_i) in (0..t).zip(m2).rev() {
        v = step_back(v, i, w_i);
    }
    let ihv_in = v;
    let mut v = state;
    for (i, &w_i) in (t..80).zip(m2.iter().skip(t)) {
        v = step(v, i, w_i);
    }
    add(ihv_in, v)
}

/// FIPS 180-4 §6.1.2 step 1.
fn expand(block: &[u8; 64]) -> [u32; 80] {
    let mut w = [0u32; 80];
    for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for t in 16..80usize {
        let back = |i: usize| w.get(t.wrapping_sub(i)).copied().unwrap_or(0);
        let next = (back(3) ^ back(8) ^ back(14) ^ back(16)).rotate_left(1);
        if let Some(word) = w.get_mut(t) {
            *word = next;
        }
    }
    w
}

/// `f_t(b, c, d) + K_t`.
const fn round_constant(t: usize, b: u32, c: u32, d: u32) -> u32 {
    match t {
        0..20 => ch(b, c, d).wrapping_add(K[0]),
        20..40 => parity(b, c, d).wrapping_add(K[1]),
        40..60 => maj(b, c, d).wrapping_add(K[2]),
        _ => parity(b, c, d).wrapping_add(K[3]),
    }
}

/// Step `t` on `[a, b, c, d, e]`.
const fn step(v: [u32; 5], t: usize, w_t: u32) -> [u32; 5] {
    let new = v[0]
        .rotate_left(5)
        .wrapping_add(round_constant(t, v[1], v[2], v[3]))
        .wrapping_add(v[4])
        .wrapping_add(w_t);
    [new, v[0], v[1].rotate_left(30), v[2], v[3]]
}

/// Step `t` undone: `[a, b, c, d, e]` before it from the state after,
/// `[new, a, b <<< 30, c, d]`.
const fn step_back(v: [u32; 5], t: usize, w_t: u32) -> [u32; 5] {
    let b = v[2].rotate_right(30);
    let e = v[0]
        .wrapping_sub(v[1].rotate_left(5))
        .wrapping_sub(round_constant(t, b, v[3], v[4]))
        .wrapping_sub(w_t);
    [v[1], b, v[3], v[4], e]
}

fn add(mut x: [u32; 5], y: [u32; 5]) -> [u32; 5] {
    x.iter_mut()
        .zip(y)
        .for_each(|(x, y)| *x = x.wrapping_add(y));
    x
}

#[cfg(test)]
mod tests;
