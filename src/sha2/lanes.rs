//! Eight SHA-256 or SHA-512 compressions at once, one block per lane: SLH-DSA's
//! batched hash calls. The state is held word by word across the lanes, the
//! layout the vector kernels load.

#[cfg(target_feature = "sse2")]
use super::lanes_x86;
use super::{Sha256, Sha512, sha256_with, sha512_with};
use crate::platform::cpu::{Sha2LanesTier, Sha256Tier, Sha512Tier};
use crate::platform::ct::opaque;
use crate::platform::zeroize::overwrite;

pub(crate) const LANES: usize = 8;

/// `state[i][j]` is word `i` of lane `j`.
pub(crate) type State<W> = [[W; LANES]; 8];

// Each word passes a barrier: LLVM splats the loaded state with VPERMPS
// otherwise, which is not in Intel's DOIT list.
impl Sha256 {
    /// The chaining state in every lane, if no bytes are buffered.
    pub(crate) fn lanes(&self) -> Option<State<u32>> {
        let splat = |word| {
            let [b0, b1, b2, b3, ..] = opaque(u64::from(word)).to_le_bytes();
            [u32::from_le_bytes([b0, b1, b2, b3]); LANES]
        };
        (self.buffer.len() == 0).then(|| self.state.map(splat))
    }
}

impl Sha512 {
    /// As [`Sha256::lanes`].
    pub(crate) fn lanes(&self) -> Option<State<u64>> {
        (self.buffer.len() == 0).then(|| self.state.map(|word| [opaque(word); LANES]))
    }
}

/// A block into each lane.
pub(crate) fn compress256(state: &mut State<u32>, blocks: &[[u8; 64]; LANES]) {
    compress256_with(Sha2LanesTier::get(), state, blocks);
}

pub(crate) fn compress512(state: &mut State<u64>, blocks: &[[u8; 128]; LANES]) {
    compress512_with(Sha2LanesTier::get(), state, blocks);
}

/// Without a multi-lane tier, each lane runs the single-hash tier; with
/// SHA-NI that beats SSE2's four lanes, which beat SSSE3's single hashes.
fn compress256_with(tier: Sha2LanesTier, state: &mut State<u32>, blocks: &[[u8; 64]; LANES]) {
    match (tier, Sha256Tier::get()) {
        #[cfg(target_feature = "sse2")]
        (Sha2LanesTier::Sha2LanesAvx2(t), _) => lanes_x86::sha256_avx2(t, state, blocks),
        #[cfg(target_feature = "sse2")]
        (
            Sha2LanesTier::Sha2LanesSse2(t),
            Sha256Tier::SoftSha256(_) | Sha256Tier::Sha256Ssse3(_),
        ) => {
            lanes_x86::sha256_sse2(t, state, blocks);
        }
        (_, tier) => each_lane(state, blocks, |s, b| sha256_with(tier, s, b)),
    }
}

fn compress512_with(tier: Sha2LanesTier, state: &mut State<u64>, blocks: &[[u8; 128]; LANES]) {
    match (tier, Sha512Tier::get()) {
        #[cfg(target_feature = "sse2")]
        (Sha2LanesTier::Sha2LanesAvx2(t), _) => lanes_x86::sha512_avx2(t, state, blocks),
        #[cfg(target_feature = "sse2")]
        (
            Sha2LanesTier::Sha2LanesSse2(t),
            Sha512Tier::SoftSha512(_) | Sha512Tier::Sha512Ssse3(_),
        ) => {
            lanes_x86::sha512_sse2(t, state, blocks);
        }
        (_, tier) => each_lane(state, blocks, |s, b| sha512_with(tier, s, b)),
    }
}

/// `compress` lane by lane, through a gathered copy of each lane's state.
fn each_lane<W: Copy + Default, const B: usize>(
    state: &mut State<W>,
    blocks: &[[u8; B]; LANES],
    mut compress: impl FnMut(&mut [W; 8], &[[u8; B]]),
) {
    for (j, block) in blocks.iter().enumerate() {
        let mut lane = state.map(|lanes| lanes.get(j).copied().unwrap_or_default());
        compress(&mut lane, core::slice::from_ref(block));
        for (lanes, word) in state.iter_mut().zip(lane) {
            if let Some(w) = lanes.get_mut(j) {
                *w = word;
            }
        }
        overwrite(&mut lane, [W::default(); 8]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::{compress256 as one256, compress512 as one512};

    /// Two random blocks into random lane states, through every tier,
    /// against the portable compression lane by lane.
    #[test]
    fn tiers_match_single_compressions() {
        for tier in Sha2LanesTier::available() {
            let mut state: State<u32> = rand::random();
            let mut expected = state;
            for _ in 0..2 {
                let blocks: [[u8; 64]; LANES] = rand::random();
                compress256_with(tier, &mut state, &blocks);
                each_lane(&mut expected, &blocks, |s, lane| {
                    for block in lane {
                        one256(s, block);
                    }
                });
            }
            assert_eq!(state, expected);

            let mut state: State<u64> = rand::random();
            let mut expected = state;
            for _ in 0..2 {
                let blocks: [[u8; 128]; LANES] = rand::random();
                compress512_with(tier, &mut state, &blocks);
                each_lane(&mut expected, &blocks, |s, lane| {
                    for block in lane {
                        one512(s, block);
                    }
                });
            }
            assert_eq!(state, expected);
        }
    }
}
