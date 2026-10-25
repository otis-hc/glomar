use super::*;
use crate::digest::{SHAKE128, SHAKE256, XofContext};
use std::vec::Vec;

/// Agrees with `N` separate [`XofContext`]s on random inputs fed in two
/// pieces and outputs read in two pieces, crossing block boundaries; inputs
/// or outputs of unequal lengths are rejected.
fn matches_single<const N: usize>() {
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for algorithm in [&SHAKE128, &SHAKE256] {
        let len = rand::random_range(0..if cfg!(miri) { 200 } else { 600 });
        let cut = rand::random_range(0..=len);
        let inputs: [Vec<u8>; N] = core::array::from_fn(|_| random(len));
        let out_len = rand::random_range(0..400);
        let split = rand::random_range(0..=out_len);

        let mut xof = ParallelXofContext::<N>::new(algorithm);
        xof.update(core::array::from_fn(|j| &inputs[j][..cut]))
            .unwrap();
        xof.update(core::array::from_fn(|j| &inputs[j][cut..]))
            .unwrap();
        let mut uneven: [Vec<u8>; N] = core::array::from_fn(|_| Vec::new());
        uneven[0].push(0);
        assert!(
            xof.update(core::array::from_fn(|j| &uneven[j][..]))
                .is_err()
        );
        let mut reader = xof.finish();
        let mut ours: [Vec<u8>; N] = core::array::from_fn(|_| std::vec![0; out_len]);
        let [first, second]: [[&mut [u8]; N]; 2] = {
            let mut halves = ours.each_mut().map(|o| o.split_at_mut(split));
            [
                core::array::from_fn(|j| core::mem::take(&mut halves[j].0)),
                core::array::from_fn(|j| core::mem::take(&mut halves[j].1)),
            ]
        };
        reader.squeeze(first).unwrap();
        reader.squeeze(second).unwrap();

        for (input, ours) in inputs.iter().zip(&ours) {
            let mut single = XofContext::new(algorithm);
            single.update(input);
            let mut theirs = std::vec![0; out_len];
            single.finish().squeeze(&mut theirs);
            assert_eq!(ours, &theirs, "{algorithm:?} x{N}");
        }
    }
}

#[test]
fn four_and_eight_match_single() {
    matches_single::<4>();
    matches_single::<8>();
}
