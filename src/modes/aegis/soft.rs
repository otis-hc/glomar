//! AEGIS on bitsliced AES rounds.

aegis! {
    lane: Block, load: load, store: store, xor: xor, and: and, rounds: rounds,
}

const fn load(block: &Block) -> Block {
    *block
}

const fn store(block: Block) -> Block {
    block
}

const fn xor(a: Block, b: Block) -> Block {
    (u128::from_ne_bytes(a) ^ u128::from_ne_bytes(b)).to_ne_bytes()
}

const fn and(a: Block, b: Block) -> Block {
    (u128::from_ne_bytes(a) & u128::from_ne_bytes(b)).to_ne_bytes()
}

fn rounds<const N: usize>(mut x: [Block; N], k: [Block; N]) -> [Block; N] {
    crate::aes::soft_rounds(&mut x, &k);
    x
}
