/// rPGP's random source, from `rand`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestRng;

impl rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        rand::random()
    }

    fn next_u64(&mut self) -> u64 {
        rand::random()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        rand::fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        rand::fill(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for TestRng {}

/// `len` random bytes.
pub(crate) fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    rand::fill(out.as_mut_slice());
    out
}
