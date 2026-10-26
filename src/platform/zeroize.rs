//! Best-effort wiping of secrets (see SECURITY.md: copies in registers and
//! spilled stack slots are not wiped). The stores are kept by
//! [`super::barrier`].

pub(crate) use super::barrier::overwrite;

pub(crate) trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        super::barrier::zero(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        super::barrier::zero(self);
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    fn zeroize(&mut self) {
        overwrite(self, [0; N]);
    }
}
