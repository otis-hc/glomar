//! Byte strings of bounded length held inline, and slice copies, without
//! panics.

use super::zeroize::Zeroize;

/// Copies the common prefix of `src` into `dst`.
pub(crate) fn copy<T: Copy>(dst: &mut [T], src: &[T]) {
    dst.iter_mut().zip(src).for_each(|(d, &s)| *d = s);
}

/// Up to `N` bytes, inline. Not wiped on drop: a holder of secrets wipes it
/// with [`Zeroize`].
#[derive(Clone, Copy)]
pub(crate) struct ArrayBuf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> ArrayBuf<N> {
    /// `len` zero bytes; `None` if `len > N`.
    pub(crate) const fn zeroed(len: usize) -> Option<Self> {
        if len > N {
            return None;
        }
        Some(Self { bytes: [0; N], len })
    }

    /// A copy of `bytes`; `None` if longer than `N`.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        let mut buf = Self::zeroed(bytes.len())?;
        copy(buf.as_mut(), bytes);
        Some(buf)
    }

    /// The first `M` bytes of `bytes`, which must fit.
    pub(crate) fn from_array<const M: usize>(bytes: [u8; M]) -> Self {
        const { assert!(M <= N) };
        let mut buf = Self {
            bytes: [0; N],
            len: M,
        };
        copy(buf.as_mut(), &bytes);
        buf
    }

    /// The first `len` bytes `write` fills in and returns; `None` if it
    /// fails or returns more than `N`.
    pub(crate) fn from_fn(write: impl FnOnce(&mut [u8; N]) -> Option<usize>) -> Option<Self> {
        let mut bytes = [0; N];
        let len = write(&mut bytes).filter(|&len| len <= N);
        if len.is_none() {
            bytes.zeroize();
        }
        Some(Self { bytes, len: len? })
    }
}

impl<const N: usize> AsRef<[u8]> for ArrayBuf<N> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

impl<const N: usize> AsMut<[u8]> for ArrayBuf<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }
}

impl<const N: usize> Zeroize for ArrayBuf<N> {
    /// Wipes every byte, not only the first `len`.
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}
