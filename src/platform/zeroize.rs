//! Wiping secrets (see SECURITY.md: copies in registers and dead stack are
//! [`super::stack`]'s). Public as [`crate::zeroize`].

use core::fmt;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};

use super::asm::fill;

/// Overwrites `target` with `value` in a way the optimiser may not remove:
/// one volatile store of the whole value (vector stores for arrays), on
/// every target. An ordinary store plus the asm barrier would free LLVM to
/// reschedule the SIMD kernels around it, onto instructions asm-audit has
/// not checked. LLVM lowers the store of a large array (240 bytes, not 128)
/// to a call to `memcpy`: in a hot path, wipe it an element at a time.
pub(crate) fn overwrite<T: Copy>(target: &mut T, value: T) {
    #[allow(
        unsafe_code,
        reason = "volatile writes keep the compiler from eliding the wipe"
    )]
    // SAFETY: `target` is a valid, aligned, exclusive reference, and `T: Copy`
    // has no destructor to skip.
    unsafe {
        core::ptr::write_volatile(target, value);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// A value that can be wiped in place.
///
/// Implemented for every [`Zeroable`] type and slices of them,
/// [`MaybeUninit`] slices, [`Option`], [`Zeroizing`], and with the `std`
/// feature `Vec`, `String` and `Box<[T]>`. For your own type, wipe each
/// field:
///
/// ```
/// use glomar::zeroize::Zeroize;
///
/// struct Session {
///     key: [u8; 32],
///     counter: u64,
///     label: Option<[u8; 16]>,
/// }
///
/// impl Zeroize for Session {
///     fn zeroize(&mut self) {
///         self.key.zeroize();
///         self.counter.zeroize();
///         self.label.zeroize();
///     }
/// }
/// ```
pub trait Zeroize {
    /// Overwrites the value with zeros (or its empty state), in a way the
    /// compiler may not remove as a dead store.
    fn zeroize(&mut self);
}

/// A plain `Copy` value with a zero, which a wipe writes over it: a whole
/// slice of these is wiped by one `memset` and one barrier, where a type
/// with only [`Zeroize`] is wiped an element at a time.
///
/// Implemented for the integers, `bool`, `char`, the floats and arrays of
/// these at any length. Padding bytes of a struct are not written.
///
/// ```
/// use glomar::zeroize::{Zeroable, Zeroize};
///
/// #[derive(Clone, Copy)]
/// struct Share {
///     x: u16,
///     y: [u8; 32],
/// }
///
/// impl Zeroable for Share {
///     const ZERO: Self = Self { x: 0, y: [0; 32] };
/// }
///
/// let mut shares = [Share { x: 1, y: [7; 32] }; 5];
/// shares.zeroize();
/// assert!(shares.iter().all(|share| share.x == 0 && share.y == [0; 32]));
/// ```
pub trait Zeroable: Copy {
    /// The value a wipe leaves.
    const ZERO: Self;
}

macro_rules! zeroable {
    ($zero:expr => $($t:ty)+) => {
        $(impl Zeroable for $t {
            const ZERO: Self = $zero;
        })+
    };
}

zeroable!(0 => u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize);
zeroable!(0.0 => f32 f64);
zeroable!(false => bool);
zeroable!('\0' => char);

impl<Z: Zeroable, const N: usize> Zeroable for [Z; N] {
    const ZERO: Self = [Z::ZERO; N];
}

impl<Z: Zeroable> Zeroize for Z {
    fn zeroize(&mut self) {
        fill(core::slice::from_mut(self), Z::ZERO);
    }
}

impl<Z: Zeroable> Zeroize for [Z] {
    fn zeroize(&mut self) {
        fill(self, Z::ZERO);
    }
}

/// Zeroes every byte, whatever `Z` is: [`MaybeUninit`] holds no invariant.
impl<Z> Zeroize for [MaybeUninit<Z>] {
    fn zeroize(&mut self) {
        let len = size_of_val(self);
        #[allow(unsafe_code, reason = "views uninitialised storage as bytes")]
        // SAFETY: the same allocation, `len` bytes long, borrowed exclusively
        // for the call; `MaybeUninit<u8>` has alignment 1 and no invariant,
        // and any bytes are a valid `MaybeUninit<Z>`.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(self.as_mut_ptr().cast::<MaybeUninit<u8>>(), len)
        };
        fill(bytes, MaybeUninit::new(0));
    }
}

/// Wipes the value, drops it, then zeroes every byte and leaves `None`: a
/// `None` too, whose payload a move fills with stale stack.
impl<Z: Zeroize> Zeroize for Option<Z> {
    fn zeroize(&mut self) {
        if let Some(value) = self {
            value.zeroize();
        }
        *self = None;
        #[allow(unsafe_code, reason = "views a `None` as its bytes")]
        // SAFETY: `self` is `None`, which owns nothing, and is exclusively
        // borrowed; it is written back as `None` below, before any read.
        let slot = unsafe { &mut *core::ptr::from_mut(self).cast::<MaybeUninit<Self>>() };
        core::slice::from_mut(slot).zeroize();
        slot.write(None);
    }
}

/// Wipes the elements, drops them, then zeroes the whole capacity, so
/// `len` is 0 after. Copies a reallocation left behind are out of reach:
/// reserve the capacity up front.
#[cfg(feature = "alloc")]
impl<Z: Zeroize> Zeroize for alloc::vec::Vec<Z> {
    fn zeroize(&mut self) {
        if core::mem::needs_drop::<Z>() {
            self.iter_mut().for_each(Zeroize::zeroize);
        }
        self.clear();
        self.spare_capacity_mut().zeroize();
    }
}

/// As `Vec<u8>`: empty after, its capacity zeroed.
#[cfg(feature = "alloc")]
impl Zeroize for alloc::string::String {
    fn zeroize(&mut self) {
        let mut bytes = core::mem::take(self).into_bytes();
        bytes.zeroize();
        *self = Self::from_utf8(bytes).unwrap_or_default();
    }
}

#[cfg(feature = "alloc")]
impl<Z> Zeroize for alloc::boxed::Box<[Z]>
where
    [Z]: Zeroize,
{
    fn zeroize(&mut self) {
        (**self).zeroize();
    }
}

/// `T`, wiped on drop. As the `zeroize` crate's type of the same name, but
/// with no `PartialEq`, which would compare secrets in variable time.
///
/// A move of the `Zeroizing` itself is still a copy left behind in the
/// frame moved from; see [`scrub_stack`](crate::zeroize::scrub_stack).
///
/// ```
/// use glomar::zeroize::Zeroizing;
///
/// let mut key = Zeroizing::<[u8; 64]>::zeroed();
/// glomar::rand::fill(&mut key[..])?;
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
pub struct Zeroizing<T: Zeroize>(pub(crate) T);

impl<T: Zeroize> Zeroizing<T> {
    /// Wraps `value`. The place it was moved from is not wiped: build the
    /// value inside, as with [`Self::zeroed`], where that matters.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The zero value, to fill in place.
    #[must_use]
    pub const fn zeroed() -> Self
    where
        T: Zeroable,
    {
        Self(T::ZERO)
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> Zeroize for Zeroizing<T> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> From<T> for Zeroizing<T> {
    fn from(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize + Default> Default for Zeroizing<T> {
    fn default() -> Self {
        Self(T::default())
    }
}

impl<T: Zeroize + Clone> Clone for Zeroizing<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Zeroize> fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zeroizing(..)")
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize + AsRef<U>, U: ?Sized> AsRef<U> for Zeroizing<T> {
    fn as_ref(&self) -> &U {
        self.0.as_ref()
    }
}

impl<T: Zeroize + AsMut<U>, U: ?Sized> AsMut<U> for Zeroizing<T> {
    fn as_mut(&mut self) -> &mut U {
        self.0.as_mut()
    }
}
