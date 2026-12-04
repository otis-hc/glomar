//! Wiping secrets: in place, on drop, and from the dead stack and registers
//! a computation leaves. Not in `ring` or `aws-lc-rs`.
//!
//! [`Zeroize`] and [`Zeroizing`] replace the `zeroize` crate's. What differs:
//!
//! - **A slice is one `memset`.** On targets with stable inline asm (x86,
//!   x86-64, `AArch64`, Arm, RISC-V, `LoongArch`, s390x) the `memset` is
//!   followed by an empty `asm!` that may read the buffer, so the stores are
//!   not dead; `zeroize` writes one volatile element at a time. Elsewhere
//!   both are volatile writes, which Rust guarantees are not removed.
//! - **No variable-time `PartialEq` on [`Zeroizing`],** and its `Debug`
//!   prints nothing of the value.
//! - **`Option` is zeroed whole,** a `None`'s stale payload too, and `Vec`
//!   and `String` their whole capacity.
//! - **Copies in the dead stack and in registers,** which no `Drop` reaches,
//!   are wiped by [`scrub_stack`]. `zeroize`'s `zeroize_stack` needs the
//!   secret code kept out of line by hand, and leaves the registers and the
//!   room a signal frame takes.
//!
//! There is no derive: implement [`Zeroize`] by wiping each field, or
//! [`Zeroable`] for a plain `Copy` type.
//!
//! # Example
//!
//! ```
//! use glomar::zeroize::{Zeroize, Zeroizing};
//!
//! let mut password = Zeroizing::new(String::from("hunter2"));
//! password.push_str("!");
//! // Wiped here, capacity and all.
//! drop(password);
//!
//! let mut seed = [7u8; 32];
//! seed.zeroize();
//! assert_eq!(seed, [0; 32]);
//! ```
//!
//! # What a move leaves
//!
//! A Rust move is a `memcpy`, and nothing wipes the place moved from: a
//! secret returned by value, moved into a `Zeroizing` or onto the heap with
//! `Box::new` leaves a copy in a dead frame, and the code that made it
//! leaves more in registers. Run that code in [`scrub_stack`] (or
//! [`with_scrubbed_stack`](crate::with_scrubbed_stack), which is sized for
//! any glomar call), and store the result before it returns:
//!
//! ```
//! use glomar::zeroize::{Zeroizing, scrub_stack};
//!
//! let key = scrub_stack::<{ 16 << 10 }, _>(|| {
//!     let mut key = Box::new(Zeroizing::<[u8; 32]>::zeroed());
//!     glomar::rand::fill(&mut key[..]).map(|()| key)
//! })?;
//! # Ok::<(), glomar::error::Unspecified>(())
//! ```

pub use crate::platform::zeroize::{Zeroable, Zeroize, Zeroizing};

/// Runs `f`, then zeroes `DEPTH` bytes of stack below this call and the
/// registers `f` may have left secrets in.
///
/// Every glomar call that handles a secret already does this for its own
/// frames; this is for yours. `DEPTH` must cover `f`'s deepest frame: what
/// lies below it is left. It is a whole number of KiB, checked at compile
/// time, and the thread needs that much stack free, plus a signal frame.
///
/// On x86, x86-64 and `AArch64` the wipe is inline assembly: it clears from
/// the stack pointer this call had, down `DEPTH` bytes and room for a signal
/// frame, whatever the compiler placed there, stepping down a page at a time
/// as a stack probe does. It then zeroes the vector and mask registers and
/// the caller-saved general-purpose ones. Elsewhere it is a zeroed local of
/// `DEPTH` bytes below this call's frame, and registers are not cleared.
///
/// A panic in `f` wipes too, as it unwinds. `f`'s result is returned in place,
/// not copied; what `f` captured, and what it put on the heap or in another
/// thread, is not wiped. Debug builds keep copies a wipe of this depth may
/// not reach.
///
/// # Example
///
/// ```
/// use glomar::zeroize::scrub_stack;
///
/// let tag = scrub_stack::<{ 8 << 10 }, _>(|| {
///     let key = glomar::hmac::Key::new(glomar::hmac::HMAC_SHA256, b"secret key");
///     glomar::hmac::sign(&key, b"message")
/// });
/// # let _ = tag;
/// ```
pub fn scrub_stack<const DEPTH: usize, R>(f: impl FnOnce() -> R) -> R {
    crate::platform::stack::scrubbed::<DEPTH, R>(f)
}
