//! APIs beyond `ring` and `aws-lc-rs`.
//!
//! The rest of the crate mirrors those two crates exactly, so it can replace
//! either. What has no counterpart there lives here instead, so the
//! compatible surface stays clean.

pub mod xof;
