//! Times and durations: seconds as 32-bit integers (RFC 9580 §3.5).

use std::fmt;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::errors::Result;
use crate::ser::Serialize;
use crate::util::write_be_u32;

/// Seconds since 1970-01-01 00:00:00 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp(u32);

/// Why a [`SystemTime`] is no [`Timestamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampError {
    /// Before 1970.
    TooFarBack,
    /// After 2106.
    TooFarIntoTheFuture,
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooFarBack => "time was before 1970-01-01 00:00:00",
            Self::TooFarIntoTheFuture => "time is more than u32::MAX seconds into the future",
        })
    }
}

impl std::error::Error for TimestampError {}

impl TryFrom<SystemTime> for Timestamp {
    type Error = TimestampError;

    fn try_from(time: SystemTime) -> Result<Self, TimestampError> {
        let secs = time
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TimestampError::TooFarBack)?
            .as_secs();
        u32::try_from(secs)
            .map(Self)
            .map_err(|_| TimestampError::TooFarIntoTheFuture)
    }
}

impl From<Timestamp> for SystemTime {
    fn from(t: Timestamp) -> Self {
        // `u32` seconds always fit.
        UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(t.0.into()))
            .unwrap_or(UNIX_EPOCH)
    }
}

impl Timestamp {
    pub(crate) fn valid_at(self, lifetime: Option<Duration>, at: Self) -> bool {
        self <= at
            && lifetime.is_none_or(|d| {
                d.as_secs() == 0 || at.as_secs().saturating_sub(self.as_secs()) < d.as_secs()
            })
    }

    /// The current time, or the latest representable time after 2106.
    #[must_use]
    pub fn now() -> Self {
        match Self::try_from(SystemTime::now()) {
            Ok(t) => t,
            Err(TimestampError::TooFarBack) => Self(0),
            Err(TimestampError::TooFarIntoTheFuture) => Self(u32::MAX),
        }
    }

    /// Seconds since the epoch.
    #[must_use]
    pub const fn as_secs(self) -> u32 {
        self.0
    }

    /// The timestamp `secs` seconds after the epoch.
    #[must_use]
    pub const fn from_secs(secs: u32) -> Self {
        Self(secs)
    }
}

impl Serialize for Timestamp {
    fn to_writer<W: Write>(&self, writer: &mut W) -> Result<()> {
        write_be_u32(writer, self.0)
    }

    fn write_len(&self) -> usize {
        4
    }
}

/// A span of whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Hash, Default)]
pub struct Duration(u32);

/// Why a [`std::time::Duration`] is no [`Duration`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationError {
    /// Longer than `u32::MAX` seconds.
    TooFarIntoTheFuture,
}

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("duration is longer than u32::MAX seconds")
    }
}

impl std::error::Error for DurationError {}

impl TryFrom<std::time::Duration> for Duration {
    type Error = DurationError;

    fn try_from(d: std::time::Duration) -> Result<Self, DurationError> {
        u32::try_from(d.as_secs())
            .map(Self)
            .map_err(|_| DurationError::TooFarIntoTheFuture)
    }
}

impl From<Duration> for std::time::Duration {
    fn from(d: Duration) -> Self {
        Self::from_secs(d.0.into())
    }
}

impl Duration {
    /// The seconds.
    #[must_use]
    pub const fn as_secs(self) -> u32 {
        self.0
    }

    /// A span of `secs` seconds.
    #[must_use]
    pub const fn from_secs(secs: u32) -> Self {
        Self(secs)
    }
}

impl Serialize for Duration {
    fn to_writer<W: Write>(&self, writer: &mut W) -> Result<()> {
        write_be_u32(writer, self.0)
    }

    fn write_len(&self) -> usize {
        4
    }
}
