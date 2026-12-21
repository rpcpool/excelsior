//! The delta release frame ([`FrameKind::DeltaRelease`]): delta entries a session frees,
//! server to client only.
//!
//! Its payload is fixed binary, little-endian; the header's ZLE and KEYS bits are refused
//! on it:
//!
//! ```text
//!  0             2
//! ┌─────────────┬───────────────────────────────┐
//! │ entry_count │ entry_count × entry (u16)     │
//! │ (u16)       │                               │
//! └─────────────┴───────────────────────────────┘
//! ```
//!
//! Each entry is below [`MAX_ENTRIES`] and named once. A client frees what it holds for
//! each entry, and skips an entry that holds nothing. A release of no entry is valid and
//! frees nothing. A payload is at most [`MAX_DELTA_RELEASE_PAYLOAD`] bytes.
//!
//! [`FrameKind::DeltaRelease`]: crate::FrameKind::DeltaRelease

use std::slice::Iter;

use thiserror::Error;

use super::entry::MAX_ENTRIES;

/// Bytes of `entry_count`, at the payload's start.
const COUNT_LEN: usize = 2;

/// The longest delta release payload: every entry of the table, 8,194 bytes.
pub const MAX_DELTA_RELEASE_PAYLOAD: usize = delta_release_len(MAX_ENTRIES);

/// Words of a bitmap of every entry of the table.
const ENTRY_WORDS: usize = MAX_ENTRIES / 64;

/// Returns the payload length of a delta release frame of `entry_count` entries.
pub const fn delta_release_len(entry_count: usize) -> usize {
    COUNT_LEN + entry_count * 2
}

/// A delta release payload that can't be written or accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeltaReleaseError {
    /// The payload is shorter than its count.
    #[error("delta release payload of {0} bytes has no count")]
    Truncated(usize),
    /// More entries than the table holds.
    #[error("delta release of {count} entries, past {MAX_ENTRIES}")]
    TooMany {
        /// The frame's `entry_count`.
        count: usize,
    },
    /// The payload's length isn't what its count says.
    #[error("delta release payload of {got} bytes, its count says {expected}")]
    LengthMismatch {
        /// The length the count gives.
        expected: usize,
        /// The payload's length.
        got: usize,
    },
    /// An entry of [`MAX_ENTRIES`] or more.
    #[error("delta release of entry {0}, past the table's {MAX_ENTRIES}")]
    EntryIndex(u16),
    /// An entry named twice in one frame.
    #[error("delta release naming entry {0} twice")]
    RepeatedEntry(u16),
    /// The buffer given to [`DeltaRelease::write`] is too short; only the writer returns
    /// it.
    #[error("delta release buffer of {got} bytes, {needed} needed")]
    BufferTooShort {
        /// The payload's length.
        needed: usize,
        /// The buffer's length.
        got: usize,
    },
}

/// A delta release payload, checked: the entries a client frees.
///
/// # Examples
///
/// ```ignore
/// let len = DeltaRelease::write(victims.iter().copied(), &mut buf)?;
///
/// let release = DeltaRelease::parse(&buf[..len])?;
/// for entry in release.entries() {
///     entries.free(entry); // skipped if it holds nothing
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaRelease<'a> {
    /// The entries, each a little-endian `u16`.
    entries: &'a [[u8; 2]],
}

impl<'a> DeltaRelease<'a> {
    /// Writes the payload releasing each of `entries` into `out`, and returns its length:
    /// [`delta_release_len`] of their count.
    ///
    /// # Errors
    ///
    /// Nothing written: [`DeltaReleaseError::TooMany`], [`DeltaReleaseError::EntryIndex`]
    /// or [`DeltaReleaseError::RepeatedEntry`], as [`DeltaRelease::parse`] would refuse
    /// the payload; [`DeltaReleaseError::BufferTooShort`] if `out` is short.
    pub fn write(
        entries: impl ExactSizeIterator<Item = u16> + Clone,
        out: &mut [u8],
    ) -> Result<usize, DeltaReleaseError> {
        let count = entries.len();
        check_count(count)?;
        check_entries(entries.clone())?;
        let len = delta_release_len(count);
        let Some(payload) = out.get_mut(..len) else {
            return Err(DeltaReleaseError::BufferTooShort {
                needed: len,
                got: out.len(),
            });
        };
        let (head, rest) = payload.split_at_mut(COUNT_LEN);
        // A cast that loses nothing: at most `MAX_ENTRIES`, checked above.
        head.copy_from_slice(&(count as u16).to_le_bytes());
        for (entry_bytes, entry) in rest.as_chunks_mut::<2>().0.iter_mut().zip(entries) {
            *entry_bytes = entry.to_le_bytes();
        }
        Ok(len)
    }

    /// Reads and checks a payload, the bytes after the frame's header.
    ///
    /// # Errors
    ///
    /// In this order of checks: [`DeltaReleaseError::Truncated`] without a whole count;
    /// [`DeltaReleaseError::TooMany`] for a count past [`MAX_ENTRIES`];
    /// [`DeltaReleaseError::LengthMismatch`] if the payload isn't what its count says;
    /// [`DeltaReleaseError::EntryIndex`], then [`DeltaReleaseError::RepeatedEntry`], for
    /// the first entry that is.
    pub fn parse(payload: &'a [u8]) -> Result<Self, DeltaReleaseError> {
        let Some((head, rest)) = payload.split_first_chunk::<COUNT_LEN>() else {
            return Err(DeltaReleaseError::Truncated(payload.len()));
        };
        let count = usize::from(u16::from_le_bytes(*head));
        check_count(count)?;
        let expected = delta_release_len(count);
        if payload.len() != expected {
            return Err(DeltaReleaseError::LengthMismatch {
                expected,
                got: payload.len(),
            });
        }
        // Whole entries: the length was checked against the count above.
        let (entries, _) = rest.as_chunks::<2>();
        let release = Self { entries };
        check_entries(release.entries())?;
        Ok(release)
    }

    /// Returns the entries to free, each below [`MAX_ENTRIES`] and named once, in the
    /// frame's order.
    pub fn entries(&self) -> ReleasedEntries<'a> {
        ReleasedEntries {
            entries: self.entries.iter(),
        }
    }

    /// Returns how many entries the release names; 0 for a release that frees nothing.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the release names no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The entries of a [`DeltaRelease`], in the frame's order.
#[derive(Debug, Clone)]
pub struct ReleasedEntries<'a> {
    /// The entries not returned yet, each a little-endian `u16`.
    entries: Iter<'a, [u8; 2]>,
}

impl Iterator for ReleasedEntries<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        self.entries.next().map(|bytes| u16::from_le_bytes(*bytes))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

impl ExactSizeIterator for ReleasedEntries<'_> {}

/// Checks a count is within the table.
fn check_count(count: usize) -> Result<(), DeltaReleaseError> {
    if count > MAX_ENTRIES {
        return Err(DeltaReleaseError::TooMany { count });
    }
    Ok(())
}

/// Checks each entry is within the table and named once: a bitmap of 512 bytes, on the
/// stack.
fn check_entries(entries: impl Iterator<Item = u16>) -> Result<(), DeltaReleaseError> {
    let mut seen = [0u64; ENTRY_WORDS];
    for entry in entries {
        let at = usize::from(entry);
        if at >= MAX_ENTRIES {
            return Err(DeltaReleaseError::EntryIndex(entry));
        }
        // Entry `at` is bit `at % 64` of word `at / 64`.
        let (word, bit) = (at / 64, 1u64 << (at % 64));
        if seen[word] & bit != 0 {
            return Err(DeltaReleaseError::RepeatedEntry(entry));
        }
        seen[word] |= bit;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
