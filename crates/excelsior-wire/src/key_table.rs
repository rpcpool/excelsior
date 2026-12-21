//! The key table frame ([`FrameKind::KeyTable`]): entries of a session's key table, server
//! to client only. A KEYS frame's table reference ([`keys`](crate::keys)) names an entry
//! by its `key_table_index`.
//!
//! Its payload is fixed binary, not a message of the codec; the header's ZLE and KEYS bits
//! are refused on it:
//!
//! ```text
//!  0           4             6
//! ┌───────────┬─────────────┬──────────────────────────────────────────────┐
//! │ version   │ entry_count │ entry_count × key_table_index (u16 LE),      │
//! │ (u32 LE)  │ (u16 LE)    │               key [32]                       │
//! └───────────┴─────────────┴──────────────────────────────────────────────┘
//! ```
//!
//! A client sets each entry named to its key, and keeps every other entry. A table has at
//! most [`MAX_KEY_TABLE_ENTRIES`] entries, so a payload is at most
//! [`MAX_KEY_TABLE_PAYLOAD`] bytes. The version rules (the first frame of a session may
//! have any version, each later one the last plus one) are the session's, not the
//! frame's.
//!
//! [`FrameKind::KeyTable`]: crate::FrameKind::KeyTable

use thiserror::Error;

use crate::keys::KEY_LEN;

/// The most entries a key table holds: a session's table is 128 KiB of keys.
pub const MAX_KEY_TABLE_ENTRIES: usize = 4096;

/// Bytes of `version` and `entry_count`, at the payload's start.
const HEADER_LEN: usize = 6;

/// Bytes of one entry: its `u16` `key_table_index`, then its key.
const ENTRY_LEN: usize = 2 + KEY_LEN;

/// The longest key table payload: every entry of a full table, 139,270 bytes.
pub const MAX_KEY_TABLE_PAYLOAD: usize = key_table_len(MAX_KEY_TABLE_ENTRIES);

/// Words of a bitmap of every entry of a table.
const ENTRY_WORDS: usize = MAX_KEY_TABLE_ENTRIES / 64;

/// Returns the payload length of a key table frame of `entry_count` entries.
pub const fn key_table_len(entry_count: usize) -> usize {
    HEADER_LEN + entry_count * ENTRY_LEN
}

/// A key table payload that can't be written or accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyTableError {
    /// The payload is shorter than its version and count.
    #[error("key table payload of {0} bytes has no version and count")]
    Truncated(usize),
    /// More entries than a table holds.
    #[error("key table frame of {count} entries, past {max}")]
    TooMany {
        /// The frame's `entry_count`.
        count: usize,
        /// [`MAX_KEY_TABLE_ENTRIES`].
        max: usize,
    },
    /// The payload's length isn't what its count says.
    #[error("key table payload of {got} bytes, its count says {expected}")]
    LengthMismatch {
        /// The length the count gives.
        expected: usize,
        /// The payload's length.
        got: usize,
    },
    /// An entry's `key_table_index` is past the table.
    #[error("key table entry {0}, past the table's {MAX_KEY_TABLE_ENTRIES}")]
    IndexPastTable(u16),
    /// An entry named twice in one frame.
    #[error("key table entry {0} named twice in one frame")]
    RepeatedIndex(u16),
    /// The buffer given to [`KeyTableFrame::write`] is too short; only the writer returns
    /// it.
    #[error("key table buffer of {got} bytes, {needed} needed")]
    BufferTooShort {
        /// The payload's length.
        needed: usize,
        /// The buffer's length.
        got: usize,
    },
}

/// A key table payload, checked: what a client applies to its session's table.
///
/// # Examples
///
/// ```ignore
/// let len = KeyTableFrame::write(version, changes.iter().map(|(key_table_index, key)| (*key_table_index, key)), &mut buf)?;
///
/// let frame = KeyTableFrame::parse(&buf[..len])?;
/// for (key_table_index, key) in frame.entries() {
///     table[usize::from(key_table_index)] = Some(*key);
/// }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct KeyTableFrame<'a> {
    version: u32,
    /// The entries, each a `key_table_index` and a key.
    entries: &'a [[u8; ENTRY_LEN]],
}

impl<'a> KeyTableFrame<'a> {
    /// Writes the payload of `version` setting each of `entries` (a `key_table_index` and its key)
    /// into `out`, and returns its length.
    ///
    /// # Errors
    ///
    /// Nothing written: [`KeyTableError::TooMany`], [`KeyTableError::IndexPastTable`] or
    /// [`KeyTableError::RepeatedIndex`], as [`KeyTableFrame::parse`] would refuse the
    /// payload; [`KeyTableError::BufferTooShort`] if `out` is short.
    pub fn write<'k>(
        version: u32,
        entries: impl ExactSizeIterator<Item = (u16, &'k [u8; KEY_LEN])> + Clone,
        out: &mut [u8],
    ) -> Result<usize, KeyTableError> {
        let count = entries.len();
        check_count(count)?;
        check_entries(entries.clone().map(|(key_table_index, _)| key_table_index))?;
        let len = key_table_len(count);
        let Some(payload) = out.get_mut(..len) else {
            return Err(KeyTableError::BufferTooShort {
                needed: len,
                got: out.len(),
            });
        };
        let (header, rest) = payload.split_at_mut(HEADER_LEN);
        header[..4].copy_from_slice(&version.to_le_bytes());
        // A cast that loses nothing: at most `MAX_KEY_TABLE_ENTRIES`, checked above.
        header[4..].copy_from_slice(&(count as u16).to_le_bytes());
        for (entry, (key_table_index, key)) in
            rest.as_chunks_mut::<ENTRY_LEN>().0.iter_mut().zip(entries)
        {
            entry[..2].copy_from_slice(&key_table_index.to_le_bytes());
            entry[2..].copy_from_slice(key);
        }
        Ok(len)
    }

    /// Reads and checks a payload, the bytes after the frame's header.
    ///
    /// # Errors
    ///
    /// In this order of checks: [`KeyTableError::Truncated`] without a whole version and
    /// count; [`KeyTableError::TooMany`] for a count past [`MAX_KEY_TABLE_ENTRIES`];
    /// [`KeyTableError::LengthMismatch`] if the payload isn't what its count says;
    /// [`KeyTableError::IndexPastTable`], then [`KeyTableError::RepeatedIndex`], for the
    /// first entry that is.
    pub fn parse(payload: &'a [u8]) -> Result<Self, KeyTableError> {
        let Some((header, rest)) = payload.split_first_chunk::<HEADER_LEN>() else {
            return Err(KeyTableError::Truncated(payload.len()));
        };
        let version = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let count = usize::from(u16::from_le_bytes([header[4], header[5]]));
        check_count(count)?;
        let expected = key_table_len(count);
        if payload.len() != expected {
            return Err(KeyTableError::LengthMismatch {
                expected,
                got: payload.len(),
            });
        }
        // Whole entries: the length was checked against the count above.
        let (entries, _) = rest.as_chunks::<ENTRY_LEN>();
        let frame = Self { version, entries };
        check_entries(frame.entries().map(|(key_table_index, _)| key_table_index))?;
        Ok(frame)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the entries the frame sets, each a `key_table_index` below [`MAX_KEY_TABLE_ENTRIES`]
    /// and its key, in the frame's order.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (u16, &'a [u8; KEY_LEN])> + use<'a> {
        self.entries.iter().map(|entry| {
            let (key_table_index, key) = entry
                .split_first_chunk::<2>()
                .expect("an entry holds its key_table_index");
            let key: &[u8; KEY_LEN] = key.try_into().expect("an entry holds its key");
            (u16::from_le_bytes(*key_table_index), key)
        })
    }
}

/// Checks a count is within a table.
fn check_count(count: usize) -> Result<(), KeyTableError> {
    if count > MAX_KEY_TABLE_ENTRIES {
        return Err(KeyTableError::TooMany {
            count,
            max: MAX_KEY_TABLE_ENTRIES,
        });
    }
    Ok(())
}

/// Checks each entry's `key_table_index` is within the table and named once: a bitmap of
/// 512 bytes, on the stack.
fn check_entries(key_table_indexes: impl Iterator<Item = u16>) -> Result<(), KeyTableError> {
    let mut seen = [0u64; ENTRY_WORDS];
    for key_table_index in key_table_indexes {
        let at = usize::from(key_table_index);
        if at >= MAX_KEY_TABLE_ENTRIES {
            return Err(KeyTableError::IndexPastTable(key_table_index));
        }
        // Entry `at` is bit `at % 64` of word `at / 64`.
        let (word, bit) = (at / 64, 1u64 << (at % 64));
        if seen[word] & bit != 0 {
            return Err(KeyTableError::RepeatedIndex(key_table_index));
        }
        seen[word] |= bit;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
