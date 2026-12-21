//! A session's key table on the client's side, without IO (`PROTOCOL.md`, "The key
//! table frame"): the keys a KEYS frame's table references name, set by key table frames.
//!
//! [`KeyTable`] holds [`MAX_KEY_TABLE_ENTRIES`] keys in storage its caller gives, and
//! which entries are set. [`KeyTable::apply`] sets the entries a frame names; the table
//! is the [`KeyLookup`] a KEYS frame expands with. It reads no message and holds no rule
//! of the server's: a frame names entries, and the table sets them.

use excelsior_wire::{
    key_table::{KeyTableFrame, MAX_KEY_TABLE_ENTRIES},
    keys::{KEY_LEN, KeyLookup, TableMiss},
};
use thiserror::Error;

/// Bytes of one session's keys: 128 KiB.
pub const KEY_TABLE_BYTES: usize = MAX_KEY_TABLE_ENTRIES * KEY_LEN;

/// Words of the bitmap of set entries.
const SET_WORDS: usize = MAX_KEY_TABLE_ENTRIES / 64;

/// A key table frame the session can't apply: it ends the session. The server never sends
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyTableApplyError {
    /// The frame's version isn't the one after the last frame applied.
    #[error("key table version {got}, the session expected {expected}")]
    VersionGap {
        /// The last version applied, plus one.
        expected: u32,
        /// The frame's version.
        got: u32,
    },
}

/// One session's key table: [`MAX_KEY_TABLE_ENTRIES`] keys in storage `S`, and which are
/// set. Empty, with no version, until its first frame.
///
/// The first frame a session receives may carry any version (it is the table's state
/// when the session joined); each later one must carry the last plus one.
///
/// # Examples
///
/// ```ignore
/// let mut table = KeyTable::new(vec![[0u8; 32]; MAX_KEY_TABLE_ENTRIES]);
/// table.apply(&KeyTableFrame::parse(payload)?)?;
/// KeysPayload::parse(keys_frame)?.expand_into(&mut message, &table)?;
/// ```
#[derive(Debug)]
pub struct KeyTable<S> {
    /// The keys, by entry: read only where `set` says so.
    keys: S,
    /// The entries set, one bit each.
    set: [u64; SET_WORDS],
    /// The last version applied; `None` before the first frame.
    version: Option<u32>,
}

impl<S: AsRef<[[u8; KEY_LEN]]> + AsMut<[[u8; KEY_LEN]]>> KeyTable<S> {
    /// An empty table over `keys`, whatever they hold.
    ///
    /// # Panics
    ///
    /// If `keys` isn't [`MAX_KEY_TABLE_ENTRIES`] long.
    pub fn new(keys: S) -> Self {
        assert_eq!(
            keys.as_ref().len(),
            MAX_KEY_TABLE_ENTRIES,
            "a key table holds every entry"
        );
        Self {
            keys,
            set: [0; SET_WORDS],
            version: None,
        }
    }

    /// Sets each entry `frame` names to its key, the others kept, and takes its version.
    ///
    /// # Errors
    ///
    /// [`KeyTableApplyError::VersionGap`] if a frame was applied before and this one's
    /// version isn't the next; nothing is set.
    pub fn apply(&mut self, frame: &KeyTableFrame<'_>) -> Result<(), KeyTableApplyError> {
        if let Some(last) = self.version {
            let expected = last.wrapping_add(1);
            if frame.version() != expected {
                return Err(KeyTableApplyError::VersionGap {
                    expected,
                    got: frame.version(),
                });
            }
        }
        let keys = self.keys.as_mut();
        for (key_table_index, key) in frame.entries() {
            let at = usize::from(key_table_index);
            // Below `MAX_KEY_TABLE_ENTRIES`: the frame was parsed.
            keys[at] = *key;
            // Entry `at` is bit `at % 64` of word `at / 64`.
            self.set[at / 64] |= 1 << (at % 64);
        }
        self.version = Some(frame.version());
        Ok(())
    }

    /// The last version applied; `None` before the first frame.
    pub fn version(&self) -> Option<u32> {
        self.version
    }

    /// The entries set.
    pub fn len(&self) -> usize {
        self.set.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.set.iter().all(|&word| word == 0)
    }
}

impl<S: AsRef<[[u8; KEY_LEN]]>> KeyLookup for KeyTable<S> {
    /// The key of entry `key_table_index`.
    ///
    /// # Errors
    ///
    /// [`TableMiss::NoTable`] before the first frame, [`TableMiss::PastTable`] past
    /// [`MAX_KEY_TABLE_ENTRIES`], [`TableMiss::Unset`] for an entry no frame set.
    fn key(&self, key_table_index: u32) -> Result<&[u8; KEY_LEN], TableMiss> {
        if self.version.is_none() {
            return Err(TableMiss::NoTable);
        }
        let at = key_table_index as usize;
        if at >= MAX_KEY_TABLE_ENTRIES {
            return Err(TableMiss::PastTable);
        }
        if self.set[at / 64] & (1 << (at % 64)) == 0 {
            return Err(TableMiss::Unset);
        }
        Ok(&self.keys.as_ref()[at])
    }
}

#[cfg(test)]
mod tests;
