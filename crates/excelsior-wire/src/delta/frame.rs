//! The account delta frame ([`FrameKind::AccountDelta`]): one account write, server to
//! client only, with the account's data whole (a full copy) or as a
//! [`patch`](super::patch) of the data the session's delta entry holds.
//!
//! The frame knows nothing of accounts. The plain data frame it stands for is a prefix
//! (every byte before the account's data) followed by the data, which ends it. The frame
//! carries the prefix as it is, then the tail: the data, or its patch. Expanded, it is
//! exactly that plain payload, at most [`MAX_SERVER_FRAME`] bytes. A delta entry is a
//! place in the session's table of [`MAX_ENTRIES`], named by the server: a full copy
//! fills or replaces it, a patch needs it, and a [delta release](super::release) frees
//! it. The payload is, little-endian:
//!
//! ```text
//!  0       1      2       4            8          12           16         20
//! ┌───────┬──────┬───────┬────────────┬──────────┬────────────┬──────────┬────────┬──────┐
//! │ flags │ 0    │ entry │ generation │ data_len │ prefix_len │ data_crc │ prefix │ tail │
//! │ (u8)  │ (u8) │ (u16) │ (u32)      │ (u32)    │ (u32)      │ (u32)    │        │      │
//! └───────┴──────┴───────┴────────────┴──────────┴────────────┴──────────┴────────┴──────┘
//! ```
//!
//! * `flags`: bit 0, the tail is a patch of the entry's data of generation
//!   [`previous_generation`]`(generation)`; clear, the tail is the data itself,
//!   `data_len` bytes. No other bit is set.
//! * `generation` is never 0; after `u32::MAX` comes 1 ([`next_generation`]).
//! * `data_len` is at most [`MAX_DELTA_DATA_LEN`], and the prefix and the data together
//!   at most [`MAX_SERVER_FRAME`].
//! * `data_crc` is the CRC-32 ([`data_crc`]) of the account's data, checked on both
//!   forms.
//!
//! The frame header's ZLE bit may wrap a full copy's whole payload, never a patch's:
//! decompress first, then parse.
//!
//! Every check that needs no session state is [`AccountDelta::parse`]'s. What an entry
//! holds is the client's.
//!
//! [`FrameKind::AccountDelta`]: crate::FrameKind::AccountDelta
//! [`previous_generation`]: super::entry::previous_generation
//! [`next_generation`]: super::entry::next_generation

use thiserror::Error;

use super::entry::MAX_ENTRIES;
use crate::MAX_SERVER_FRAME;

/// Bytes of an account delta frame's fixed fields, before its prefix.
pub const DELTA_FIXED_LEN: usize = 20;

/// The longest account data a delta entry holds: 10 MiB, Solana's limit on an account's
/// data.
pub const MAX_DELTA_DATA_LEN: usize = 10 << 20;

/// `flags` bit 0: the tail is a patch.
const PATCH: u8 = 1;

/// Where each field starts in the payload.
const RESERVED_AT: usize = 1;
const ENTRY_AT: usize = 2;
const GENERATION_AT: usize = 4;
const DATA_LEN_AT: usize = 8;
const PREFIX_LEN_AT: usize = 12;
const DATA_CRC_AT: usize = 16;

/// Returns the CRC-32 (`crc32fast`, the IEEE polynomial) of an account's data: an account
/// delta frame's `data_crc`.
pub fn data_crc(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// An account delta frame's fixed fields, as the server writes them.
///
/// # Examples
///
/// ```ignore
/// let fixed = AccountDeltaHeader { patch, entry, generation, data_len, prefix_len, data_crc }.write()?;
/// let (head, rest) = payload.split_at_mut(DELTA_FIXED_LEN);
/// head.copy_from_slice(&fixed);
/// let (prefix, tail) = rest.split_at_mut(prefix_len as usize);
/// plain.encode_prefix(prefix)?;
/// tail.copy_from_slice(patch_or_data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountDeltaHeader {
    /// Whether the tail is a patch; `false`: the data itself.
    pub patch: bool,
    /// The delta entry, below [`MAX_ENTRIES`].
    pub entry: u16,
    /// This write's generation, never 0.
    pub generation: u32,
    /// The account data's length, at most [`MAX_DELTA_DATA_LEN`].
    pub data_len: u32,
    /// The prefix's length.
    pub prefix_len: u32,
    /// [`data_crc`] of the account's data.
    pub data_crc: u32,
}

impl AccountDeltaHeader {
    /// Writes the fields: the payload's first [`DELTA_FIXED_LEN`] bytes, which the prefix
    /// and the tail follow.
    ///
    /// # Errors
    ///
    /// As [`AccountDelta::parse`] would refuse the frame: [`AccountDeltaError::EntryIndex`],
    /// [`AccountDeltaError::ZeroGeneration`], [`AccountDeltaError::DataTooLong`] or
    /// [`AccountDeltaError::PayloadTooLong`].
    pub fn write(&self) -> Result<[u8; DELTA_FIXED_LEN], AccountDeltaError> {
        check_fields(self.entry, self.generation, self.data_len)?;
        check_payload_len(self.prefix_len as usize, self.data_len)?;
        let mut out = [0; DELTA_FIXED_LEN];
        out[0] = if self.patch { PATCH } else { 0 };
        out[ENTRY_AT..GENERATION_AT].copy_from_slice(&self.entry.to_le_bytes());
        out[GENERATION_AT..DATA_LEN_AT].copy_from_slice(&self.generation.to_le_bytes());
        out[DATA_LEN_AT..PREFIX_LEN_AT].copy_from_slice(&self.data_len.to_le_bytes());
        out[PREFIX_LEN_AT..DATA_CRC_AT].copy_from_slice(&self.prefix_len.to_le_bytes());
        out[DATA_CRC_AT..].copy_from_slice(&self.data_crc.to_le_bytes());
        Ok(out)
    }
}

/// What follows the prefix: how the account's data is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaTail<'a> {
    /// A patch of the entry's data.
    Patch(&'a [u8]),
    /// The data itself, `data_len` bytes: a full copy.
    Data(&'a [u8]),
}

/// An account delta frame that can't be accepted: it ends the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountDeltaError {
    /// The payload is shorter than [`DELTA_FIXED_LEN`].
    #[error("account delta payload of {0} bytes, shorter than its fixed fields")]
    Truncated(usize),
    /// A bit of `flags` other than bit 0 is set; the value is the byte.
    #[error("account delta with unknown flags {0:#010b}")]
    UnknownFlags(u8),
    /// The reserved byte isn't 0; the value is the byte.
    #[error("account delta with reserved byte {0:#04x}")]
    Reserved(u8),
    /// An entry of [`MAX_ENTRIES`] or more.
    #[error("account delta for entry {0}, past the table's {MAX_ENTRIES}")]
    EntryIndex(u16),
    /// A generation of 0.
    #[error("account delta of generation 0")]
    ZeroGeneration,
    /// `data_len` is past [`MAX_DELTA_DATA_LEN`].
    #[error("account delta of {0} bytes of data, past {MAX_DELTA_DATA_LEN}")]
    DataTooLong(u32),
    /// `prefix_len` runs past the payload.
    #[error("account delta prefix of {prefix_len} bytes, past the {available} left")]
    PrefixPastPayload {
        /// The prefix's length.
        prefix_len: u32,
        /// The bytes after the fixed fields.
        available: usize,
    },
    /// The prefix and the data together are past [`MAX_SERVER_FRAME`]: the frame would
    /// expand past a plain frame's longest payload.
    #[error("account delta expanding to {payload_len} bytes, past {max}")]
    PayloadTooLong {
        /// The plain payload's length: `prefix_len` plus `data_len`.
        payload_len: usize,
        /// [`MAX_SERVER_FRAME`].
        max: usize,
    },
    /// A full copy's tail isn't `data_len` bytes.
    #[error("account delta carrying {tail_len} bytes of data whole, for {data_len}")]
    DataLen {
        /// The data's length.
        data_len: u32,
        /// The tail's length.
        tail_len: usize,
    },
}

/// An account delta frame's payload, checked as far as it can be without the session:
/// what a client expands, with the delta entry it holds, into a plain data payload.
///
/// # Examples
///
/// ```ignore
/// let delta = AccountDelta::parse(&payload)?;
/// let mut plain = vec![0; delta.payload_len()];
/// let (prefix, data) = plain.split_at_mut(delta.prefix().len());
/// prefix.copy_from_slice(delta.prefix());
/// match delta.tail() {
///     DeltaTail::Data(whole) => data.copy_from_slice(whole),
///     DeltaTail::Patch(patch) => Patch::new(patch).apply(held, data, None)?,
/// }
/// assert_eq!(data_crc(data), delta.data_crc());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountDelta<'a> {
    /// The delta entry, below [`MAX_ENTRIES`].
    entry: u16,
    /// This write's generation, never 0.
    generation: u32,
    /// The account data's length.
    data_len: usize,
    /// The account data's CRC-32.
    data_crc: u32,
    /// The plain payload's bytes before the data.
    prefix: &'a [u8],
    /// The data, whole or patched.
    tail: DeltaTail<'a>,
}

impl<'a> AccountDelta<'a> {
    /// Reads and checks a payload, the bytes after the frame's header (decompressed,
    /// if it came ZLE).
    ///
    /// # Errors
    ///
    /// Returns, in this order of checks:
    ///
    /// * [`AccountDeltaError::Truncated`] under [`DELTA_FIXED_LEN`] bytes;
    /// * [`AccountDeltaError::UnknownFlags`], then [`AccountDeltaError::Reserved`];
    /// * [`AccountDeltaError::EntryIndex`], [`AccountDeltaError::ZeroGeneration`],
    ///   [`AccountDeltaError::DataTooLong`];
    /// * [`AccountDeltaError::PrefixPastPayload`];
    /// * [`AccountDeltaError::PayloadTooLong`] for a prefix and data past
    ///   [`MAX_SERVER_FRAME`];
    /// * [`AccountDeltaError::DataLen`] for a full copy whose tail isn't `data_len` bytes.
    pub fn parse(payload: &'a [u8]) -> Result<Self, AccountDeltaError> {
        let Some((fixed, rest)) = payload.split_first_chunk::<DELTA_FIXED_LEN>() else {
            return Err(AccountDeltaError::Truncated(payload.len()));
        };
        let flags = fixed[0];
        if flags & !PATCH != 0 {
            return Err(AccountDeltaError::UnknownFlags(flags));
        }
        if fixed[RESERVED_AT] != 0 {
            return Err(AccountDeltaError::Reserved(fixed[RESERVED_AT]));
        }
        let entry = u16::from_le_bytes([fixed[ENTRY_AT], fixed[ENTRY_AT + 1]]);
        let generation = read_u32(fixed, GENERATION_AT);
        let data_len = read_u32(fixed, DATA_LEN_AT);
        check_fields(entry, generation, data_len)?;
        let prefix_len = read_u32(fixed, PREFIX_LEN_AT);
        let Some((prefix, tail)) = rest.split_at_checked(prefix_len as usize) else {
            return Err(AccountDeltaError::PrefixPastPayload {
                prefix_len,
                available: rest.len(),
            });
        };
        check_payload_len(prefix.len(), data_len)?;
        let tail = if flags & PATCH != 0 {
            DeltaTail::Patch(tail)
        } else if tail.len() == data_len as usize {
            DeltaTail::Data(tail)
        } else {
            return Err(AccountDeltaError::DataLen {
                data_len,
                tail_len: tail.len(),
            });
        };
        Ok(Self {
            entry,
            generation,
            data_len: data_len as usize,
            data_crc: read_u32(fixed, DATA_CRC_AT),
            prefix,
            tail,
        })
    }

    /// Returns the delta entry, below [`MAX_ENTRIES`].
    pub fn entry(&self) -> u16 {
        self.entry
    }

    /// Returns this write's generation, never 0.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Returns the account data's length, at most [`MAX_DELTA_DATA_LEN`].
    pub fn data_len(&self) -> usize {
        self.data_len
    }

    /// Returns the account data's CRC-32 ([`data_crc`]).
    pub fn data_crc(&self) -> u32 {
        self.data_crc
    }

    /// Returns the plain payload's bytes before the data.
    pub fn prefix(&self) -> &'a [u8] {
        self.prefix
    }

    /// Returns the data, whole or patched.
    pub fn tail(&self) -> DeltaTail<'a> {
        self.tail
    }

    /// Returns the length of the plain payload the frame expands to: the prefix, then the
    /// data; at most [`MAX_SERVER_FRAME`].
    pub fn payload_len(&self) -> usize {
        self.prefix.len() + self.data_len
    }
}

/// Checks the fields both the writer and the parser check.
///
/// # Errors
///
/// [`AccountDeltaError::EntryIndex`], [`AccountDeltaError::ZeroGeneration`], then
/// [`AccountDeltaError::DataTooLong`].
fn check_fields(entry: u16, generation: u32, data_len: u32) -> Result<(), AccountDeltaError> {
    if usize::from(entry) >= MAX_ENTRIES {
        return Err(AccountDeltaError::EntryIndex(entry));
    }
    if generation == 0 {
        return Err(AccountDeltaError::ZeroGeneration);
    }
    if data_len as usize > MAX_DELTA_DATA_LEN {
        return Err(AccountDeltaError::DataTooLong(data_len));
    }
    Ok(())
}

/// Checks that the prefix and the data, the plain payload the frame expands to, fit in
/// [`MAX_SERVER_FRAME`].
///
/// # Errors
///
/// [`AccountDeltaError::PayloadTooLong`] past it.
fn check_payload_len(prefix_len: usize, data_len: u32) -> Result<(), AccountDeltaError> {
    let payload_len = prefix_len + data_len as usize;
    if payload_len > MAX_SERVER_FRAME {
        return Err(AccountDeltaError::PayloadTooLong {
            payload_len,
            max: MAX_SERVER_FRAME,
        });
    }
    Ok(())
}

/// Reads the little-endian `u32` at `at` of the fixed fields.
fn read_u32(fixed: &[u8; DELTA_FIXED_LEN], at: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&fixed[at..at + 4]);
    u32::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests;
