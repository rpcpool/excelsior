//! The account entry frame ([`FrameKind::AccountEntry`]): one account write, server to
//! client only, as the whole plain payload or as a [`patch`](super::patch) of the last
//! payload the session was sent for the same entry.
//!
//! The frame knows nothing of accounts. An entry is a place in the session's table of
//! [`MAX_ENTRIES`] payloads, named by the server and never announced: a full copy fills
//! or replaces an entry, a patch needs one. The payload is, little-endian:
//!
//! ```text
//!  0       1      2        4            8             12            16
//! ┌───────┬──────┬────────┬────────────┬─────────────┬─────────────┬──────┐
//! │ flags │ 0    │ entry  │ generation │ payload_len │ payload_crc │ body │
//! │ (u8)  │ (u8) │ (u16)  │ (u32)      │ (u32)       │ (u32)       │      │
//! └───────┴──────┴────────┴────────────┴─────────────┴─────────────┴──────┘
//! ```
//!
//! * `flags`: bit 0, the body is a patch of the entry's payload of generation
//!   [`previous_generation`]`(generation)`; clear, the body is the payload itself,
//!   `payload_len` bytes. No other bit is set.
//! * `payload_len` is at most [`MAX_ENTRY_PAYLOAD`].
//! * `generation` is never 0; after `u32::MAX` comes 1 ([`next_generation`]).
//! * `payload_crc` is the CRC-32 ([`payload_crc`]) of the plain payload, checked on both
//!   forms.
//!
//! Every check that needs no session state is [`AccountEntry::parse`]'s. What an entry
//! holds is the client's.
//!
//! [`FrameKind::AccountEntry`]: crate::FrameKind::AccountEntry

use thiserror::Error;

/// Entries in a session's table: an entry index is below it.
pub const MAX_ENTRIES: usize = 4096;

/// The longest plain payload an entry holds: 16 KiB, four times a vote account's. A
/// session's entries hold at most `MAX_ENTRIES × MAX_ENTRY_PAYLOAD` bytes, 64 MiB.
pub const MAX_ENTRY_PAYLOAD: usize = 16 << 10;

/// Bytes of an account entry frame before its body.
pub const ENTRY_FRAME_HEADER_LEN: usize = 16;

/// `flags` bit 0: the body is a patch.
const PATCH: u8 = 1;

/// Where each field starts in the payload.
const RESERVED_AT: usize = 1;
const ENTRY_AT: usize = 2;
const GENERATION_AT: usize = 4;
const PAYLOAD_LEN_AT: usize = 8;
const PAYLOAD_CRC_AT: usize = 12;

/// Returns the generation after `generation`: one more, and 1 after `u32::MAX`, since 0 is
/// never a generation.
pub const fn next_generation(generation: u32) -> u32 {
    if generation == u32::MAX {
        1
    } else {
        generation + 1
    }
}

/// Returns the generation a patch of `generation` applies to: one less, and `u32::MAX`
/// before 1.
pub const fn previous_generation(generation: u32) -> u32 {
    if generation <= 1 {
        u32::MAX
    } else {
        generation - 1
    }
}

/// Returns the CRC-32 (`crc32fast`, the IEEE polynomial) of a plain payload: an account
/// entry frame's `payload_crc`.
pub fn payload_crc(payload: &[u8]) -> u32 {
    crc32fast::hash(payload)
}

/// How an account entry frame's body carries the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryBody<'a> {
    /// The payload itself, `payload_len` bytes.
    Full(&'a [u8]),
    /// A patch of the entry's payload of the previous generation.
    Patch(&'a [u8]),
}

/// An account entry frame's fixed fields, as the server writes them.
///
/// # Examples
///
/// ```ignore
/// let header = AccountEntryHeader { patch: false, entry, generation, payload_len, payload_crc }.write()?;
/// let (fixed, body) = buf.split_at_mut(ENTRY_FRAME_HEADER_LEN);
/// fixed.copy_from_slice(&header);
/// body.copy_from_slice(payload);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountEntryHeader {
    /// Whether the body is a patch; `false`: the payload itself.
    pub patch: bool,
    /// The entry, below [`MAX_ENTRIES`].
    pub entry: u16,
    /// This write's generation, never 0.
    pub generation: u32,
    /// The plain payload's length, at most [`MAX_ENTRY_PAYLOAD`].
    pub payload_len: u32,
    /// [`payload_crc`] of the plain payload.
    pub payload_crc: u32,
}

impl AccountEntryHeader {
    /// Writes the fields: the payload's first [`ENTRY_FRAME_HEADER_LEN`] bytes, which the
    /// body follows.
    ///
    /// # Errors
    ///
    /// As [`AccountEntry::parse`] would refuse the frame: [`AccountEntryError::EntryIndex`],
    /// [`AccountEntryError::ZeroGeneration`] or [`AccountEntryError::PayloadTooLong`].
    pub fn write(&self) -> Result<[u8; ENTRY_FRAME_HEADER_LEN], AccountEntryError> {
        check_fields(self.entry, self.generation, self.payload_len)?;
        let mut out = [0; ENTRY_FRAME_HEADER_LEN];
        out[0] = if self.patch { PATCH } else { 0 };
        out[ENTRY_AT..GENERATION_AT].copy_from_slice(&self.entry.to_le_bytes());
        out[GENERATION_AT..PAYLOAD_LEN_AT].copy_from_slice(&self.generation.to_le_bytes());
        out[PAYLOAD_LEN_AT..PAYLOAD_CRC_AT].copy_from_slice(&self.payload_len.to_le_bytes());
        out[PAYLOAD_CRC_AT..].copy_from_slice(&self.payload_crc.to_le_bytes());
        Ok(out)
    }
}

/// An account entry frame that can't be accepted: it ends the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountEntryError {
    /// The payload is shorter than [`ENTRY_FRAME_HEADER_LEN`].
    #[error("account entry payload of {0} bytes, shorter than its fixed fields")]
    Truncated(usize),
    /// A bit of `flags` other than bit 0 is set; the value is the byte.
    #[error("account entry with unknown flags {0:#010b}")]
    UnknownFlags(u8),
    /// The reserved byte isn't 0; the value is the byte.
    #[error("account entry with reserved byte {0:#04x}")]
    Reserved(u8),
    /// An entry of [`MAX_ENTRIES`] or more.
    #[error("account entry {0}, past the table's {MAX_ENTRIES}")]
    EntryIndex(u16),
    /// A generation of 0.
    #[error("account entry of generation 0")]
    ZeroGeneration,
    /// `payload_len` is past [`MAX_ENTRY_PAYLOAD`].
    #[error("account entry of a {0}-byte payload, past {MAX_ENTRY_PAYLOAD}")]
    PayloadTooLong(u32),
    /// A full copy's body isn't `payload_len` bytes.
    #[error("account entry carrying {body_len} bytes whole, for a {payload_len}-byte payload")]
    FullLen {
        /// The payload's length.
        payload_len: u32,
        /// The body's length.
        body_len: usize,
    },
}

/// An account entry frame's payload, checked as far as it can be without the session:
/// what a client rebuilds, with the entry it holds, into a plain data payload.
///
/// # Examples
///
/// ```ignore
/// let entry = AccountEntry::parse(&payload)?;
/// let mut plain = vec![0; entry.payload_len()];
/// match entry.body() {
///     EntryBody::Full(payload) => plain.copy_from_slice(payload),
///     EntryBody::Patch(patch) => Patch::new(patch).apply(held, &mut plain, None)?,
/// }
/// assert_eq!(payload_crc(&plain), entry.payload_crc());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountEntry<'a> {
    /// The entry, below [`MAX_ENTRIES`].
    entry: u16,
    /// This write's generation, never 0.
    generation: u32,
    /// The plain payload's length.
    payload_len: usize,
    /// The plain payload's CRC-32.
    payload_crc: u32,
    /// The payload, whole or patched.
    body: EntryBody<'a>,
}

impl<'a> AccountEntry<'a> {
    /// Reads and checks a payload, the bytes after the frame's header.
    ///
    /// # Errors
    ///
    /// Returns, in this order of checks: [`AccountEntryError::Truncated`] under
    /// [`ENTRY_FRAME_HEADER_LEN`] bytes; [`AccountEntryError::UnknownFlags`], then
    /// [`AccountEntryError::Reserved`]; [`AccountEntryError::EntryIndex`],
    /// [`AccountEntryError::ZeroGeneration`], [`AccountEntryError::PayloadTooLong`];
    /// then, for a full copy, [`AccountEntryError::FullLen`].
    pub fn parse(payload: &'a [u8]) -> Result<Self, AccountEntryError> {
        let Some((fixed, body)) = payload.split_first_chunk::<ENTRY_FRAME_HEADER_LEN>() else {
            return Err(AccountEntryError::Truncated(payload.len()));
        };
        let flags = fixed[0];
        if flags & !PATCH != 0 {
            return Err(AccountEntryError::UnknownFlags(flags));
        }
        if fixed[RESERVED_AT] != 0 {
            return Err(AccountEntryError::Reserved(fixed[RESERVED_AT]));
        }
        let entry = u16::from_le_bytes([fixed[ENTRY_AT], fixed[ENTRY_AT + 1]]);
        let generation = read_u32(fixed, GENERATION_AT);
        let payload_len = read_u32(fixed, PAYLOAD_LEN_AT);
        check_fields(entry, generation, payload_len)?;
        let body = if flags & PATCH != 0 {
            EntryBody::Patch(body)
        } else if body.len() == payload_len as usize {
            EntryBody::Full(body)
        } else {
            return Err(AccountEntryError::FullLen {
                payload_len,
                body_len: body.len(),
            });
        };
        Ok(Self {
            entry,
            generation,
            payload_len: payload_len as usize,
            payload_crc: read_u32(fixed, PAYLOAD_CRC_AT),
            body,
        })
    }

    /// Returns the entry, below [`MAX_ENTRIES`].
    pub fn entry(&self) -> u16 {
        self.entry
    }

    /// Returns this write's generation, never 0.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Returns the plain payload's length, at most [`MAX_ENTRY_PAYLOAD`].
    pub fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Returns the plain payload's CRC-32 ([`payload_crc`]).
    pub fn payload_crc(&self) -> u32 {
        self.payload_crc
    }

    /// Returns the payload, whole or patched.
    pub fn body(&self) -> EntryBody<'a> {
        self.body
    }
}

/// Checks the fields both the writer and the parser check.
///
/// # Errors
///
/// [`AccountEntryError::EntryIndex`], [`AccountEntryError::ZeroGeneration`], then
/// [`AccountEntryError::PayloadTooLong`].
fn check_fields(entry: u16, generation: u32, payload_len: u32) -> Result<(), AccountEntryError> {
    if usize::from(entry) >= MAX_ENTRIES {
        return Err(AccountEntryError::EntryIndex(entry));
    }
    if generation == 0 {
        return Err(AccountEntryError::ZeroGeneration);
    }
    if payload_len as usize > MAX_ENTRY_PAYLOAD {
        return Err(AccountEntryError::PayloadTooLong(payload_len));
    }
    Ok(())
}

/// Reads the little-endian `u32` at `at` of the fixed fields.
fn read_u32(fixed: &[u8; ENTRY_FRAME_HEADER_LEN], at: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&fixed[at..at + 4]);
    u32::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests;
