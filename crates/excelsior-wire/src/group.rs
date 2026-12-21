//! The groups data patches ([`crate::delta::patch`]) are written in: a sequence of
//! groups, each a run left out, then a literal.
//!
//! ```text
//! group:
//! ┌──────────────┬──────────────┬─────────────────────┐
//! │ run_len      │ literal_len  │ literal             │
//! │ varint       │ varint       │ literal_len bytes   │
//! └──────────────┴──────────────┴─────────────────────┘
//! ```
//!
//! The run is bytes of the base the patch keeps. Each varint is LEB128 (protobuf's), at
//! most [`MAX_VARINT_LEN`] bytes, and need not be minimal: the writer pads every
//! `literal_len` to [`LITERAL_LEN_WIDTH`] bytes, so that it can reserve the field before
//! it knows the literal's length and write in one pass, front to back.

/// Bytes the writer reserves for a `literal_len`: a varint padded to 4 bytes holds any
/// length below 2²⁸, past [`crate::MAX_SERVER_FRAME`].
pub(crate) const LITERAL_LEN_WIDTH: usize = 4;

/// The longest varint a group may hold: 5 bytes carry any `u32`.
pub(crate) const MAX_VARINT_LEN: usize = 5;

/// Writes groups into a buffer, front to back.
///
/// It checks no bound: its caller sizes the buffer for the worst case, or checks the room
/// left ([`GroupWriter::len`]) before each write.
///
/// # Examples
///
/// ```ignore
/// let mut writer = GroupWriter::new(&mut out, 0);
/// writer.open_group(run_len);
/// writer.copy_literal(&bytes);
/// writer.close_group();
/// let written = writer.len();
/// ```
#[derive(Debug)]
pub(crate) struct GroupWriter<'a> {
    /// Where the groups go.
    out: &'a mut [u8],
    /// Bytes of `out` written so far, the open group's reserved `literal_len` included.
    out_len: usize,
    /// Where the open group's `literal_len` goes, its literal starting
    /// [`LITERAL_LEN_WIDTH`] bytes after; [`None`] while no group is open.
    literal_len_at: Option<usize>,
}

impl<'a> GroupWriter<'a> {
    /// Starts writing groups at an offset of a buffer, with no group open.
    ///
    /// # Arguments
    ///
    /// * `out` - The buffer.
    /// * `start` - Where the first group goes: the bytes before it are the caller's.
    ///
    /// # Returns
    ///
    /// The [`GroupWriter`].
    pub(crate) fn new(out: &'a mut [u8], start: usize) -> Self {
        Self {
            out,
            out_len: start,
            literal_len_at: None,
        }
    }

    /// Returns the bytes of the buffer written so far, from its start.
    ///
    /// # Returns
    ///
    /// The length, the open group's reserved `literal_len` included.
    pub(crate) fn len(&self) -> usize {
        self.out_len
    }

    /// Closes the open group, if any, then opens one that starts with a run.
    ///
    /// # Arguments
    ///
    /// * `run_len` - The run left out before the group's literal, below 2³².
    ///
    /// # Panics
    ///
    /// Panics if the buffer has no room for the run's varint and the reserved
    /// `literal_len`.
    pub(crate) fn open_group(&mut self, run_len: usize) {
        self.close_group();
        self.out_len += encode_varint(run_len as u64, &mut self.out[self.out_len..]);
        self.literal_len_at = Some(self.out_len);
        self.out_len += LITERAL_LEN_WIDTH;
    }

    /// Appends bytes to the open group's literal.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The bytes.
    ///
    /// # Panics
    ///
    /// Panics if the buffer has no room for them. Debug builds also panic if no group is
    /// open.
    pub(crate) fn copy_literal(&mut self, bytes: &[u8]) {
        debug_assert!(self.literal_len_at.is_some(), "a literal outside a group");
        let end = self.out_len + bytes.len();
        self.out[self.out_len..end].copy_from_slice(bytes);
        self.out_len = end;
    }

    /// Writes the open group's `literal_len` into the bytes reserved for it, if a group
    /// is open.
    pub(crate) fn close_group(&mut self) {
        let Some(literal_len_at) = self.literal_len_at.take() else {
            return;
        };
        let literal_len = self.out_len - literal_len_at - LITERAL_LEN_WIDTH;
        // A cast that loses nothing: a literal is at most a frame, below 2²⁸.
        let reserved = &mut self.out[literal_len_at..literal_len_at + LITERAL_LEN_WIDTH];
        reserved.copy_from_slice(&padded_varint(literal_len as u32));
    }
}

/// Returns the length of a minimal varint.
///
/// # Arguments
///
/// * `value` - The value.
///
/// # Returns
///
/// Its bytes, 1 to 10.
pub(crate) const fn varint_len(value: u64) -> usize {
    // Seven bits a byte, and at least one byte for 0.
    let bits = 64 - (value | 1).leading_zeros() as usize;
    bits.div_ceil(7)
}

/// Writes a minimal varint.
///
/// # Arguments
///
/// * `value` - The value.
/// * `out` - Where it goes, long enough for it.
///
/// # Returns
///
/// The bytes written.
///
/// # Panics
///
/// Panics if `out` is shorter than the varint.
pub(crate) fn encode_varint(mut value: u64, out: &mut [u8]) -> usize {
    let mut len = 0;
    while value >= 0x80 {
        // The low seven bits, with the continuation bit.
        out[len] = (value as u8 & 0x7f) | 0x80;
        value >>= 7;
        len += 1;
    }
    out[len] = value as u8;
    len + 1
}

/// Writes a varint padded to [`LITERAL_LEN_WIDTH`] bytes: the continuation bit set on the
/// first three whatever the value, so the field can be reserved before the value is known.
///
/// # Arguments
///
/// * `value` - The value, below 2²⁸.
///
/// # Returns
///
/// The 4 bytes.
pub(crate) fn padded_varint(value: u32) -> [u8; LITERAL_LEN_WIDTH] {
    debug_assert!(value < 1 << 28, "a padded varint holds 28 bits");
    [
        (value as u8 & 0x7f) | 0x80,
        ((value >> 7) as u8 & 0x7f) | 0x80,
        ((value >> 14) as u8 & 0x7f) | 0x80,
        (value >> 21) as u8 & 0x7f,
    ]
}

/// Why a group's varint couldn't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VarintError {
    /// The bytes end inside it.
    Truncated,
    /// It is longer than [`MAX_VARINT_LEN`] bytes, or past `u32`.
    Bad,
}

/// Reads a varint of at most [`MAX_VARINT_LEN`] bytes, minimal or not.
///
/// # Arguments
///
/// * `input` - The bytes; advanced past the varint.
///
/// # Returns
///
/// The value, below 2³².
///
/// # Errors
///
/// Returns [`VarintError::Truncated`] if the bytes end inside it, or [`VarintError::Bad`]
/// if it is longer than 5 bytes or past `u32`.
pub(crate) fn read_varint(input: &mut &[u8]) -> Result<usize, VarintError> {
    let mut value: u64 = 0;
    for (byte_index, &byte) in input.iter().enumerate().take(MAX_VARINT_LEN) {
        value |= u64::from(byte & 0x7f) << (7 * byte_index);
        if byte & 0x80 == 0 {
            if value > u64::from(u32::MAX) {
                return Err(VarintError::Bad);
            }
            *input = &input[byte_index + 1..];
            // A cast that loses nothing: checked below `u32::MAX`, and `usize` is at
            // least 32 bits on every platform excelsior runs on.
            return Ok(value as usize);
        }
    }
    if input.len() >= MAX_VARINT_LEN {
        Err(VarintError::Bad)
    } else {
        Err(VarintError::Truncated)
    }
}

#[cfg(test)]
mod tests;
