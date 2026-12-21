//! KEYS frames: a data frame's payload in which a 32-byte field that repeats one written
//! earlier in the same message goes as a reference to it, which the frame header's KEYS
//! bit announces ([`KEYS_FLAG`](crate::KEYS_FLAG)).
//!
//! Like ZLE, a transform of the frame's bytes, not of its message: expanded, a KEYS
//! payload is exactly the payload of a plain data frame. It knows bytes and offsets,
//! nothing of the codec; which 32 bytes go as a reference is the writer's choice. A
//! reference names bytes of the same payload, or an entry of the session's key table
//! ([`key_table`](crate::key_table)), which the expansion reads through a [`KeyLookup`].
//!
//! # Layout
//!
//! ```text
//! ┌───────────┬──────────────────────────────────────┐
//! │ plain_len │ blocks                               │
//! │ u32 LE    │                                      │
//! └───────────┴──────────────────────────────────────┘
//!
//! block:
//! ┌─────────────┬─────────────────────┬───────────┐
//! │ literal_len │ literal             │ reference │
//! │ varint      │ literal_len bytes   │ varint    │
//! └─────────────┴─────────────────────┴───────────┘
//! ```
//!
//! The blocks fill exactly `plain_len` bytes, at most [`MAX_SERVER_FRAME`]. The last block
//! ends at `plain_len` and has no reference. Each varint is LEB128 (protobuf's), at most 5
//! bytes and below 2³², and need not be minimal: a prefix ([`KeysPayload::prefix`]) pads
//! the `literal_len` it cuts. A reference's low two bits say what it is:
//!
//! * 0, with the value 0: none. The writer splits a literal longer than [`MAX_LITERAL`]
//!   this way, so that a `literal_len` takes at most 2 bytes.
//! * 1: the 32 bytes at plain offset `reference >> 2`, all written before this block's
//!   end.
//! * 2: entry `reference >> 2` of the session's key table, which must be set.
//! * 3, or 0 with another value: refused.
//!
//! To expand, copy each block's literal, then the 32 bytes its reference names. A
//! referenced key costs 3 to 5 bytes in place of 32, a table entry 2 or 3.

use thiserror::Error;

use crate::{
    MAX_SERVER_FRAME,
    group::{VarintError, encode_varint, read_varint},
    key_table::MAX_KEY_TABLE_ENTRIES,
};

/// Bytes a reference stands for: a key, a hash, a signature's half.
pub const KEY_LEN: usize = 32;

/// The longest literal the writer puts in one block: what a 2-byte varint holds. A reader
/// takes any length.
pub const MAX_LITERAL: usize = (1 << 14) - 1;

/// Bytes of `plain_len`, a little-endian `u32` at the front of the payload.
const PLAIN_LEN_BYTES: usize = 4;

/// Bytes the writer reserves for an open block's `literal_len`: a varint of at most
/// [`MAX_LITERAL`].
const LITERAL_LEN_WIDTH: usize = 2;

/// A reference's low two bits for the 32 bytes at a plain offset.
const PLAIN_OFFSET: u32 = 1;

/// A reference's low two bits for a key table's entry.
const TABLE_INDEX: u32 = 2;

/// Why a [`KeyLookup`] has no key for a table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TableMiss {
    /// The session has no key table yet.
    #[error("the session has no key table")]
    NoTable,
    /// The entry is past the table.
    #[error("past the table")]
    PastTable,
    /// The entry was never set.
    #[error("never set")]
    Unset,
}

/// The session's key table, as an expansion reads it: the key of each entry set.
pub trait KeyLookup {
    /// Returns the key of entry `key_table_index`.
    ///
    /// # Errors
    ///
    /// [`TableMiss`] if the table has no key there.
    fn key(&self, key_table_index: u32) -> Result<&[u8; KEY_LEN], TableMiss>;
}

/// No key table: every table reference is refused, as before a session's first key table
/// frame.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoKeyTable;

impl KeyLookup for NoKeyTable {
    fn key(&self, _key_table_index: u32) -> Result<&[u8; KEY_LEN], TableMiss> {
        Err(TableMiss::NoTable)
    }
}

/// A table as a slice of entries, `None` where never set: what a test or a tool keeps.
impl KeyLookup for [Option<[u8; KEY_LEN]>] {
    fn key(&self, key_table_index: u32) -> Result<&[u8; KEY_LEN], TableMiss> {
        match self.get(key_table_index as usize) {
            Some(Some(key)) => Ok(key),
            Some(None) => Err(TableMiss::Unset),
            None => Err(TableMiss::PastTable),
        }
    }
}

// `plain_len` is a `u32`, and a reference holds an offset shifted by two in a `u32`.
const _: () = assert!(MAX_SERVER_FRAME < (u32::MAX >> 2) as usize);

/// Returns the longest a KEYS payload of `plain_len` plain bytes is: `plain_len`, the
/// payload's 4-byte `plain_len` and the open block's 2 reserved bytes, and 3 bytes for
/// each [`MAX_LITERAL`] bytes split. A reference never costs more than the 32 bytes it
/// replaces. The room [`KeysWriter`] needs.
pub const fn max_keys_len(plain_len: usize) -> usize {
    PLAIN_LEN_BYTES + LITERAL_LEN_WIDTH + plain_len + 3 * (plain_len / MAX_LITERAL)
}

/// Why [`KeysWriter`] couldn't write: each a caller's mistake, never the data's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeysWriteError {
    /// The plain length announced is past [`MAX_SERVER_FRAME`].
    #[error("KEYS payload of {plain_len} plain bytes, past the {max}-byte limit")]
    TooLong {
        /// The plain length announced.
        plain_len: usize,
        /// [`MAX_SERVER_FRAME`].
        max: usize,
    },
    /// The output buffer has no room left: shorter than [`max_keys_len`].
    #[error("KEYS output buffer of {got} bytes too short")]
    BufferTooShort {
        /// The buffer's length.
        got: usize,
    },
    /// The bytes written go past the plain length announced.
    #[error("KEYS payload written past its {plain_len} plain bytes")]
    PastPlainLen {
        /// The plain length announced.
        plain_len: usize,
    },
    /// A reference to bytes not all written yet.
    #[error("KEYS reference to offset {offset}, with {written} bytes written")]
    UnwrittenOffset {
        /// The plain offset referenced.
        offset: usize,
        /// The plain bytes written so far.
        written: usize,
    },
    /// The payload was finished short of the plain length announced.
    #[error("KEYS payload finished at {written} of its {plain_len} plain bytes")]
    ShortOfPlainLen {
        /// The plain bytes written.
        written: usize,
        /// The plain length announced.
        plain_len: usize,
    },
    /// A table entry past [`MAX_KEY_TABLE_ENTRIES`].
    #[error("KEYS reference to table entry {0}, past the table")]
    TableIndexPastTable(u32),
}

/// Writes a KEYS payload front to back, in one pass: literal bytes and references, in the
/// order of the plain message. It decides nothing: its caller chooses which 32 bytes go
/// as a reference, and to which earlier offset.
///
/// An open block's `literal_len` is reserved as 2 bytes; a literal under 128 bytes moves
/// one byte down when its block closes, so every varint is minimal.
///
/// # Examples
///
/// ```ignore
/// let mut out = vec![0; max_keys_len(plain_len)];
/// let mut writer = KeysWriter::new(&mut out, plain_len)?;
/// writer.literal(&tag_and_len)?;
/// let at = writer.plain_written();
/// writer.literal(&key)?;            // first occurrence: literal
/// writer.reference(at)?;            // the same 32 bytes again
/// writer.table_entry(7)?;           // the key of the session's table entry 7
/// let len = writer.finish()?;
/// ```
#[derive(Debug)]
pub struct KeysWriter<'a> {
    /// Where the payload goes.
    out: &'a mut [u8],
    /// Bytes of `out` written, the open block's reserved `literal_len` included.
    out_len: usize,
    /// Where the open block's reserved `literal_len` is.
    block_start: usize,
    /// Plain bytes the payload stands for so far.
    plain_written: usize,
    /// The plain length announced.
    plain_len: usize,
}

impl<'a> KeysWriter<'a> {
    /// Starts a payload of `plain_len` plain bytes in `out`: writes `plain_len` and opens
    /// the first block.
    ///
    /// # Errors
    ///
    /// [`KeysWriteError::TooLong`] past [`MAX_SERVER_FRAME`], or
    /// [`KeysWriteError::BufferTooShort`] if `out` can't hold `plain_len` and a block's
    /// reserved length.
    pub fn new(out: &'a mut [u8], plain_len: usize) -> Result<Self, KeysWriteError> {
        if plain_len > MAX_SERVER_FRAME {
            return Err(KeysWriteError::TooLong {
                plain_len,
                max: MAX_SERVER_FRAME,
            });
        }
        let start = PLAIN_LEN_BYTES + LITERAL_LEN_WIDTH;
        if out.len() < start {
            return Err(KeysWriteError::BufferTooShort { got: out.len() });
        }
        // A cast that loses nothing: at most `MAX_SERVER_FRAME`, checked above.
        out[..PLAIN_LEN_BYTES].copy_from_slice(&(plain_len as u32).to_le_bytes());
        Ok(Self {
            out,
            out_len: start,
            block_start: PLAIN_LEN_BYTES,
            plain_written: 0,
            plain_len,
        })
    }

    /// Returns the plain bytes written so far: the plain offset of the next byte, which a
    /// later [`KeysWriter::reference`] names.
    pub fn plain_written(&self) -> usize {
        self.plain_written
    }

    /// Appends `bytes` to the literal, opening a block each [`MAX_LITERAL`] bytes.
    ///
    /// # Errors
    ///
    /// [`KeysWriteError::PastPlainLen`] past the plain length, or
    /// [`KeysWriteError::BufferTooShort`] past `out`; part of `bytes` may be written.
    #[inline]
    pub fn literal(&mut self, bytes: &[u8]) -> Result<(), KeysWriteError> {
        if bytes.len() > self.plain_len - self.plain_written {
            return Err(KeysWriteError::PastPlainLen {
                plain_len: self.plain_len,
            });
        }
        let mut rest = bytes;
        loop {
            let room = MAX_LITERAL - self.literal_len();
            let take = rest.len().min(room);
            let end = self.out_len + take;
            let got = self.out.len();
            let dst = self
                .out
                .get_mut(self.out_len..end)
                .ok_or(KeysWriteError::BufferTooShort { got })?;
            dst.copy_from_slice(&rest[..take]);
            self.out_len = end;
            self.plain_written += take;
            rest = &rest[take..];
            if rest.is_empty() {
                return Ok(());
            }
            // The block is full and more follows: close it with no reference. Only then,
            // so the last block never carries one.
            self.close_block(0)?;
        }
    }

    /// Writes a reference to the 32 bytes at plain offset `plain_offset`, which ends the
    /// open block.
    ///
    /// # Errors
    ///
    /// [`KeysWriteError::UnwrittenOffset`] if those 32 bytes aren't all written,
    /// [`KeysWriteError::PastPlainLen`] if 32 more go past the plain length, or
    /// [`KeysWriteError::BufferTooShort`] past `out`.
    pub fn reference(&mut self, plain_offset: usize) -> Result<(), KeysWriteError> {
        if plain_offset + KEY_LEN > self.plain_written {
            return Err(KeysWriteError::UnwrittenOffset {
                offset: plain_offset,
                written: self.plain_written,
            });
        }
        if KEY_LEN > self.plain_len - self.plain_written {
            return Err(KeysWriteError::PastPlainLen {
                plain_len: self.plain_len,
            });
        }
        // A cast that loses nothing: an offset below `MAX_SERVER_FRAME`, under 2³⁰.
        self.close_block(((plain_offset as u32) << 2) | PLAIN_OFFSET)?;
        self.plain_written += KEY_LEN;
        Ok(())
    }

    /// Writes a reference to entry `key_table_index` of the session's key table, which ends the
    /// open block: the client expands it to that entry's key.
    ///
    /// # Errors
    ///
    /// [`KeysWriteError::TableIndexPastTable`] past [`MAX_KEY_TABLE_ENTRIES`],
    /// [`KeysWriteError::PastPlainLen`] if 32 more bytes go past the plain length, or
    /// [`KeysWriteError::BufferTooShort`] past `out`.
    pub fn table_entry(&mut self, key_table_index: u32) -> Result<(), KeysWriteError> {
        if key_table_index as usize >= MAX_KEY_TABLE_ENTRIES {
            return Err(KeysWriteError::TableIndexPastTable(key_table_index));
        }
        if KEY_LEN > self.plain_len - self.plain_written {
            return Err(KeysWriteError::PastPlainLen {
                plain_len: self.plain_len,
            });
        }
        self.close_block((key_table_index << 2) | TABLE_INDEX)?;
        self.plain_written += KEY_LEN;
        Ok(())
    }

    /// Ends the payload, dropping an empty last block, and returns its length: the bytes
    /// of `out` written.
    ///
    /// # Errors
    ///
    /// [`KeysWriteError::ShortOfPlainLen`] if fewer plain bytes were written than
    /// announced.
    pub fn finish(mut self) -> Result<usize, KeysWriteError> {
        if self.plain_written != self.plain_len {
            return Err(KeysWriteError::ShortOfPlainLen {
                written: self.plain_written,
                plain_len: self.plain_len,
            });
        }
        if self.literal_len() == 0 {
            // Nothing after the last reference: no last block.
            return Ok(self.block_start);
        }
        self.write_literal_len();
        Ok(self.out_len)
    }

    /// The open block's literal length.
    fn literal_len(&self) -> usize {
        self.out_len - self.block_start - LITERAL_LEN_WIDTH
    }

    /// Writes the open block's `literal_len` into its reserved bytes, moving a literal
    /// under 128 bytes one byte down: its varint takes one.
    fn write_literal_len(&mut self) {
        let literal_len = self.literal_len();
        let start = self.block_start;
        if literal_len < 0x80 {
            self.out
                .copy_within(start + LITERAL_LEN_WIDTH..self.out_len, start + 1);
            // A cast that loses nothing: below 128.
            self.out[start] = literal_len as u8;
            self.out_len -= 1;
        } else {
            // Two LEB128 bytes: at most `MAX_LITERAL`, 14 bits.
            self.out[start] = (literal_len as u8 & 0x7f) | 0x80;
            self.out[start + 1] = (literal_len >> 7) as u8;
        }
    }

    /// Closes the open block with `reference`, then opens the next one.
    ///
    /// # Errors
    ///
    /// [`KeysWriteError::BufferTooShort`] if `out` has no room for the reference and the
    /// next block's reserved length.
    fn close_block(&mut self, reference: u32) -> Result<(), KeysWriteError> {
        self.write_literal_len();
        // The reference's varint (5 bytes at most), then the next block's reserved length.
        let mut varint = [0; 5];
        let varint_len = encode_varint(u64::from(reference), &mut varint);
        let end = self.out_len + varint_len + LITERAL_LEN_WIDTH;
        let got = self.out.len();
        let dst = self
            .out
            .get_mut(self.out_len..end)
            .ok_or(KeysWriteError::BufferTooShort { got })?;
        dst[..varint_len].copy_from_slice(&varint[..varint_len]);
        self.block_start = self.out_len + varint_len;
        self.out_len = end;
        Ok(())
    }
}

/// Why a KEYS payload couldn't be expanded: the frame is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ExpandError {
    /// `plain_len` is past [`MAX_SERVER_FRAME`].
    #[error("KEYS frame expands to {plain_len} bytes, past the {max}-byte limit")]
    TooLong {
        /// `plain_len`.
        plain_len: usize,
        /// [`MAX_SERVER_FRAME`].
        max: usize,
    },
    /// The payload ends inside `plain_len`, a varint or a literal.
    #[error("KEYS frame cut short")]
    Truncated,
    /// A varint longer than 5 bytes, or past `u32`.
    #[error("KEYS frame with a varint past 32 bits")]
    BadVarint,
    /// A literal or a reference would write past `plain_len`.
    #[error("KEYS frame writes past its plain length of {plain_len}")]
    PastPlainLen {
        /// `plain_len`.
        plain_len: usize,
    },
    /// A reference to 32 bytes not all written before it.
    #[error("KEYS reference to offset {offset}, with {written} bytes written")]
    UnwrittenOffset {
        /// The plain offset referenced.
        offset: usize,
        /// The plain bytes written before the reference.
        written: usize,
    },
    /// A reference to a key table's entry the session's table has no key for.
    #[error("KEYS reference to table entry {key_table_index}: {miss}")]
    TableEntry {
        /// The entry referenced.
        key_table_index: u32,
        /// Why the table has no key there.
        miss: TableMiss,
    },
    /// A reference of low bits 3, or of low bits 0 and not 0.
    #[error("KEYS reference {0:#x} of no known kind")]
    UnknownReference(u32),
    /// Bytes left in the payload once `plain_len` is filled.
    #[error("KEYS frame with {0} bytes past its last block")]
    TrailingBytes(usize),
}

impl From<VarintError> for ExpandError {
    fn from(error: VarintError) -> Self {
        match error {
            VarintError::Truncated => Self::Truncated,
            VarintError::Bad => Self::BadVarint,
        }
    }
}

/// A KEYS payload, its `plain_len` read and checked: what a client's frame reader expands
/// into a buffer it sizes from [`KeysPayload::plain_len`].
///
/// # Examples
///
/// ```ignore
/// let payload = KeysPayload::parse(payload)?;
/// let mut message = alloc(payload.plain_len())?;
/// payload.expand_into(&mut message, &session_key_table)?;
/// decode(&message)
/// ```
#[derive(Debug, Clone, Copy)]
pub struct KeysPayload<'a> {
    /// The blocks, after `plain_len`.
    blocks: &'a [u8],
    /// The payload's length once expanded.
    plain_len: usize,
}

impl<'a> KeysPayload<'a> {
    /// Reads a KEYS payload's `plain_len`, borrowing `payload`.
    ///
    /// # Errors
    ///
    /// [`ExpandError::Truncated`] if the payload is shorter than `plain_len`, or
    /// [`ExpandError::TooLong`] if `plain_len` is past [`MAX_SERVER_FRAME`].
    pub fn parse(payload: &'a [u8]) -> Result<Self, ExpandError> {
        let Some((len, blocks)) = payload.split_first_chunk::<PLAIN_LEN_BYTES>() else {
            return Err(ExpandError::Truncated);
        };
        let plain_len = u32::from_le_bytes(*len) as usize;
        if plain_len > MAX_SERVER_FRAME {
            return Err(ExpandError::TooLong {
                plain_len,
                max: MAX_SERVER_FRAME,
            });
        }
        Ok(Self { blocks, plain_len })
    }

    /// Returns the payload's length once expanded: at most [`MAX_SERVER_FRAME`], the
    /// buffer [`KeysPayload::expand_into`] takes.
    pub fn plain_len(&self) -> usize {
        self.plain_len
    }

    /// Expands the payload into `dst`: each block's literal, then the 32 bytes its
    /// reference names, earlier in `dst` or in `table`, the session's key table.
    ///
    /// # Errors
    ///
    /// Any [`ExpandError`] but [`ExpandError::TooLong`]; `dst` is left partly written.
    ///
    /// # Panics
    ///
    /// Panics if `dst` isn't [`KeysPayload::plain_len`] bytes.
    pub fn expand_into<T: KeyLookup + ?Sized>(
        &self,
        dst: &mut [u8],
        table: &T,
    ) -> Result<(), ExpandError> {
        assert_eq!(
            dst.len(),
            self.plain_len,
            "the buffer must be the plain length"
        );
        let past = ExpandError::PastPlainLen {
            plain_len: self.plain_len,
        };
        let mut blocks = self.blocks;
        let mut written = 0;
        while written < dst.len() {
            let literal_len = read_varint(&mut blocks)?;
            if literal_len > dst.len() - written {
                return Err(past);
            }
            let Some((literal, rest)) = blocks.split_at_checked(literal_len) else {
                return Err(ExpandError::Truncated);
            };
            dst[written..written + literal_len].copy_from_slice(literal);
            written += literal_len;
            blocks = rest;
            if written == dst.len() {
                // The last block: no reference after it.
                break;
            }
            // A cast that loses nothing: `read_varint` returns values below 2³².
            let reference = read_varint(&mut blocks)? as u32;
            match reference & 3 {
                0 if reference == 0 => {}
                PLAIN_OFFSET => {
                    let offset = (reference >> 2) as usize;
                    if offset + KEY_LEN > written {
                        return Err(ExpandError::UnwrittenOffset { offset, written });
                    }
                    if KEY_LEN > dst.len() - written {
                        return Err(past);
                    }
                    dst.copy_within(offset..offset + KEY_LEN, written);
                    written += KEY_LEN;
                }
                TABLE_INDEX => {
                    let key_table_index = reference >> 2;
                    let key =
                        table
                            .key(key_table_index)
                            .map_err(|miss| ExpandError::TableEntry {
                                key_table_index,
                                miss,
                            })?;
                    if KEY_LEN > dst.len() - written {
                        return Err(past);
                    }
                    dst[written..written + KEY_LEN].copy_from_slice(key);
                    written += KEY_LEN;
                }
                _ => return Err(ExpandError::UnknownReference(reference)),
            }
        }
        if !blocks.is_empty() {
            return Err(ExpandError::TrailingBytes(blocks.len()));
        }
        Ok(())
    }
}

/// Why [`KeysPayload::prefix`] couldn't cut a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PrefixError {
    /// The payload is malformed.
    #[error(transparent)]
    Malformed(#[from] ExpandError),
    /// The cut is past the payload's plain length.
    #[error("KEYS cut at {cut}, past the payload's {plain_len} plain bytes")]
    PastPlainLen {
        /// The plain length asked for.
        cut: usize,
        /// The payload's plain length.
        plain_len: usize,
    },
    /// The cut falls inside the 32 bytes of a reference.
    #[error("KEYS cut at {0}, inside a reference")]
    InsideReference(usize),
}

impl<'a> KeysPayload<'a> {
    /// Plans the KEYS payload of this one's first `cut` plain bytes: the same blocks up
    /// to the one holding plain byte `cut - 1`, its literal cut there and its reference
    /// left out. Its varints keep their widths, so no byte moves.
    ///
    /// # Errors
    ///
    /// [`PrefixError::PastPlainLen`] past [`KeysPayload::plain_len`],
    /// [`PrefixError::InsideReference`] if plain byte `cut` is one a reference stands
    /// for and not the first after it, or [`PrefixError::Malformed`].
    pub fn prefix(&self, cut: usize) -> Result<KeysPrefix<'a>, PrefixError> {
        if cut > self.plain_len {
            return Err(PrefixError::PastPlainLen {
                cut,
                plain_len: self.plain_len,
            });
        }
        let mut block_at = 0;
        let mut plain_at = 0;
        while plain_at < cut {
            let block = Block::read(self.blocks, block_at, plain_at, self.plain_len)?;
            let literal_end = plain_at + block.literal_len;
            if cut <= literal_end {
                let literal_len = cut - plain_at;
                return Ok(KeysPrefix {
                    blocks: &self.blocks[..block.literal_at + literal_len],
                    plain_len: cut,
                    last_literal: Some(LastLiteral {
                        len_at: block_at,
                        width: block.literal_at - block_at,
                        literal_len,
                    }),
                });
            }
            plain_at += block.plain_span;
            if cut < plain_at {
                return Err(PrefixError::InsideReference(cut));
            }
            block_at = block.end;
        }
        // An empty cut, or one that ends with a block's reference.
        Ok(KeysPrefix {
            blocks: &self.blocks[..block_at],
            plain_len: cut,
            last_literal: None,
        })
    }
}

/// The KEYS payload of another's first plain bytes, planned by [`KeysPayload::prefix`]:
/// written with [`KeysPrefix::write`] into a buffer of [`KeysPrefix::len`] bytes.
///
/// # Examples
///
/// ```ignore
/// let prefix = KeysPayload::parse(&payload)?.prefix(cut)?;
/// let mut out = vec![0; prefix.len()];
/// prefix.write(&mut out);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct KeysPrefix<'a> {
    /// The blocks kept, the last one's literal cut.
    blocks: &'a [u8],
    /// The prefix's plain length.
    plain_len: usize,
    /// The last block's, if its literal is cut; [`None`] if the prefix ends with a
    /// reference, or is empty.
    last_literal: Option<LastLiteral>,
}

/// Where a [`KeysPrefix`]'s last block keeps its `literal_len`, and its new value.
#[derive(Debug, Clone, Copy)]
struct LastLiteral {
    /// Its varint's offset in the blocks.
    len_at: usize,
    /// Its varint's bytes, kept.
    width: usize,
    literal_len: usize,
}

#[allow(
    clippy::len_without_is_empty,
    reason = "a payload's length, never empty: it holds its `plain_len`"
)]
impl KeysPrefix<'_> {
    /// Returns the prefix's payload length: what [`KeysPrefix::write`] writes.
    pub fn len(&self) -> usize {
        PLAIN_LEN_BYTES + self.blocks.len()
    }

    /// Returns its plain length: the bytes it expands to.
    pub fn plain_len(&self) -> usize {
        self.plain_len
    }

    /// Writes the prefix's payload into `out`.
    ///
    /// # Panics
    ///
    /// If `out` isn't [`KeysPrefix::len`] bytes.
    pub fn write(&self, out: &mut [u8]) {
        assert_eq!(
            out.len(),
            self.len(),
            "the buffer must be the prefix's length"
        );
        let (len, blocks) = out.split_at_mut(PLAIN_LEN_BYTES);
        // A cast that loses nothing: at most the payload's, within `MAX_SERVER_FRAME`.
        len.copy_from_slice(&(self.plain_len as u32).to_le_bytes());
        blocks.copy_from_slice(self.blocks);
        if let Some(last) = self.last_literal {
            write_padded_varint(last.literal_len, &mut blocks[last.len_at..][..last.width]);
        }
    }
}

/// A KEYS payload's literal bytes, by plain offset: to read and patch in place the bytes
/// its writer wrote literal, such as a message's lengths. Lookups are fastest in
/// ascending plain offsets: each seeks forward from the block of the last.
///
/// # Examples
///
/// ```ignore
/// let mut literals = KeysLiterals::new(&mut payload)?;
/// if let Some(byte) = literals.byte_mut(plain_offset) {
///     *byte = patched;
/// }
/// ```
pub struct KeysLiterals<'a> {
    payload: &'a mut [u8],
    /// The payload's plain length.
    plain_len: usize,
    /// The block of the last lookup, and its plain offset: where the next starts.
    block: Option<(Block, usize)>,
}

impl<'a> KeysLiterals<'a> {
    /// Reads `payload`'s `plain_len`, borrowing it to patch.
    ///
    /// # Errors
    ///
    /// As [`KeysPayload::parse`].
    pub fn new(payload: &'a mut [u8]) -> Result<Self, ExpandError> {
        let plain_len = KeysPayload::parse(payload)?.plain_len;
        Ok(Self {
            payload,
            plain_len,
            block: None,
        })
    }

    /// Returns the byte at `plain_offset`, to read or overwrite; [`None`] past the plain
    /// length, for a byte a reference stands for, or past where the payload is malformed.
    pub fn byte_mut(&mut self, plain_offset: usize) -> Option<&mut u8> {
        if plain_offset >= self.plain_len {
            return None;
        }
        let blocks = &self.payload[PLAIN_LEN_BYTES..];
        let (mut block, mut plain_at) = match self.block {
            Some((block, plain_at)) if plain_at <= plain_offset => (block, plain_at),
            _ => (Block::read(blocks, 0, 0, self.plain_len).ok()?, 0),
        };
        while plain_offset >= plain_at + block.plain_span {
            plain_at += block.plain_span;
            block = Block::read(blocks, block.end, plain_at, self.plain_len).ok()?;
        }
        self.block = Some((block, plain_at));
        let literal_index = plain_offset - plain_at;
        if literal_index >= block.literal_len {
            return None;
        }
        self.payload
            .get_mut(PLAIN_LEN_BYTES + block.literal_at + literal_index)
    }
}

/// One block of a KEYS payload, its offsets in the blocks (after `plain_len`).
#[derive(Debug, Clone, Copy)]
struct Block {
    /// Where its literal starts.
    literal_at: usize,
    literal_len: usize,
    /// The plain bytes it stands for: its literal, and 32 more for a reference to a key.
    plain_span: usize,
    /// Where the next block starts.
    end: usize,
}

impl Block {
    /// Reads the block at `block_at` in `blocks`, which stands for the plain bytes from
    /// `plain_at` of a payload of `plain_len`.
    ///
    /// # Errors
    ///
    /// The [`ExpandError`] an expansion would meet in it.
    fn read(
        blocks: &[u8],
        block_at: usize,
        plain_at: usize,
        plain_len: usize,
    ) -> Result<Self, ExpandError> {
        let past = ExpandError::PastPlainLen { plain_len };
        let mut rest = blocks.get(block_at..).ok_or(ExpandError::Truncated)?;
        let literal_len = read_varint(&mut rest)?;
        let literal_at = blocks.len() - rest.len();
        if literal_len > plain_len - plain_at {
            return Err(past);
        }
        let mut rest = rest.get(literal_len..).ok_or(ExpandError::Truncated)?;
        let mut plain_span = literal_len;
        // The last block has no reference.
        if plain_at + literal_len < plain_len {
            // A cast that loses nothing: `read_varint` returns values below 2³².
            let reference = read_varint(&mut rest)? as u32;
            match reference & 3 {
                0 if reference == 0 => {}
                PLAIN_OFFSET | TABLE_INDEX if KEY_LEN <= plain_len - plain_at - literal_len => {
                    plain_span += KEY_LEN;
                }
                PLAIN_OFFSET | TABLE_INDEX => return Err(past),
                _ => return Err(ExpandError::UnknownReference(reference)),
            }
        }
        Ok(Self {
            literal_at,
            literal_len,
            plain_span,
            end: blocks.len() - rest.len(),
        })
    }
}

/// Writes `value` as a varint of exactly `out.len()` bytes, padded with continuation
/// bits: a reader takes it as the minimal one.
fn write_padded_varint(value: usize, out: &mut [u8]) {
    debug_assert!(
        value.checked_shr(7 * out.len() as u32).unwrap_or(0) == 0,
        "{value} needs more than {} varint bytes",
        out.len()
    );
    let last = out.len() - 1;
    for (byte_index, byte) in out.iter_mut().enumerate() {
        // A cast that keeps the seven bits wanted.
        let bits = (value >> (7 * byte_index)) as u8 & 0x7f;
        *byte = if byte_index == last {
            bits
        } else {
            bits | 0x80
        };
    }
}

#[cfg(test)]
mod tests;
