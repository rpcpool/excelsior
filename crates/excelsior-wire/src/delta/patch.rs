//! Data patches: an account's data written as the bytes that changed from an earlier
//! version of it, the base.
//!
//! # Layout
//!
//! A sequence of groups, each a run of the base's bytes kept, then a literal:
//!
//! ```text
//! patch = group*
//! group:
//! ┌──────────────┬──────────────┬─────────────────────┐
//! │ keep_len     │ literal_len  │ literal             │
//! │ varint       │ varint       │ literal_len bytes   │
//! └──────────────┴──────────────┴─────────────────────┘
//! ```
//!
//! Rebuilding writes `data_len` bytes, front to back: each group copies `keep_len` bytes
//! of the base, from the same offset, then its literal, which stands in for the base's
//! bytes at those offsets; after the last group, the base's bytes up to `data_len`. A
//! longer version carries its new tail as a literal; a shorter one ends sooner. Copying
//! past the base's end, or writing past `data_len`, makes the patch malformed.
//!
//! Each varint is LEB128, at most 5 bytes and not necessarily minimal: the writer pads
//! every `literal_len` to 4 bytes, so it can reserve the field before it knows the
//! literal's length.
//!
//! # What the writer leaves out
//!
//! Only whole [`CHUNK`]s of 16 bytes, aligned to the data's start, equal to the base's
//! bytes at the same offset. A literal can then hold up to 15 unchanged bytes on each
//! side of a change, and the comparison is one pass of aligned 16-byte loads.
//!
//! # Writing and applying
//!
//! | Goal | Call |
//! |---|---|
//! | Diff against a base in one slice | [`Patcher::diff`], [`Patcher::diff_and_copy`] |
//! | Diff against a base in pieces, such as a chain of fixed-size buffers | [`Patcher::diff_pieces`] |
//! | Rebuild the data into a buffer of its own, and optionally a second one | [`Patch::apply`] |
//! | Rebuild the data over the base, in the buffer that holds it | [`Patch::apply_in_place`] |
//! | Write only the literals into storage of the caller's own | [`Patch::groups`] |
//!
//! A diff over a base in pieces writes the same patch as [`Patcher::diff`] over the
//! pieces joined. Every non-empty piece but the last is a whole number of [`CHUNK`]s,
//! so no chunk lies across two pieces.

use std::iter::{Filter, Fuse, Peekable};

use thiserror::Error;

use crate::{
    MAX_SERVER_FRAME,
    group::{GroupWriter, LITERAL_LEN_WIDTH, VarintError, read_varint, varint_len},
};

/// Bytes the writer compares with the base at a time: a run kept or a literal is a
/// whole number of them, but for the data's last bytes.
pub const CHUNK: usize = 16;

/// The longest data a patch rebuilds: what a server frame carries.
pub const MAX_DATA_LEN: usize = MAX_SERVER_FRAME;

/// Bytes the writer compares, then copies, at a time: small enough that the copy reads
/// them back from the L1 cache, so the data is read once from memory.
const COPY_BLOCK: usize = 4096;

// A copy block starts on a chunk boundary, so only the data's last chunk is partial.
const _: () = assert!(COPY_BLOCK.is_multiple_of(CHUNK));

/// What [`Patcher`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diff {
    /// The patch, at most the limit the [`Patcher`] was given.
    Patch {
        /// The patch's length: the bytes of the output to send.
        patch_len: usize,
    },
    /// The patch would have been longer than the limit; the output holds nothing
    /// usable. A copy asked for is complete all the same.
    PastLimit,
}

/// Why a patch couldn't be written: each a caller's mistake, never the data's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PatchWriteError {
    /// The data is longer than [`MAX_DATA_LEN`].
    #[error("data of {len} bytes past the {max}-byte limit")]
    TooLong {
        /// The data's length.
        len: usize,
        /// [`MAX_DATA_LEN`].
        max: usize,
    },
    /// The output is shorter than the patch's limit.
    #[error("patch buffer of {got} bytes for a limit of {needed}")]
    BufferTooShort {
        /// The limit.
        needed: usize,
        /// The buffer's length.
        got: usize,
    },
    /// The copy's destination isn't the data's length.
    #[error("copy destination of {got} bytes for {expected} bytes of data")]
    CopyLen {
        /// The data's length.
        expected: usize,
        /// The destination's length.
        got: usize,
    },
    /// A piece of the base, followed by a non-empty one, isn't a whole number of
    /// [`CHUNK`]s.
    #[error("base piece at offset {piece_start} of {piece_len} bytes, not whole 16-byte chunks")]
    PieceLen {
        /// The piece's offset in the base.
        piece_start: usize,
        /// The piece's length.
        piece_len: usize,
    },
}

/// Writes the patch of some data against a base into a buffer, and copies the data
/// into a destination in the same pass when asked.
///
/// It stops writing the patch once it would pass a limit the caller gives (past it the
/// whole data is cheaper to send), and goes on copying.
///
/// # Examples
///
/// ```ignore
/// let patcher = Patcher::new(&mut scratch, data.len() / 2)?;
/// match patcher.diff_and_copy(base, data, &mut kept[..data.len()])? {
///     Diff::Patch { patch_len } => send_patch(&scratch[..patch_len]),
///     Diff::PastLimit => send_whole(data),
/// }
///
/// // A base kept in a chain of 4 KiB units, every unit full but the last.
/// let patcher = Patcher::new(&mut scratch, scratch.len())?;
/// let diff = patcher.diff_pieces(units.iter().map(|unit| &unit[..]), data)?;
/// ```
#[derive(Debug)]
pub struct Patcher<'a> {
    /// Writes the groups into the output.
    groups: GroupWriter<'a>,
    /// The longest patch wanted.
    max_patch_len: usize,
}

/// Where a [`Patcher`]'s pass stands between two chunks.
#[derive(Debug, Clone, Copy, Default)]
struct Scan {
    /// Unchanged bytes since the last literal, not written yet: the next group's
    /// `keep_len`.
    keep_run: usize,
    /// Whether a group is open, its literal still growing.
    in_literal: bool,
}

impl<'a> Patcher<'a> {
    /// Starts a patch.
    ///
    /// # Arguments
    ///
    /// * `out` - Where the patch goes, at least `max_patch_len` bytes.
    /// * `max_patch_len` - The longest patch wanted.
    ///
    /// # Returns
    ///
    /// The [`Patcher`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::BufferTooShort`] if `out` is shorter than
    /// `max_patch_len`.
    pub fn new(out: &'a mut [u8], max_patch_len: usize) -> Result<Self, PatchWriteError> {
        if out.len() < max_patch_len {
            return Err(PatchWriteError::BufferTooShort {
                needed: max_patch_len,
                got: out.len(),
            });
        }
        Ok(Self {
            groups: GroupWriter::new(out, 0),
            max_patch_len,
        })
    }

    /// Writes the patch of `data` against `base`.
    ///
    /// # Arguments
    ///
    /// * `base` - The earlier version, of any length.
    /// * `data` - The new version, at most [`MAX_DATA_LEN`].
    ///
    /// # Returns
    ///
    /// The patch's length, or [`Diff::PastLimit`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::TooLong`] past [`MAX_DATA_LEN`].
    pub fn diff(self, base: &[u8], data: &[u8]) -> Result<Diff, PatchWriteError> {
        self.write([base], data, None)
    }

    /// Writes the patch of `data` against a base given as `base_pieces`, in order: the
    /// same patch as [`Patcher::diff`] over the pieces joined.
    ///
    /// Every piece followed by a non-empty one must be a whole number of [`CHUNK`]s;
    /// the last may be of any length, and empty pieces are skipped. The base ends at the
    /// iterator's first `None`, even if it would yield again. The pieces are
    /// read as the diff reaches their offsets: once the patch passes its limit, or past
    /// the data's length, the rest are neither read nor checked.
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::TooLong`] past [`MAX_DATA_LEN`], or
    /// [`PatchWriteError::PieceLen`] when the diff reaches a piece that is followed by
    /// a non-empty one and isn't whole chunks; the output then holds nothing usable.
    pub fn diff_pieces<'b>(
        self,
        base_pieces: impl IntoIterator<Item = &'b [u8]>,
        data: &[u8],
    ) -> Result<Diff, PatchWriteError> {
        self.write(base_pieces, data, None)
    }

    /// Writes the patch of `data` against `base`, and copies `data` into `copy` in the
    /// same pass.
    ///
    /// # Arguments
    ///
    /// * `base` - The earlier version, of any length.
    /// * `data` - The new version, at most [`MAX_DATA_LEN`].
    /// * `copy` - Exactly `data.len()` bytes: all of them are written, even when the
    ///   patch passes its limit.
    ///
    /// # Returns
    ///
    /// The patch's length, or [`Diff::PastLimit`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::TooLong`] past [`MAX_DATA_LEN`], or
    /// [`PatchWriteError::CopyLen`] if `copy` isn't `data`'s length; nothing is written.
    pub fn diff_and_copy(
        self,
        base: &[u8],
        data: &[u8],
        copy: &mut [u8],
    ) -> Result<Diff, PatchWriteError> {
        if copy.len() != data.len() {
            return Err(PatchWriteError::CopyLen {
                expected: data.len(),
                got: copy.len(),
            });
        }
        self.write([base], data, Some(copy))
    }

    /// The one pass: compares each [`COPY_BLOCK`] of `data` with the base in
    /// `base_pieces` while the patch is within its limit, then copies the block into
    /// `copy`, when given (exactly `data`'s length).
    ///
    /// # Errors
    ///
    /// As [`Patcher::diff_pieces`].
    fn write<'b>(
        mut self,
        base_pieces: impl IntoIterator<Item = &'b [u8]>,
        data: &[u8],
        mut copy: Option<&mut [u8]>,
    ) -> Result<Diff, PatchWriteError> {
        if data.len() > MAX_DATA_LEN {
            return Err(PatchWriteError::TooLong {
                len: data.len(),
                max: MAX_DATA_LEN,
            });
        }
        let mut base = BasePieces::new(base_pieces)?;
        let mut scan = Scan::default();
        let mut within = true;
        let mut block_start = 0;
        while block_start < data.len() {
            let block_end = (block_start + COPY_BLOCK).min(data.len());
            if within {
                let block = &data[block_start..block_end];
                within = self.scan_block(&mut scan, &mut base, block, block_start)?;
            }
            match copy.as_deref_mut() {
                // The block was just compared, so it is read back from the cache.
                Some(copy) => {
                    copy[block_start..block_end].copy_from_slice(&data[block_start..block_end])
                }
                None if !within => break,
                None => {}
            }
            block_start = block_end;
        }
        if !within {
            return Ok(Diff::PastLimit);
        }
        self.groups.close_group();
        Ok(Diff::Patch {
            patch_len: self.groups.len(),
        })
    }

    /// Compares `block`, the data's bytes from offset `block_start` (a chunk boundary),
    /// with the base, one span per piece of the base it covers.
    ///
    /// Returns `false` once a chunk wouldn't fit within the limit, the patch then left
    /// unfinished.
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::PieceLen`] for a piece followed by another that isn't
    /// whole chunks.
    fn scan_block<'b, I: Iterator<Item = &'b [u8]>>(
        &mut self,
        scan: &mut Scan,
        base: &mut BasePieces<'b, I>,
        block: &[u8],
        block_start: usize,
    ) -> Result<bool, PatchWriteError> {
        let mut span_start = 0;
        while span_start < block.len() {
            let (base_rest, last) = base.from(block_start + span_start)?;
            // A piece followed by another is whole chunks, and the span starts on a
            // chunk boundary, so a span cut at the piece's end ends on one too: no
            // chunk lies across two pieces. The last piece takes the whole block.
            let span_end = if last {
                block.len()
            } else {
                block.len().min(span_start + base_rest.len())
            };
            if !self.scan_span(scan, base_rest, &block[span_start..span_end]) {
                return Ok(false);
            }
            span_start = span_end;
        }
        Ok(true)
    }

    /// Compares `span`, data starting on a chunk boundary, with `base`, the base's bytes
    /// from the same offset, chunk by chunk, writing the chunks that differ into
    /// literals. Only `span`'s last chunk may be partial.
    ///
    /// Returns `false` once a chunk wouldn't fit within the limit, the patch then left
    /// unfinished.
    fn scan_span(&mut self, scan: &mut Scan, base: &[u8], span: &[u8]) -> bool {
        let (chunks, tail) = span.as_chunks::<CHUNK>();
        for (chunk_index, chunk) in chunks.iter().enumerate() {
            let at = chunk_index * CHUNK;
            // A fixed-size comparison: two 8-byte loads, or one vector load, a side.
            let same = base.get(at..).and_then(<[u8]>::first_chunk) == Some(chunk);
            if !self.take_chunk(scan, same, chunk) {
                return false;
            }
        }
        if tail.is_empty() {
            return true;
        }
        let at = span.len() - tail.len();
        let same = base.get(at..span.len()) == Some(tail);
        self.take_chunk(scan, same, tail)
    }

    /// Adds one chunk to the patch: to the run kept if it is unchanged, to a literal if
    /// not.
    ///
    /// # Arguments
    ///
    /// * `scan` - Where the pass stands; updated.
    /// * `same` - Whether the chunk equals the base's bytes at its offset.
    /// * `chunk` - The chunk's bytes.
    ///
    /// # Returns
    ///
    /// `true` if it fit within the limit; `false` if it didn't, nothing written.
    fn take_chunk(&mut self, scan: &mut Scan, same: bool, chunk: &[u8]) -> bool {
        if same {
            if scan.in_literal {
                self.groups.close_group();
                scan.in_literal = false;
            }
            scan.keep_run += chunk.len();
            return true;
        }
        let needed = if scan.in_literal {
            chunk.len()
        } else {
            varint_len(scan.keep_run as u64) + LITERAL_LEN_WIDTH + chunk.len()
        };
        if self.groups.len() + needed > self.max_patch_len {
            return false;
        }
        if !scan.in_literal {
            self.groups.open_group(scan.keep_run);
            scan.keep_run = 0;
            scan.in_literal = true;
        }
        self.groups.copy_literal(chunk);
        true
    }
}

/// The pieces of a base, the empty ones left out, and none read after the first `None`.
type NonEmptyPieces<'b, I> = Peekable<Filter<Fuse<I>, fn(&&'b [u8]) -> bool>>;

/// The base of a [`Patcher`]'s diff, read piece by piece as the diff moves through the
/// data.
struct BasePieces<'b, I: Iterator<Item = &'b [u8]>> {
    /// The pieces after `piece`, the empty ones left out: a piece followed only by
    /// empty ones is the last.
    rest: NonEmptyPieces<'b, I>,
    /// The piece holding the offsets the diff reads now; empty when there is none.
    piece: &'b [u8],
    /// Offset of `piece`'s first byte in the base.
    piece_start: usize,
}

impl<'b, I: Iterator<Item = &'b [u8]>> BasePieces<'b, I> {
    /// Takes the first of `base_pieces`, none being an empty base.
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::PieceLen`] if the first piece is followed by another
    /// and isn't whole chunks.
    fn new(
        base_pieces: impl IntoIterator<Item = &'b [u8], IntoIter = I>,
    ) -> Result<Self, PatchWriteError> {
        let not_empty: fn(&&'b [u8]) -> bool = |piece| !piece.is_empty();
        // Fused: an iterator may yield again after `None`, which would read as more base.
        let mut rest = base_pieces.into_iter().fuse().filter(not_empty).peekable();
        let piece = rest.next().unwrap_or_default();
        let mut base = Self {
            rest,
            piece,
            piece_start: 0,
        };
        base.check()?;
        Ok(base)
    }

    /// Returns the base's bytes from offset `at` to the end of the piece holding it
    /// (empty past the base's end), and whether that piece is the last. `at` never goes
    /// back between calls.
    ///
    /// # Errors
    ///
    /// Returns [`PatchWriteError::PieceLen`] if a piece it moves to is followed by
    /// another and isn't whole chunks.
    fn from(&mut self, at: usize) -> Result<(&'b [u8], bool), PatchWriteError> {
        while at >= self.piece_start + self.piece.len() {
            let Some(next) = self.rest.next() else {
                break;
            };
            self.piece_start += self.piece.len();
            self.piece = next;
            self.check()?;
        }
        let last = self.rest.peek().is_none();
        // `piece_start` never passes `at`: a piece is left only once `at` is past its end.
        let bytes = self.piece.get(at - self.piece_start..).unwrap_or_default();
        Ok((bytes, last))
    }

    /// Checks that the current piece is whole chunks, if another follows it.
    fn check(&mut self) -> Result<(), PatchWriteError> {
        if self.rest.peek().is_some() && !self.piece.len().is_multiple_of(CHUNK) {
            return Err(PatchWriteError::PieceLen {
                piece_start: self.piece_start,
                piece_len: self.piece.len(),
            });
        }
        Ok(())
    }
}

/// Why a patch couldn't be applied: it is malformed, or doesn't fit its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PatchError {
    /// A run kept, or the rest after the last group, copies past the base's end.
    #[error("patch copies past its base's {base_len} bytes")]
    PastBaseEnd {
        /// The base's length.
        base_len: usize,
    },
    /// A group writes past `data_len`.
    #[error("patch writes past its data length of {data_len}")]
    PastDataLen {
        /// The data's length.
        data_len: usize,
    },
    /// The patch ends inside a varint or a literal.
    #[error("patch cut short")]
    Truncated,
    /// A varint is longer than 5 bytes, or past `u32`.
    #[error("patch with a malformed varint")]
    BadVarint,
}

/// A patch's bytes, read and checked against its base as it is applied.
///
/// # Examples
///
/// ```ignore
/// let mut account = alloc(data_len)?;
/// Patch::new(data_patch).apply(base, &mut account, Some(&mut kept[..data_len]))?;
///
/// // The block holds the base in its first `base_len` bytes, grown to `data_len` first.
/// Patch::new(data_patch).apply_in_place(&mut block, base_len, data_len)?;
/// let data = &block[..data_len];
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Patch<'a> {
    /// The groups.
    groups: &'a [u8],
}

impl<'a> Patch<'a> {
    /// Wraps a patch's bytes; nothing is read until it is applied, or its groups read.
    pub fn new(groups: &'a [u8]) -> Self {
        Self { groups }
    }

    /// Rebuilds the data from the base, into one or two destinations in one pass: the
    /// base is read once.
    ///
    /// The whole patch is checked before anything is written, so on an error both
    /// destinations are as they were.
    ///
    /// # Arguments
    ///
    /// * `base` - The version the patch was made against.
    /// * `first` - Where the data goes, exactly its length, `data_len`.
    /// * `second` - A second destination of the same length, if any.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every destination holds the data.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::Truncated`] or [`PatchError::BadVarint`] for a group that
    /// doesn't parse, [`PatchError::PastDataLen`] for one that writes past `data_len`,
    /// or [`PatchError::PastBaseEnd`] for bytes copied past the base's end.
    ///
    /// # Panics
    ///
    /// Panics if `second` isn't `first`'s length.
    pub fn apply(
        &self,
        base: &[u8],
        first: &mut [u8],
        mut second: Option<&mut [u8]>,
    ) -> Result<(), PatchError> {
        let data_len = first.len();
        if let Some(second) = &second {
            assert_eq!(second.len(), data_len, "two destinations of one length");
        }
        self.walk(base, data_len, |_, _| {})?;
        // Checked above, so this walk finds no error: it writes every byte, in order.
        self.walk(base, data_len, |at, bytes| {
            let span = at..at + bytes.len();
            first[span.clone()].copy_from_slice(bytes);
            if let Some(second) = second.as_deref_mut() {
                second[span].copy_from_slice(bytes);
            }
        })
    }

    /// Rebuilds the data in `buffer`, which holds the base in its first `base_len`
    /// bytes: afterwards its first `data_len` bytes are the data, as [`Patch::apply`]
    /// would write it.
    ///
    /// Only the literals are written: a run kept, and the base's rest after the last
    /// group, are already at their offsets. The bytes past `data_len` are not part of
    /// the result. When the data is longer than the base, grow the buffer to `data_len`
    /// first; the patch writes every byte past `base_len`. The whole patch is checked
    /// before anything is written, so on an error `buffer` is as it was.
    ///
    /// # Errors
    ///
    /// As [`Patch::apply`].
    ///
    /// # Panics
    ///
    /// Panics if `buffer` is shorter than `base_len` or `data_len`.
    pub fn apply_in_place(
        &self,
        buffer: &mut [u8],
        base_len: usize,
        data_len: usize,
    ) -> Result<(), PatchError> {
        assert!(
            base_len <= buffer.len() && data_len <= buffer.len(),
            "a buffer of {} bytes holds a base of {base_len} and data of {data_len}",
            buffer.len()
        );
        for group in self.groups(base_len, data_len)? {
            let literal_end = group.data_offset + group.literal.len();
            buffer[group.data_offset..literal_end].copy_from_slice(group.literal);
        }
        Ok(())
    }

    /// Checks the whole patch against a base of `base_len` bytes and data of `data_len`
    /// bytes, then returns its groups, in order, for a caller that keeps the data in
    /// storage of its own.
    ///
    /// The data is the base, at the same offsets, but for each group's literal, cut or
    /// grown to `data_len`: the kept runs and the base's rest after the last group need
    /// no write.
    ///
    /// # Errors
    ///
    /// As [`Patch::apply`]; checked before the first group is returned.
    pub fn groups(&self, base_len: usize, data_len: usize) -> Result<PatchGroups<'a>, PatchError> {
        let reader = GroupReader::new(self.groups, base_len, data_len);
        reader.clone().try_for_each(|group| group.map(drop))?;
        Ok(PatchGroups { reader })
    }

    /// Walks the patch, handing each span of the rebuilt data to `put`, in order: a run
    /// of the base, a literal, and finally the base's rest.
    ///
    /// # Arguments
    ///
    /// * `base` - The version the patch was made against.
    /// * `data_len` - The rebuilt data's length.
    /// * `put` - Called with each span's offset in the data and its bytes; together the
    ///   spans cover exactly `data_len` bytes, once a walk returns `Ok`.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the patch is well formed for this base and length.
    ///
    /// # Errors
    ///
    /// As [`Patch::apply`]; `put` may have been called for the spans before the error.
    fn walk(
        &self,
        base: &[u8],
        data_len: usize,
        mut put: impl FnMut(usize, &[u8]),
    ) -> Result<(), PatchError> {
        let mut written = 0;
        for group in GroupReader::new(self.groups, base.len(), data_len) {
            let group = group?;
            // The reader checked the run kept ends within the base.
            put(written, &base[written..group.data_offset]);
            put(group.data_offset, group.literal);
            written = group.data_offset + group.literal.len();
        }
        if written < data_len {
            // The reader, at the patch's end, checked the base reaches `data_len`.
            put(written, &base[written..data_len]);
        }
        Ok(())
    }
}

/// One group of a [`Patch`], placed in the rebuilt data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchGroup<'a> {
    /// Bytes of the base kept before the literal, at the same offsets: the data's bytes
    /// from `data_offset - keep_len` up to `data_offset`.
    pub keep_len: usize,
    /// Offset of the literal's first byte in the rebuilt data.
    pub data_offset: usize,
    /// The bytes that stand in for the base's from `data_offset` on.
    pub literal: &'a [u8],
}

/// The groups of a checked [`Patch`], in order, from [`Patch::groups`].
///
/// # Examples
///
/// ```ignore
/// for group in Patch::new(patch).groups(base_len, data_len)? {
///     write_at(group.data_offset, group.literal);
/// }
/// ```
#[derive(Debug, Clone)]
pub struct PatchGroups<'a> {
    /// Reads the groups; it found no error when [`Patch::groups`] read them all.
    reader: GroupReader<'a>,
}

impl<'a> Iterator for PatchGroups<'a> {
    type Item = PatchGroup<'a>;

    fn next(&mut self) -> Option<PatchGroup<'a>> {
        // `Patch::groups` read this patch to its end without an error, so none comes.
        self.reader.next()?.ok()
    }
}

/// Reads a patch's groups one by one, each checked against the base's and the data's
/// lengths in the order [`Patch::apply`] documents. It ends after an error, and at the
/// patch's end it checks the base's rest reaches `data_len`.
#[derive(Debug, Clone)]
struct GroupReader<'a> {
    /// The groups not read yet.
    input: &'a [u8],
    /// The base's length.
    base_len: usize,
    /// The rebuilt data's length.
    data_len: usize,
    /// Bytes of the data the groups read so far rebuild.
    written: usize,
    /// Whether it returned an error or found the patch's end.
    finished: bool,
}

impl<'a> GroupReader<'a> {
    fn new(input: &'a [u8], base_len: usize, data_len: usize) -> Self {
        Self {
            input,
            base_len,
            data_len,
            written: 0,
            finished: false,
        }
    }

    /// Reads the next group, or checks the base's rest at the patch's end (`None` once
    /// it holds).
    fn read(&mut self) -> Option<Result<PatchGroup<'a>, PatchError>> {
        if self.input.is_empty() {
            // After the last group, the base's bytes up to `data_len`.
            let rest_past_base = self.written < self.data_len && self.data_len > self.base_len;
            return rest_past_base.then_some(Err(PatchError::PastBaseEnd {
                base_len: self.base_len,
            }));
        }
        Some(self.read_group())
    }

    /// Reads one group from a non-empty input.
    fn read_group(&mut self) -> Result<PatchGroup<'a>, PatchError> {
        let past_data = PatchError::PastDataLen {
            data_len: self.data_len,
        };
        let keep_len = read_patch_varint(&mut self.input)?;
        let data_offset = self.written + keep_len;
        if data_offset > self.data_len {
            return Err(past_data);
        }
        if data_offset > self.base_len {
            return Err(PatchError::PastBaseEnd {
                base_len: self.base_len,
            });
        }
        let literal_len = read_patch_varint(&mut self.input)?;
        let (literal, rest) = self
            .input
            .split_at_checked(literal_len)
            .ok_or(PatchError::Truncated)?;
        if data_offset + literal_len > self.data_len {
            return Err(past_data);
        }
        self.input = rest;
        self.written = data_offset + literal_len;
        Ok(PatchGroup {
            keep_len,
            data_offset,
            literal,
        })
    }
}

impl<'a> Iterator for GroupReader<'a> {
    type Item = Result<PatchGroup<'a>, PatchError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let item = self.read();
        if !matches!(item, Some(Ok(_))) {
            self.finished = true;
        }
        item
    }
}

/// Reads a group's varint, as a patch error.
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
/// Returns [`PatchError::Truncated`] if the bytes end inside it, or
/// [`PatchError::BadVarint`] if it is longer than 5 bytes or past `u32`.
fn read_patch_varint(input: &mut &[u8]) -> Result<usize, PatchError> {
    read_varint(input).map_err(|error| match error {
        VarintError::Truncated => PatchError::Truncated,
        VarintError::Bad => PatchError::BadVarint,
    })
}

#[cfg(test)]
mod tests;
