//! ZLE frames: a data frame's payload compressed with zero-length encoding, its long runs
//! of zeros left out, which the frame header's ZLE bit announces
//! ([`ZLE_FLAG`](crate::ZLE_FLAG)).
//!
//! ZLE is a transform of the frame's bytes, not of its message: decompressed, a ZLE
//! payload is exactly the payload of a plain data frame, and it is decoded as one. It
//! knows bytes and zero runs, nothing of the codec or of what the message holds. The runs
//! are left out and put back by the [`zle`] crate.
//!
//! # Layout
//!
//! ```text
//! ┌──────────────────┬──────────────────────────────────────┐
//! │ decompressed_len │ zle blocks                           │
//! │ u32 LE           │                                      │
//! └──────────────────┴──────────────────────────────────────┘
//!
//! block:
//! ┌────────┬───────────────┬───────────┬────────────┐
//! │ header │ [literal_ext] │ literal   │ [zero_ext] │
//! │ 1 byte │ LEB128        │ L bytes   │ LEB128     │
//! └────────┴───────────────┴───────────┴────────────┘
//!
//! header      = min(L, 15) << 4 | min(Z, 15)
//! literal_ext = L - 15, only if L >= 15
//! zero_ext    = Z - 15, only if Z >= 15
//! ```
//!
//! `L` is the literal's length and `Z` the number of zeros after it. To decompress, copy
//! each block's literal, then write its `Z` zeros; the blocks fill exactly
//! `decompressed_len` bytes, at most [`MAX_SERVER_FRAME`]. The blocks don't store that
//! length, hence the prefix: a client sizes its buffer from it, and checks the blocks
//! fill it.
//!
//! # What the compressor drops
//!
//! Only runs of at least [`MIN_ZERO_WORDS`] whole 8-byte words of zeros, aligned to the
//! start of the payload ([`::zle::compress_aligned`]): comparing whole words with zero
//! finds them cheaply, with AVX-512 where the CPU has it. Any other byte, zeros included,
//! goes in a literal. A client decompresses any blocks [`::zle::decompress`] reads,
//! whichever runs the server left out.
//!
//! A ZLE payload is never longer than [`max_compressed_len`] of its decompressed length:
//! `decompressed_len` and [`::zle::compress_bound`]'s 8 bytes, [`MAX_OVERHEAD`] in all.

use thiserror::Error;

use crate::MAX_SERVER_FRAME;

/// The fewest whole 8-byte words of zeros in a run the compressor leaves out: 2, 16
/// bytes. A run of one word costs about as much to encode as to keep.
pub const MIN_ZERO_WORDS: usize = 2;

/// The most bytes a ZLE payload adds over its decompressed length: `decompressed_len`,
/// then what [`::zle::compress_bound`] adds, the payload as one literal block with its
/// header and length extension.
pub const MAX_OVERHEAD: usize = DECOMPRESSED_LEN_BYTES + 8;

/// Bytes of `decompressed_len`, a little-endian `u32` at the front of the payload.
const DECOMPRESSED_LEN_BYTES: usize = 4;

// `decompressed_len` is a `u32`: every payload it announces must fit one.
const _: () = assert!(MAX_SERVER_FRAME <= u32::MAX as usize);

/// Returns the longest a payload can be once compressed.
///
/// # Arguments
///
/// * `decompressed_len` - The payload's length before compression.
///
/// # Returns
///
/// `decompressed_len` plus [`MAX_OVERHEAD`]: the room [`compress`] needs.
pub const fn max_compressed_len(decompressed_len: usize) -> usize {
    decompressed_len + MAX_OVERHEAD
}

/// Why a payload couldn't be compressed: each a caller's mistake, never the data's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CompressError {
    /// The payload to compress is longer than any frame decompresses to.
    #[error("payload of {len} bytes past the {max}-byte limit")]
    TooLong {
        /// The payload's length.
        len: usize,
        /// [`MAX_SERVER_FRAME`].
        max: usize,
    },
    /// The output buffer is shorter than [`max_compressed_len`] of the payload.
    #[error("output buffer of {got} bytes, {needed} needed")]
    BufferTooShort {
        /// [`max_compressed_len`] of the payload.
        needed: usize,
        /// The buffer's length.
        got: usize,
    },
}

/// Compresses a whole payload: writes `decompressed_len`, then the payload's blocks,
/// leaving out every run of at least [`MIN_ZERO_WORDS`] aligned zero words.
///
/// # Arguments
///
/// * `payload` - The bytes to compress, at most [`MAX_SERVER_FRAME`].
/// * `out` - Where the ZLE payload goes, at least [`max_compressed_len`] of the payload.
///
/// # Returns
///
/// The compressed length: the bytes of `out` written.
///
/// # Errors
///
/// Returns [`CompressError::TooLong`] past [`MAX_SERVER_FRAME`], or
/// [`CompressError::BufferTooShort`] if `out` is short; nothing is written.
pub fn compress(payload: &[u8], out: &mut [u8]) -> Result<usize, CompressError> {
    if payload.len() > MAX_SERVER_FRAME {
        return Err(CompressError::TooLong {
            len: payload.len(),
            max: MAX_SERVER_FRAME,
        });
    }
    let needed = max_compressed_len(payload.len());
    if out.len() < needed {
        return Err(CompressError::BufferTooShort {
            needed,
            got: out.len(),
        });
    }
    let (len, blocks) = out.split_at_mut(DECOMPRESSED_LEN_BYTES);
    // A cast that loses nothing: at most `MAX_SERVER_FRAME`, checked above.
    len.copy_from_slice(&(payload.len() as u32).to_le_bytes());
    // `blocks` holds at least `zle::compress_bound` of the payload, which
    // `MAX_OVERHEAD` covers (the tests check it): `compress_aligned` doesn't panic.
    let written = ::zle::compress_aligned(payload, blocks, MIN_ZERO_WORDS);
    Ok(DECOMPRESSED_LEN_BYTES + written)
}

/// Why a ZLE payload couldn't be decompressed: the frame is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DecompressError {
    /// `decompressed_len` is past [`MAX_SERVER_FRAME`].
    #[error("ZLE frame decompresses to {len} bytes, past the {max}-byte limit")]
    TooLong {
        /// `decompressed_len`.
        len: usize,
        /// [`MAX_SERVER_FRAME`].
        max: usize,
    },
    /// The payload ends inside `decompressed_len` or inside a block.
    #[error("ZLE frame cut short")]
    Truncated,
    /// A block's length extension doesn't fit 64 bits.
    #[error("ZLE frame with a length past 64 bits")]
    LengthOverflow,
    /// The blocks would write past `decompressed_len`.
    #[error("ZLE frame writes past its decompressed length of {decompressed_len}")]
    PastDecompressedLen {
        /// `decompressed_len`.
        decompressed_len: usize,
    },
    /// The blocks end before `decompressed_len` is filled.
    #[error("ZLE frame fills {written} of its {expected} bytes")]
    ShortOfDecompressedLen {
        /// The bytes the blocks fill.
        written: usize,
        /// `decompressed_len`.
        expected: usize,
    },
}

/// A ZLE payload, its `decompressed_len` read and checked: what a client's frame reader
/// decompresses into a buffer it sizes from [`ZlePayload::decompressed_len`].
///
/// # Examples
///
/// ```ignore
/// let payload = ZlePayload::parse(payload)?;
/// let mut message = alloc(payload.decompressed_len())?;
/// payload.decompress_into(&mut message)?;
/// decode(&message)
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ZlePayload<'a> {
    /// The blocks, after `decompressed_len`.
    blocks: &'a [u8],
    /// The payload's length once decompressed.
    decompressed_len: usize,
}

impl<'a> ZlePayload<'a> {
    /// Reads a ZLE payload's `decompressed_len`.
    ///
    /// # Arguments
    ///
    /// * `payload` - The frame's payload, after its header.
    ///
    /// # Returns
    ///
    /// The [`ZlePayload`], borrowing the payload.
    ///
    /// # Errors
    ///
    /// Returns [`DecompressError::Truncated`] if the payload is shorter than
    /// `decompressed_len`, or [`DecompressError::TooLong`] if `decompressed_len` is past
    /// [`MAX_SERVER_FRAME`].
    pub fn parse(payload: &'a [u8]) -> Result<Self, DecompressError> {
        let Some((len, blocks)) = payload.split_first_chunk::<DECOMPRESSED_LEN_BYTES>() else {
            return Err(DecompressError::Truncated);
        };
        let decompressed_len = u32::from_le_bytes(*len) as usize;
        if decompressed_len > MAX_SERVER_FRAME {
            return Err(DecompressError::TooLong {
                len: decompressed_len,
                max: MAX_SERVER_FRAME,
            });
        }
        Ok(Self {
            blocks,
            decompressed_len,
        })
    }

    /// Returns the payload's length once decompressed.
    ///
    /// # Returns
    ///
    /// `decompressed_len`, at most [`MAX_SERVER_FRAME`]: the buffer
    /// [`ZlePayload::decompress_into`] takes.
    pub fn decompressed_len(&self) -> usize {
        self.decompressed_len
    }

    /// Decompresses the payload: each block's literal, then its zeros.
    ///
    /// # Arguments
    ///
    /// * `dst` - Exactly [`ZlePayload::decompressed_len`] bytes, whatever they hold:
    ///   every byte is written.
    ///
    /// # Returns
    ///
    /// `Ok(())` once `dst` holds the plain payload.
    ///
    /// # Errors
    ///
    /// Returns [`DecompressError::Truncated`] for blocks cut inside one,
    /// [`DecompressError::LengthOverflow`] for a length past 64 bits,
    /// [`DecompressError::PastDecompressedLen`] for blocks that write past `dst`, or
    /// [`DecompressError::ShortOfDecompressedLen`] if they leave part of `dst` unwritten.
    /// `dst` is left partly written.
    ///
    /// # Panics
    ///
    /// Panics if `dst` isn't [`ZlePayload::decompressed_len`] bytes.
    pub fn decompress_into(&self, dst: &mut [u8]) -> Result<(), DecompressError> {
        assert_eq!(
            dst.len(),
            self.decompressed_len,
            "the buffer must be the decompressed length"
        );
        let written = ::zle::decompress(self.blocks, dst).map_err(|error| match error {
            ::zle::DecompressError::Truncated => DecompressError::Truncated,
            ::zle::DecompressError::LengthOverflow => DecompressError::LengthOverflow,
            // `dst` is exactly `decompressed_len`.
            ::zle::DecompressError::DstTooSmall => DecompressError::PastDecompressedLen {
                decompressed_len: self.decompressed_len,
            },
        })?;
        // The blocks don't store the length: a payload cut between two blocks
        // decompresses without error, to fewer bytes.
        if written != self.decompressed_len {
            return Err(DecompressError::ShortOfDecompressedLen {
                written,
                expected: self.decompressed_len,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
