//! What excelsior's protocol puts on the wire, whatever the codec: the preamble, the frame
//! header, the two frames with a fixed binary layout, the [`hello`] and the [`terminal`],
//! the [`zle`] and [`keys`] transforms of a data frame's payload, and the [`delta`]
//! patches of account data.
//!
//! The server and its clients share this crate. Only a data frame's payload belongs to a
//! codec.
//!
//! # Framing
//!
//! A client opens with the 4-byte [`PREAMBLE`]. After it, in both directions, each frame is
//! an 8-byte header, then its payload ([`parse_header`]):
//!
//! ```text
//!  0                4            6          7          8
//! ┌────────────────┬────────────┬──────────┬──────────┐
//! │ len            │ flags      │ kind     │ reserved │
//! │ u32 LE         │ u16 LE     │ u8       │ u8: 0    │
//! └────────────────┴────────────┴──────────┴──────────┘
//! ```
//!
//! Read as one little-endian `u64`, the header holds the length in bits 0–31, the flags
//! in bits 32–47, the kind in bits 48–55 and the reserved byte in bits 56–63.
//! [`ZLE_FLAG`], [`KEYS_FLAG`] and [`FrameKind::header_bits`] are values of that `u64`.
//!
//! * **kind**, the frame's [`FrameKind`]:
//!   * [`FrameKind::Data`] (0), both ways: one message of the codec.
//!   * [`FrameKind::Terminal`] (1), server to client only: the connection ends, with an
//!     [`ErrorCode`] and a message, in a fixed binary layout no codec is needed for (see
//!     [`terminal`]).
//!   * [`FrameKind::Hello`] (2), client to server only, exactly once, right after the
//!     preamble: the protocol version, the token and the client's name, in a fixed binary
//!     layout (see [`hello`]).
//!   * [`FrameKind::DeltaRelease`] (3), server to client only: delta entries the session
//!     frees, in a fixed binary layout (see [`delta::release`]).
//!   * [`FrameKind::AccountDelta`] (4), server to client only: an account write as its
//!     data whole or a patch of the data the session's delta entry holds, which the client
//!     expands into exactly the payload of a plain data frame (see [`delta::frame`]).
//!   * [`FrameKind::KeyTable`] (5), server to client only: entries of the session's key
//!     table, which a KEYS frame's table references name (see [`key_table`]).
//!   * [`FrameKind::AccountEntry`] (6), server to client only: an account write as the
//!     whole plain payload or a patch of the last one the session was sent for its entry
//!     (see [`delta::entry`]).
//! * **ZLE**, bit 0 of the flags: the payload is ZLE-compressed ([`zle`]); decompressed, it
//!   is exactly the payload of a plain frame of the same kind. Only a data, an account
//!   delta or an account entry frame from the server may set it.
//! * **KEYS**, bit 1 of the flags: the payload's repeated 32-byte fields go as references
//!   ([`keys`]); expanded, it is exactly the payload of a plain data frame. Only a data
//!   frame from the server may set it, and never with ZLE.
//! * **Every other flag, and the reserved byte,** must be 0.
//! * **len**: the payload's length on the wire, compressed if ZLE is set, with its
//!   references if KEYS is.
//!
//! A frame of any other kind, with a reserved bit set, with ZLE or KEYS on a frame that
//! can't carry it, or with both, is a protocol error. After its hello, a client sends only
//! plain data frames ([`parse_data_header`]).

pub mod delta;
mod group;
pub mod hello;
pub mod key_table;
pub mod keys;
pub mod terminal;
pub mod zle;

use thiserror::Error;

pub use self::{
    delta::entry::{
        AccountEntry, AccountEntryError, AccountEntryHeader, ENTRY_FRAME_HEADER_LEN, EntryBody,
        MAX_ENTRIES, MAX_ENTRY_PAYLOAD,
    },
    delta::frame::{
        AccountDelta, AccountDeltaError, AccountDeltaHeader, DELTA_FIXED_LEN, DeltaTail,
        MAX_DELTA_DATA_LEN,
    },
    delta::release::{DeltaRelease, DeltaReleaseError, MAX_DELTA_RELEASE_PAYLOAD},
    hello::{Hello, HelloError, MAX_CLIENT_NAME, MAX_HELLO_FRAME, MAX_HELLO_PAYLOAD, MAX_TOKEN},
    key_table::{KeyTableError, KeyTableFrame, MAX_KEY_TABLE_ENTRIES, MAX_KEY_TABLE_PAYLOAD},
    terminal::{ErrorCode, MAX_TERMINAL_FRAME, MAX_TERMINAL_MESSAGE, Terminal, TerminalError},
};

/// What a client sends first: ASCII `EXC` and the framing's version, which covers the frame
/// header and the [`Hello`] layout. It changes only if they do; the protocol version is in
/// the [`Hello`].
pub const PREAMBLE: [u8; 4] = *b"EXC1";

/// The protocol version a [`Hello`] must carry.
pub const PROTOCOL_VERSION: u16 = 1;

/// Bytes of a frame header.
pub const HEADER_LEN: usize = 8;

/// The longest payload of a frame the server sends, and the longest a ZLE frame
/// decompresses to.
pub const MAX_SERVER_FRAME: usize = 16 << 20;

/// The longest payload length a frame header can carry: its 32 length bits.
pub const MAX_FRAME_LEN: usize = LEN_MASK as usize;

/// The flag that marks a frame's payload ZLE-compressed (bit 0 of the flags), as it sits
/// in the header read as a little-endian `u64`: OR-ed into the header of a plain frame,
/// it gives the header of a compressed one of the same length.
pub const ZLE_FLAG: u64 = 1 << FLAGS_SHIFT;

/// The flag that marks a data frame's payload as written with key references (bit 1 of
/// the flags), as it sits in the header read as a little-endian `u64`: OR-ed into the
/// header of a plain data frame, it gives the header of a KEYS one of the same length.
pub const KEYS_FLAG: u64 = 1 << (FLAGS_SHIFT + 1);

/// Where the flags start in a frame header read as a little-endian `u64`: after the 32
/// length bits.
const FLAGS_SHIFT: u32 = 32;

/// Where the kind's byte starts in a frame header read as a little-endian `u64`: after
/// the 16 flag bits.
const KIND_SHIFT: u32 = 48;

/// Mask of the length bits of a frame header.
const LEN_MASK: u64 = (1 << FLAGS_SHIFT) - 1;

/// Mask of the kind's byte of a frame header.
const KIND_MASK: u64 = 0xFF << KIND_SHIFT;

/// Mask of the bits of a frame header that must be 0: every flag but ZLE and KEYS, and
/// the reserved byte.
const RESERVED_MASK: u64 = !(LEN_MASK | ZLE_FLAG | KEYS_FLAG | KIND_MASK);

/// What a frame holds, from the kind's byte of its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    /// One message of the codec.
    Data,
    /// The connection's last frame: an [`ErrorCode`] and a message ([`Terminal`]).
    Terminal,
    /// A client's first frame: its protocol version, token and name ([`Hello`]).
    Hello,
    /// Delta entries the session frees ([`DeltaRelease`]).
    DeltaRelease,
    /// An account write, its data whole or patched against the session's delta entry
    /// ([`AccountDelta`]).
    AccountDelta,
    /// Entries of the session's key table ([`KeyTableFrame`]).
    KeyTable,
    /// An account write, whole or patched against the session's entry ([`AccountEntry`]).
    AccountEntry,
}

impl FrameKind {
    /// The kind's byte in the header: 0 for [`FrameKind::Data`], 1 for
    /// [`FrameKind::Terminal`], 2 for [`FrameKind::Hello`], 3 for
    /// [`FrameKind::DeltaRelease`], 4 for [`FrameKind::AccountDelta`], 5 for
    /// [`FrameKind::KeyTable`], 6 for [`FrameKind::AccountEntry`].
    pub const fn byte(self) -> u8 {
        match self {
            FrameKind::Data => 0,
            FrameKind::Terminal => 1,
            FrameKind::Hello => 2,
            FrameKind::DeltaRelease => 3,
            FrameKind::AccountDelta => 4,
            FrameKind::KeyTable => 5,
            FrameKind::AccountEntry => 6,
        }
    }

    /// The kind as it sits in a frame header read as a little-endian `u64`, its byte in
    /// bits 48–55: OR-ed with a payload's length, it gives the header of a plain frame of
    /// this kind.
    pub const fn header_bits(self) -> u64 {
        (self.byte() as u64) << KIND_SHIFT
    }
}

/// A frame header, read by [`parse_header`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// What the frame holds.
    pub kind: FrameKind,
    /// Whether the payload is ZLE-compressed ([`zle`]); only ever on a
    /// [`FrameKind::Data`], [`FrameKind::AccountDelta`] or [`FrameKind::AccountEntry`]
    /// frame.
    pub zle: bool,
    /// Whether the payload is written with key references ([`keys`]); only ever on a
    /// [`FrameKind::Data`] frame, and never with [`FrameHeader::zle`].
    pub keys: bool,
    /// The payload's length on the wire: compressed, if [`FrameHeader::zle`]; with its
    /// references, if [`FrameHeader::keys`].
    pub len: usize,
}

/// A frame header that can't be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FrameError {
    /// The header's kind byte names no [`FrameKind`].
    #[error("unknown frame kind {0}")]
    UnknownKind(u8),
    /// A frame of a kind that isn't allowed here: a client sends one hello frame, then
    /// only data frames.
    #[error("unexpected {0:?} frame")]
    UnexpectedKind(FrameKind),
    /// A flag other than ZLE and KEYS is set, or the reserved byte isn't 0; the value is
    /// those bits as they sit in the header read as a little-endian `u64`.
    #[error("frame header with reserved bits {0:#x} set")]
    ReservedBits(u64),
    /// The ZLE flag is set on a frame that can't be ZLE-compressed: any frame but a data,
    /// an account delta or an account entry frame from the server.
    #[error("ZLE-compressed {0:?} frame, which can't be compressed")]
    UnexpectedZle(FrameKind),
    /// The KEYS flag is set on a frame that can't carry key references: any frame but a
    /// data frame from the server.
    #[error("{0:?} frame with key references, which it can't carry")]
    UnexpectedKeys(FrameKind),
    /// Both the ZLE and the KEYS flag are set.
    #[error("frame both ZLE-compressed and with key references")]
    ZleWithKeys,
    /// The payload is longer than the limit for this frame.
    #[error("frame of {len} bytes exceeds the {max}-byte limit")]
    TooLong {
        /// The length in the header.
        len: usize,
        /// The limit.
        max: usize,
    },
}

/// Reads `header`, a frame header's 8 bytes, as a client reads the server's frames. `max`
/// is the longest payload accepted here, e.g. [`MAX_SERVER_FRAME`]: for a ZLE frame it
/// bounds the compressed length, and [`zle::ZlePayload::parse`] checks what it
/// decompresses to.
///
/// # Errors
///
/// Returns, in this order of checks:
///
/// * [`FrameError::UnknownKind`] if the kind's byte names no [`FrameKind`];
/// * [`FrameError::ReservedBits`] if a flag other than ZLE and KEYS is set, or the
///   reserved byte isn't 0;
/// * [`FrameError::UnexpectedZle`] for the ZLE flag on a frame other than a data, an
///   account delta or an account entry frame;
/// * [`FrameError::UnexpectedKeys`] for the KEYS flag on a frame other than a data frame;
/// * [`FrameError::ZleWithKeys`] for both flags;
/// * [`FrameError::TooLong`] past `max`.
pub fn parse_header(header: [u8; HEADER_LEN], max: usize) -> Result<FrameHeader, FrameError> {
    let value = u64::from_le_bytes(header);
    // The cast keeps the kind's byte and drops the reserved byte above it.
    let kind = match (value >> KIND_SHIFT) as u8 {
        0 => FrameKind::Data,
        1 => FrameKind::Terminal,
        2 => FrameKind::Hello,
        3 => FrameKind::DeltaRelease,
        4 => FrameKind::AccountDelta,
        5 => FrameKind::KeyTable,
        6 => FrameKind::AccountEntry,
        other => return Err(FrameError::UnknownKind(other)),
    };
    let reserved = value & RESERVED_MASK;
    if reserved != 0 {
        return Err(FrameError::ReservedBits(reserved));
    }
    let zle = value & ZLE_FLAG != 0;
    if zle
        && !matches!(
            kind,
            FrameKind::Data | FrameKind::AccountDelta | FrameKind::AccountEntry
        )
    {
        return Err(FrameError::UnexpectedZle(kind));
    }
    let keys = value & KEYS_FLAG != 0;
    if keys && kind != FrameKind::Data {
        return Err(FrameError::UnexpectedKeys(kind));
    }
    if zle && keys {
        return Err(FrameError::ZleWithKeys);
    }
    // Lossless where `usize` is 32 bits or more: the length is the header's low 32 bits.
    let len = (value & LEN_MASK) as usize;
    if len > max {
        return Err(FrameError::TooLong { len, max });
    }
    Ok(FrameHeader {
        kind,
        zle,
        keys,
        len,
    })
}

/// Reads `header`, the 8 bytes of a plain frame that must be of `kind`, and returns its
/// payload's length, at most `max`: a frame a client sends, which is never
/// ZLE-compressed nor written with key references.
///
/// # Errors
///
/// Returns any error of [`parse_header`], then [`FrameError::UnexpectedKind`] for a frame
/// of another kind, [`FrameError::UnexpectedZle`] for a ZLE one, or
/// [`FrameError::UnexpectedKeys`] for one with key references.
pub fn parse_kind_header(
    header: [u8; HEADER_LEN],
    kind: FrameKind,
    max: usize,
) -> Result<usize, FrameError> {
    match parse_header(header, max)? {
        FrameHeader { kind: got, .. } if got != kind => Err(FrameError::UnexpectedKind(got)),
        FrameHeader { zle: true, .. } => Err(FrameError::UnexpectedZle(kind)),
        FrameHeader { keys: true, .. } => Err(FrameError::UnexpectedKeys(kind)),
        FrameHeader { len, .. } => Ok(len),
    }
}

/// Reads `header`, the 8 bytes of a frame that must be a plain data frame, as every client
/// frame after the hello is, and returns its message's length, at most `max` (e.g.
/// `max_client_frame`).
///
/// # Errors
///
/// As [`parse_kind_header`]: a client never ZLE-compresses nor writes key references.
pub fn parse_data_header(header: [u8; HEADER_LEN], max: usize) -> Result<usize, FrameError> {
    parse_kind_header(header, FrameKind::Data, max)
}

/// Writes the header of a plain frame of `kind` whose payload is `len` bytes, at most
/// [`MAX_FRAME_LEN`].
///
/// # Panics
///
/// Panics if `len` doesn't fit the 32 length bits.
pub fn frame_header(kind: FrameKind, len: usize) -> [u8; HEADER_LEN] {
    assert!(len <= MAX_FRAME_LEN, "frame length past 32 bits");
    // Lossless: just checked against the 32 length bits.
    (kind.header_bits() | len as u64).to_le_bytes()
}

/// Writes the header of a plain data frame whose message is `len` bytes, at most
/// [`MAX_FRAME_LEN`].
///
/// # Panics
///
/// Panics if `len` doesn't fit the 32 length bits.
pub fn header(len: usize) -> [u8; HEADER_LEN] {
    frame_header(FrameKind::Data, len)
}

/// Writes the header of a ZLE data frame whose compressed payload is `len` bytes, at most
/// [`MAX_FRAME_LEN`].
///
/// # Panics
///
/// Panics if `len` doesn't fit the 32 length bits.
pub fn zle_header(len: usize) -> [u8; HEADER_LEN] {
    (u64::from_le_bytes(header(len)) | ZLE_FLAG).to_le_bytes()
}

/// Writes the header of a data frame with key references, its payload `len` bytes, at most
/// [`MAX_FRAME_LEN`].
///
/// # Panics
///
/// Panics if `len` doesn't fit the 32 length bits.
pub fn keys_header(len: usize) -> [u8; HEADER_LEN] {
    (u64::from_le_bytes(header(len)) | KEYS_FLAG).to_le_bytes()
}

#[cfg(test)]
mod tests;
