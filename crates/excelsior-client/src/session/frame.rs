//! Cuts the bytes a connection receives into frames: a 64 KiB read-ahead buffer for
//! headers and small frames, and each data frame's payload read into a buffer of its
//! own, from the session's allocator: a [`BufPtr`], whatever the allocator.
//!
//! An account delta or account entry frame's payload is read the same way, into a buffer
//! of its own: the IO thread rebuilds a data frame's payload from it. A delta release
//! frame's payload too, for the IO thread to apply to the session's delta entries.
//!
//! A ZLE frame (the header's ZLE bit, see `PROTOCOL.md`) is read into a buffer of its
//! compressed length, then decompressed into a second buffer of the payload's length,
//! from the same allocator; the first is freed. A KEYS frame (the header's KEYS bit) is
//! read and expanded the same way, its table references read from the session's key
//! table. Its reader never sees either. A key table frame is read as a data frame is,
//! for the IO thread to apply to that table.

use std::{io, task::Poll};

use excelsior_wire::{
    ErrorCode, FrameError, FrameHeader, FrameKind, HEADER_LEN, MAX_DELTA_RELEASE_PAYLOAD,
    MAX_KEY_TABLE_PAYLOAD, MAX_SERVER_FRAME, MAX_TERMINAL_FRAME, Terminal,
    keys::{KeyLookup, KeysPayload, NoKeyTable},
    parse_header,
    zle::ZlePayload,
};

use crate::{
    alloc::{AllocError, BufPtr},
    error::ProtocolError,
};

/// The read-ahead buffer's size: what one read takes in at most, many small frames at
/// once.
const READ_AHEAD: usize = 64 << 10;

/// The longest terminal frame's payload.
const MAX_TERMINAL_PAYLOAD: usize = MAX_TERMINAL_FRAME - HEADER_LEN;

// A frame's length on the wire, its header included, fits a `u32`: `parse_header` refuses
// a payload past `MAX_SERVER_FRAME` (16 MiB).
const _: () = assert!(HEADER_LEN + MAX_SERVER_FRAME <= u32::MAX as usize);

/// A payload read into a buffer of its own, and the bytes its frame took on the wire.
#[derive(Debug)]
pub struct FramePayload {
    /// The payload, in a buffer of exactly its length; decompressed if it came
    /// ZLE-compressed, expanded if it came with key references.
    pub buf: BufPtr,
    /// The frame's header and payload as they came, compressed or with key references:
    /// at most [`HEADER_LEN`] + [`MAX_SERVER_FRAME`].
    pub wire_len: u32,
}

/// One frame from the server.
#[derive(Debug)]
pub enum Frame {
    /// A data frame.
    Data(FramePayload),
    /// An account delta frame: its payload unchecked, decompressed if it came ZLE.
    AccountDelta(FramePayload),
    /// A delta release frame: its payload, unchecked, in a buffer of exactly its length.
    DeltaRelease(BufPtr),
    /// An account entry frame: its payload unchecked.
    AccountEntry(FramePayload),
    /// A key table frame: its payload, unchecked, in a buffer of exactly its length.
    KeyTable(BufPtr),
    /// A terminal frame: the end of the session.
    Terminal {
        /// Why.
        code: ErrorCode,
        /// The detail.
        message: String,
    },
}

/// Why no frame could be read: the connection is done with.
#[derive(Debug)]
pub enum Failure {
    /// The connection failed, or ended without a terminal frame.
    Io(io::Error),
    /// The server broke the protocol.
    Protocol(ProtocolError),
    /// The allocator had no room for a payload.
    Alloc(AllocError),
}

impl From<ProtocolError> for Failure {
    /// Wraps a protocol error.
    ///
    /// # Arguments
    ///
    /// * `error` - The error.
    ///
    /// # Returns
    ///
    /// [`Failure::Protocol`].
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

/// Where the reader is within the stream.
#[derive(Debug)]
enum State {
    /// Between frames: the next 8 bytes are a header.
    Header,
    /// Within the payload of a data, an account delta, a delta release, an account entry
    /// or a key table frame.
    Data {
        /// Which of the five.
        kind: PayloadKind,
        /// The payload's buffer, as long as the payload is on the wire.
        buf: BufPtr,
        /// How much of it is filled.
        filled: usize,
        /// How the payload is written, undone once it is read.
        form: Form,
    },
    /// Within a terminal frame's payload, read into the read-ahead buffer.
    Terminal {
        /// The payload's length.
        len: usize,
    },
}

/// Which frame a payload read into its own buffer belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PayloadKind {
    Data,
    AccountDelta,
    DeltaRelease,
    AccountEntry,
    KeyTable,
}

/// How a data, account delta or account entry frame's payload is written on the wire: the header's ZLE
/// and KEYS bits, which [`parse_header`] never accepts together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// As the plain payload.
    Plain,
    /// ZLE-compressed: decompressed once read.
    Zle,
    /// With key references, on a data frame only: expanded once read.
    Keys,
}

/// Cuts a connection's bytes into frames. It owns no connection: each call reads
/// through the closure it is given.
///
/// # Call order
///
/// 1. [`FrameReader::new`], one per connection.
/// 2. [`FrameReader::poll_frame_before_join`] until the connection has joined, so a data
///    frame is refused at its header.
/// 3. Then [`FrameReader::poll_frame`] for every frame after.
/// 4. Last, a [`Frame::Terminal`] or a [`Failure`]: the stream is over, and the reader is
///    dropped with its connection.
///
/// After [`Poll::Pending`](std::task::Poll::Pending), call the same method again: the
/// bytes read so far are kept.
///
/// # Examples
///
/// ```ignore
/// let mut frames = FrameReader::new();
/// match frames.poll_frame(|len| allocator.alloc(len), &key_table, |buf| read(&mut socket, buf)) {
///     Poll::Ready(Ok(Frame::Data(payload))) => envelope(payload.buf.as_ref(), payload.wire_len),
///     Poll::Ready(Ok(Frame::Terminal { code, message })) => end(code, message),
///     Poll::Ready(Err(failure)) => fail(failure),
///     Poll::Pending => wait(),
/// }
/// ```
#[derive(Debug)]
pub struct FrameReader {
    /// Bytes read ahead of the current frame.
    ahead: Box<[u8]>,
    /// Where the unconsumed bytes of `ahead` start.
    start: usize,
    /// Where they end.
    end: usize,
    /// Where the reader is.
    state: State,
}

impl FrameReader {
    /// Returns a reader at the start of a stream.
    ///
    /// # Returns
    ///
    /// The reader, with its read-ahead buffer allocated.
    pub fn new() -> Self {
        Self {
            ahead: vec![0; READ_AHEAD].into_boxed_slice(),
            start: 0,
            end: 0,
            state: State::Header,
        }
    }

    /// Reads the next frame, as far as `read` (bytes, 0 at the end of the stream, or
    /// pending) has bytes for it; `alloc`, the connection's allocator, hands out each
    /// data, account delta, delta release, account entry and key table frame's buffer,
    /// and a KEYS frame's table
    /// references name entries of `key_table`, the session's. Pending keeps what was read
    /// for the next call.
    ///
    /// # Errors
    ///
    /// [`Failure`]: the connection failed or ended mid-stream, a header broke the
    /// protocol, or the allocator had no room.
    pub fn poll_frame<K: KeyLookup + ?Sized>(
        &mut self,
        mut alloc: impl FnMut(usize) -> Result<BufPtr, AllocError>,
        key_table: &K,
        read: impl FnMut(&mut [u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<Result<Frame, Failure>> {
        self.poll(|len| alloc(len).map_err(Failure::Alloc), key_table, read)
    }

    /// Reads the next frame before the connection has joined: a data frame is refused
    /// at its header, before any of its payload is read or a buffer claimed for it,
    /// since nothing may come before the join's reply. A terminal frame is read, so a
    /// server refusing the connection can say why.
    ///
    /// # Arguments
    ///
    /// * `read` - Reads from the connection: bytes, 0 at the end of the stream, or
    ///   pending.
    ///
    /// # Returns
    ///
    /// The terminal frame, or pending: what was read so far is kept for the next call.
    ///
    /// # Errors
    ///
    /// [`Failure::Protocol`] with [`ProtocolError::BeforeJoined`] at a data frame's
    /// header; otherwise as [`FrameReader::poll_frame`].
    pub fn poll_frame_before_join(
        &mut self,
        read: impl FnMut(&mut [u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<Result<Frame, Failure>> {
        self.poll(
            |_| Err(ProtocolError::BeforeJoined.into()),
            &NoKeyTable,
            read,
        )
    }

    /// Reads the next frame from `read`, claiming each data frame's buffer through
    /// `alloc`, which may refuse it, and expanding a KEYS frame's table references from
    /// `key_table`: what [`FrameReader::poll_frame`] and
    /// [`FrameReader::poll_frame_before_join`] share.
    ///
    /// # Errors
    ///
    /// [`Failure`]: as `alloc` refuses, or as [`FrameReader::poll_frame`] says.
    fn poll<K: KeyLookup + ?Sized>(
        &mut self,
        mut alloc: impl FnMut(usize) -> Result<BufPtr, Failure>,
        key_table: &K,
        mut read: impl FnMut(&mut [u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<Result<Frame, Failure>> {
        loop {
            match &mut self.state {
                State::Header => {
                    if self.end - self.start >= HEADER_LEN {
                        let mut header = [0; HEADER_LEN];
                        header.copy_from_slice(&self.ahead[self.start..self.start + HEADER_LEN]);
                        self.start += HEADER_LEN;
                        self.state = Self::start_frame(header, &mut alloc)?;
                        continue;
                    }
                }
                State::Data { buf, filled, .. } => {
                    let payload = buf.as_mut();
                    let n = (self.end - self.start).min(payload.len() - *filled);
                    payload[*filled..*filled + n]
                        .copy_from_slice(&self.ahead[self.start..self.start + n]);
                    self.start += n;
                    *filled += n;
                    let left = payload.len() - *filled;
                    if left == 0 {
                        let State::Data {
                            kind, buf, form, ..
                        } = std::mem::replace(&mut self.state, State::Header)
                        else {
                            unreachable!("matched as data just above");
                        };
                        // `buf` is as long as the payload on the wire, before it is
                        // decompressed or expanded; the cast loses nothing (see the
                        // assertion beside `FramePayload`).
                        let wire_len = (HEADER_LEN + buf.len()) as u32;
                        let payload = match form {
                            Form::Plain => buf,
                            Form::Zle => decompress(&buf, &mut alloc)?,
                            Form::Keys => expand(&buf, &mut alloc, key_table)?,
                        };
                        let payload = FramePayload {
                            buf: payload,
                            wire_len,
                        };
                        return Poll::Ready(Ok(match kind {
                            PayloadKind::Data => Frame::Data(payload),
                            PayloadKind::AccountDelta => Frame::AccountDelta(payload),
                            PayloadKind::DeltaRelease => Frame::DeltaRelease(payload.buf),
                            PayloadKind::AccountEntry => Frame::AccountEntry(payload),
                            PayloadKind::KeyTable => Frame::KeyTable(payload.buf),
                        }));
                    }
                    if left >= READ_AHEAD / 2 {
                        // A large payload: straight into its buffer, with no copy.
                        let n = ready_read(&mut read, &mut payload[*filled..])?;
                        let Poll::Ready(n) = n else {
                            return Poll::Pending;
                        };
                        *filled += n;
                        continue;
                    }
                }
                State::Terminal { len } => {
                    let len = *len;
                    if self.end - self.start >= len {
                        let payload = &self.ahead[self.start..self.start + len];
                        let terminal = Terminal::decode(payload).map_err(ProtocolError::from)?;
                        let frame = Frame::Terminal {
                            code: terminal.code,
                            message: terminal.message.to_owned(),
                        };
                        self.start += len;
                        self.state = State::Header;
                        return Poll::Ready(Ok(frame));
                    }
                }
            }
            // The read-ahead buffer doesn't hold what comes next: read more into it.
            if self.start == self.end {
                (self.start, self.end) = (0, 0);
            } else if self.start > 0 {
                self.ahead.copy_within(self.start..self.end, 0);
                (self.start, self.end) = (0, self.end - self.start);
            }
            let Poll::Ready(n) = ready_read(&mut read, &mut self.ahead[self.end..])? else {
                return Poll::Pending;
            };
            self.end += n;
        }
    }

    /// Reads a frame header, and readies the reader for its payload.
    ///
    /// # Arguments
    ///
    /// * `header` - The header's bytes.
    /// * `alloc` - Hands out a data frame's buffer, or refuses the frame.
    ///
    /// # Returns
    ///
    /// The state to read the payload in.
    ///
    /// # Errors
    ///
    /// [`Failure::Protocol`] for a frame of an unknown kind, of a kind a server never
    /// sends, with a reserved bit set, or past its limit; whatever `alloc` refuses a data
    /// frame with:
    /// [`Failure::Alloc`] if the allocator has no room, [`ProtocolError::BeforeJoined`]
    /// before a join.
    fn start_frame(
        header: [u8; HEADER_LEN],
        alloc: &mut impl FnMut(usize) -> Result<BufPtr, Failure>,
    ) -> Result<State, Failure> {
        let FrameHeader {
            kind,
            zle,
            keys,
            len,
        } = parse_header(header, MAX_SERVER_FRAME).map_err(ProtocolError::from)?;
        // `parse_header` refuses both bits together, and KEYS on any kind but data.
        let form = match (zle, keys) {
            (true, _) => Form::Zle,
            (false, true) => Form::Keys,
            (false, false) => Form::Plain,
        };
        match kind {
            // An account delta or entry frame before the join is refused as a data frame
            // is: it expands to one.
            FrameKind::Data | FrameKind::AccountDelta | FrameKind::AccountEntry => {
                let buf = alloc(len)?;
                Ok(State::Data {
                    kind: match kind {
                        FrameKind::AccountDelta => PayloadKind::AccountDelta,
                        FrameKind::AccountEntry => PayloadKind::AccountEntry,
                        _ => PayloadKind::Data,
                    },
                    buf,
                    filled: 0,
                    form,
                })
            }
            FrameKind::KeyTable if len > MAX_KEY_TABLE_PAYLOAD => {
                Err(ProtocolError::Frame(FrameError::TooLong {
                    len,
                    max: MAX_KEY_TABLE_PAYLOAD,
                })
                .into())
            }
            // Refused before the join as a data frame is: a KEYS frame needs it.
            FrameKind::KeyTable => Ok(State::Data {
                kind: PayloadKind::KeyTable,
                buf: alloc(len)?,
                filled: 0,
                form,
            }),
            FrameKind::DeltaRelease if len > MAX_DELTA_RELEASE_PAYLOAD => {
                Err(ProtocolError::Frame(FrameError::TooLong {
                    len,
                    max: MAX_DELTA_RELEASE_PAYLOAD,
                })
                .into())
            }
            // Refused before the join as a data frame is: it frees what account delta
            // frames, which come after it, filled.
            FrameKind::DeltaRelease => Ok(State::Data {
                kind: PayloadKind::DeltaRelease,
                buf: alloc(len)?,
                filled: 0,
                form,
            }),
            FrameKind::Terminal if len > MAX_TERMINAL_PAYLOAD => {
                Err(ProtocolError::Frame(FrameError::TooLong {
                    len,
                    max: MAX_TERMINAL_PAYLOAD,
                })
                .into())
            }
            FrameKind::Terminal => Ok(State::Terminal { len }),
            // A hello is the client's to send.
            FrameKind::Hello => Err(ProtocolError::Frame(FrameError::UnexpectedKind(kind)).into()),
        }
    }
}

/// Decompresses a ZLE payload into a buffer of the message's length.
///
/// # Arguments
///
/// * `compressed` - The payload as it came, read whole; freed by the caller after.
/// * `alloc` - Hands out the message's buffer.
///
/// # Returns
///
/// The message, in a buffer of exactly its length.
///
/// # Errors
///
/// [`Failure::Protocol`] with [`ProtocolError::Zle`] if the payload doesn't decompress;
/// whatever `alloc` refuses the buffer with.
fn decompress(
    compressed: &BufPtr,
    alloc: &mut impl FnMut(usize) -> Result<BufPtr, Failure>,
) -> Result<BufPtr, Failure> {
    let compressed = ZlePayload::parse(compressed.as_ref()).map_err(ProtocolError::from)?;
    let mut message = alloc(compressed.decompressed_len())?;
    compressed
        .decompress_into(message.as_mut())
        .map_err(ProtocolError::from)?;
    Ok(message)
}

/// Expands `payload`, read whole and freed by the caller, into a buffer of exactly its
/// `plain_len` from `alloc`, its table references read from `key_table`.
///
/// # Errors
///
/// [`Failure::Protocol`] with [`ProtocolError::Keys`] if the payload doesn't expand;
/// whatever `alloc` refuses the buffer with.
fn expand<K: KeyLookup + ?Sized>(
    payload: &BufPtr,
    alloc: &mut impl FnMut(usize) -> Result<BufPtr, Failure>,
    key_table: &K,
) -> Result<BufPtr, Failure> {
    let payload = KeysPayload::parse(payload.as_ref()).map_err(ProtocolError::from)?;
    let mut message = alloc(payload.plain_len())?;
    payload
        .expand_into(message.as_mut(), key_table)
        .map_err(ProtocolError::from)?;
    Ok(message)
}

/// Reads through `read` into `buf`, which isn't empty, retrying when interrupted.
///
/// # Arguments
///
/// * `read` - Reads from the connection.
/// * `buf` - Where to read.
///
/// # Returns
///
/// The bytes read, never 0, or pending.
///
/// # Errors
///
/// [`Failure::Io`]: the read's error, or [`io::ErrorKind::UnexpectedEof`] at the end of
/// the stream, since a session ends with a terminal frame.
fn ready_read(
    read: &mut impl FnMut(&mut [u8]) -> Poll<io::Result<usize>>,
    buf: &mut [u8],
) -> Result<Poll<usize>, Failure> {
    loop {
        return match read(buf) {
            Poll::Pending => Ok(Poll::Pending),
            Poll::Ready(Ok(0)) => Err(Failure::Io(io::ErrorKind::UnexpectedEof.into())),
            Poll::Ready(Ok(n)) => Ok(Poll::Ready(n)),
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Poll::Ready(Err(e)) => Err(Failure::Io(e)),
        };
    }
}

#[cfg(test)]
mod tests;
