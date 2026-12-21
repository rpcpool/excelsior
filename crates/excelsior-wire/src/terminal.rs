//! The terminal frame: the last frame the server sends on a connection, saying why it ends.
//!
//! It belongs to the framing, not to any codec: its type is in the frame header
//! ([`FrameKind::Terminal`]), and its payload is fixed binary, so a client recognizes the
//! end of its session without decoding a message, and every codec ends sessions the same
//! way. The payload is:
//!
//! ```text
//! ┌──────────────┬──────────────────────────────────────────────┐
//! │ code (u16 LE)│ message: UTF-8, the rest of the frame         │
//! └──────────────┴──────────────────────────────────────────────┘
//! ```
//!
//! The whole frame, header included, is at most [`MAX_TERMINAL_FRAME`] bytes. A client that
//! meets a code it doesn't know keeps it as [`ErrorCode::Unknown`]: new codes can be added
//! without breaking old clients.

use thiserror::Error;

use super::{FrameKind, HEADER_LEN, frame_header};

/// The longest message a terminal frame carries.
pub const MAX_TERMINAL_MESSAGE: usize = 250;

/// Bytes of the code at the start of the payload.
const CODE_LEN: usize = 2;

/// The longest terminal frame, header included.
pub const MAX_TERMINAL_FRAME: usize = HEADER_LEN + CODE_LEN + MAX_TERMINAL_MESSAGE;

/// Why the server ends a connection.
///
/// Codes 1–7, 13 and 14–17 refuse a join; 8 and 10–12 end an established session, and so
/// do 4, 5 and 14–17, for a rejected `UpdateFilter`; 10 also refuses a malformed hello. 0
/// and 9 are never sent.
///
/// Each filter limit has a code of its own (5, 14–17), so a client reads which limit it
/// passed without parsing the message, which is for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The hello's protocol version isn't supported.
    UnsupportedVersion,
    /// The hello's token is missing or unknown: the client fixes its token.
    Unauthenticated,
    /// The `Join`'s subscription gives no rule and names no unfiltered kind.
    NoKinds,
    /// The `Join` or an `UpdateFilter` is malformed, an address isn't 32 bytes, or a rule
    /// or a change can't do what it asks (a rule with no condition and not `any`, a list
    /// id that names no list, a new list no rule refers to, …).
    InvalidFilter,
    /// The rules, of a `Join` or after an `UpdateFilter`, list more addresses than one
    /// subscriber may have, counted once per condition that lists them.
    TooManyKeys,
    /// The server has no room for another subscriber, or for the lists' addresses. Another
    /// server, or the same one later, may have room.
    ServerFull,
    /// The client connected but didn't send the preamble, its hello and a whole `Join`
    /// within the join timeout.
    JoinTimeout,
    /// The client read too slowly and fell too far behind.
    SlowConsumer,
    /// The client sent a frame it may not send, or a malformed hello.
    ProtocolError,
    /// The server ended the session for a reason of its own, such as shutting down; the
    /// client did nothing wrong, and reconnects.
    Shutdown,
    /// The client sent `UpdateFilter`s faster than it may, or more than the server holds
    /// unanswered.
    TooManyUpdates,
    /// The server couldn't check the hello's token now (its authentication service failed
    /// or timed out): the client did nothing wrong, and reconnects with backoff.
    AuthUnavailable,
    /// A kind has more rules than one subscriber may give it.
    TooManyRules,
    /// A rule has more conditions than a rule may hold, its data shape included.
    TooManyConditions,
    /// The rules name more account-data discriminators than one subscriber may.
    TooManyDiscriminators,
    /// The rules test more field offsets of one discriminator than one subscriber may.
    TooManyOffsets,
    /// A code this version doesn't know, kept as sent.
    Unknown(u16),
}

impl ErrorCode {
    /// Returns the code's number on the wire.
    ///
    /// # Returns
    ///
    /// The number; for [`ErrorCode::Unknown`], the number it was read with.
    pub fn to_u16(self) -> u16 {
        match self {
            ErrorCode::UnsupportedVersion => 1,
            ErrorCode::Unauthenticated => 2,
            ErrorCode::NoKinds => 3,
            ErrorCode::InvalidFilter => 4,
            ErrorCode::TooManyKeys => 5,
            ErrorCode::ServerFull => 6,
            ErrorCode::JoinTimeout => 7,
            ErrorCode::SlowConsumer => 8,
            ErrorCode::ProtocolError => 10,
            ErrorCode::Shutdown => 11,
            ErrorCode::TooManyUpdates => 12,
            ErrorCode::AuthUnavailable => 13,
            ErrorCode::TooManyRules => 14,
            ErrorCode::TooManyConditions => 15,
            ErrorCode::TooManyDiscriminators => 16,
            ErrorCode::TooManyOffsets => 17,
            ErrorCode::Unknown(code) => code,
        }
    }

    /// Returns the code a number stands for.
    ///
    /// # Arguments
    ///
    /// * `code` - The number on the wire.
    ///
    /// # Returns
    ///
    /// The [`ErrorCode`], or [`ErrorCode::Unknown`] for a number this version doesn't know.
    pub fn from_u16(code: u16) -> Self {
        match code {
            1 => ErrorCode::UnsupportedVersion,
            2 => ErrorCode::Unauthenticated,
            3 => ErrorCode::NoKinds,
            4 => ErrorCode::InvalidFilter,
            5 => ErrorCode::TooManyKeys,
            6 => ErrorCode::ServerFull,
            7 => ErrorCode::JoinTimeout,
            8 => ErrorCode::SlowConsumer,
            10 => ErrorCode::ProtocolError,
            11 => ErrorCode::Shutdown,
            12 => ErrorCode::TooManyUpdates,
            13 => ErrorCode::AuthUnavailable,
            14 => ErrorCode::TooManyRules,
            15 => ErrorCode::TooManyConditions,
            16 => ErrorCode::TooManyDiscriminators,
            17 => ErrorCode::TooManyOffsets,
            code => ErrorCode::Unknown(code),
        }
    }
}

/// A terminal frame that couldn't be written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TerminalError {
    /// The message is longer than [`MAX_TERMINAL_MESSAGE`].
    #[error("terminal message of {0} bytes exceeds {MAX_TERMINAL_MESSAGE}")]
    MessageTooLong(usize),
    /// The buffer can't hold the frame.
    #[error("buffer of {got} bytes for a terminal frame of {needed}")]
    BufferTooShort {
        /// The frame's length.
        needed: usize,
        /// The buffer's length.
        got: usize,
    },
    /// The payload is shorter than its code.
    #[error("terminal payload of {0} bytes has no code")]
    Truncated(usize),
    /// The message isn't UTF-8.
    #[error("terminal message isn't UTF-8")]
    NotUtf8,
}

/// The last frame of a connection: a code and a message for the client's logs.
///
/// # Examples
///
/// ```ignore
/// let mut frame = [0; MAX_TERMINAL_FRAME];
/// let len = Terminal { code: ErrorCode::Shutdown, message: "restarting" }.encode(&mut frame)?;
/// let terminal = Terminal::decode(&frame[HEADER_LEN..len])?;
/// assert_eq!(terminal.code, ErrorCode::Shutdown);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terminal<'a> {
    /// Why the connection ends.
    pub code: ErrorCode,
    /// A detail for logs, at most [`MAX_TERMINAL_MESSAGE`] bytes.
    pub message: &'a str,
}

impl<'a> Terminal<'a> {
    /// Returns the frame's length, header included.
    ///
    /// # Returns
    ///
    /// The bytes [`Terminal::encode`] writes.
    pub fn frame_len(&self) -> usize {
        HEADER_LEN + CODE_LEN + self.message.len()
    }

    /// Writes the whole frame, header included, at the start of `dst`.
    ///
    /// # Arguments
    ///
    /// * `dst` - At least [`Terminal::frame_len`] bytes; [`MAX_TERMINAL_FRAME`] always
    ///   suffices.
    ///
    /// # Returns
    ///
    /// The frame's length.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalError::MessageTooLong`] past [`MAX_TERMINAL_MESSAGE`], or
    /// [`TerminalError::BufferTooShort`]; nothing is written then.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, TerminalError> {
        if self.message.len() > MAX_TERMINAL_MESSAGE {
            return Err(TerminalError::MessageTooLong(self.message.len()));
        }
        let len = self.frame_len();
        let Some(frame) = dst.get_mut(..len) else {
            return Err(TerminalError::BufferTooShort {
                needed: len,
                got: dst.len(),
            });
        };
        let (head, payload) = frame.split_at_mut(HEADER_LEN);
        head.copy_from_slice(&frame_header(
            FrameKind::Terminal,
            CODE_LEN + self.message.len(),
        ));
        let (code, message) = payload.split_at_mut(CODE_LEN);
        code.copy_from_slice(&self.code.to_u16().to_le_bytes());
        message.copy_from_slice(self.message.as_bytes());
        Ok(len)
    }

    /// Reads a terminal frame's payload, the bytes after its header.
    ///
    /// # Arguments
    ///
    /// * `payload` - The payload.
    ///
    /// # Returns
    ///
    /// The [`Terminal`], borrowing its message from `payload`.
    ///
    /// # Errors
    ///
    /// Returns [`TerminalError::Truncated`] if the payload has no whole code,
    /// [`TerminalError::MessageTooLong`] past [`MAX_TERMINAL_MESSAGE`], or
    /// [`TerminalError::NotUtf8`].
    pub fn decode(payload: &'a [u8]) -> Result<Self, TerminalError> {
        let Some((code, message)) = payload.split_first_chunk::<CODE_LEN>() else {
            return Err(TerminalError::Truncated(payload.len()));
        };
        if message.len() > MAX_TERMINAL_MESSAGE {
            return Err(TerminalError::MessageTooLong(message.len()));
        }
        let message = std::str::from_utf8(message).map_err(|_| TerminalError::NotUtf8)?;
        Ok(Self {
            code: ErrorCode::from_u16(u16::from_le_bytes(*code)),
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_kind_header;

    /// Every known code round-trips its number, and an unknown number is kept as sent.
    #[test]
    fn codes_round_trip() {
        for number in 0..=20u16 {
            assert_eq!(ErrorCode::from_u16(number).to_u16(), number);
        }
        assert_eq!(ErrorCode::from_u16(7), ErrorCode::JoinTimeout);
        assert_eq!(ErrorCode::from_u16(8), ErrorCode::SlowConsumer);
        assert_eq!(ErrorCode::from_u16(9), ErrorCode::Unknown(9));
        assert_eq!(ErrorCode::from_u16(11), ErrorCode::Shutdown);
        assert_eq!(ErrorCode::from_u16(12), ErrorCode::TooManyUpdates);
        assert_eq!(ErrorCode::from_u16(13), ErrorCode::AuthUnavailable);
        assert_eq!(ErrorCode::from_u16(14), ErrorCode::TooManyRules);
        assert_eq!(ErrorCode::from_u16(15), ErrorCode::TooManyConditions);
        assert_eq!(ErrorCode::from_u16(16), ErrorCode::TooManyDiscriminators);
        assert_eq!(ErrorCode::from_u16(17), ErrorCode::TooManyOffsets);
        assert_eq!(ErrorCode::from_u16(18), ErrorCode::Unknown(18));
        assert_eq!(ErrorCode::from_u16(0), ErrorCode::Unknown(0));
        assert_eq!(ErrorCode::from_u16(500), ErrorCode::Unknown(500));
    }

    /// A frame round-trips through its header and payload, and the header says it is a
    /// terminal frame of exactly its payload's length.
    #[test]
    fn frame_round_trips() {
        let terminal = Terminal {
            code: ErrorCode::SlowConsumer,
            message: "read too slowly",
        };
        let mut buf = [0; MAX_TERMINAL_FRAME];
        let len = terminal.encode(&mut buf).unwrap();
        assert_eq!(len, terminal.frame_len());
        let header = *buf.first_chunk::<HEADER_LEN>().unwrap();
        assert_eq!(
            parse_kind_header(header, FrameKind::Terminal, MAX_TERMINAL_FRAME),
            Ok(len - HEADER_LEN)
        );
        assert_eq!(Terminal::decode(&buf[HEADER_LEN..len]), Ok(terminal));
        assert_eq!(&buf[HEADER_LEN..HEADER_LEN + 2], &8u16.to_le_bytes());
    }

    /// The longest message fills the frame exactly; one byte more is refused, and nothing
    /// is written.
    #[test]
    fn message_limit() {
        let longest = "x".repeat(MAX_TERMINAL_MESSAGE);
        let terminal = Terminal {
            code: ErrorCode::Shutdown,
            message: &longest,
        };
        let mut buf = [0; MAX_TERMINAL_FRAME];
        assert_eq!(terminal.encode(&mut buf), Ok(MAX_TERMINAL_FRAME));
        assert_eq!(
            Terminal::decode(&buf[HEADER_LEN..]).map(|t| t.message.len()),
            Ok(MAX_TERMINAL_MESSAGE)
        );

        let longer = "x".repeat(MAX_TERMINAL_MESSAGE + 1);
        let mut buf = [0; MAX_TERMINAL_FRAME + 1];
        let too_long = Terminal {
            code: ErrorCode::Shutdown,
            message: &longer,
        };
        assert_eq!(
            too_long.encode(&mut buf),
            Err(TerminalError::MessageTooLong(MAX_TERMINAL_MESSAGE + 1))
        );
        assert!(buf.iter().all(|&b| b == 0), "nothing written");
        let mut payload = vec![0; 2];
        payload.extend_from_slice(longer.as_bytes());
        assert_eq!(
            Terminal::decode(&payload),
            Err(TerminalError::MessageTooLong(MAX_TERMINAL_MESSAGE + 1))
        );
    }

    /// A buffer too short for the frame is refused before anything is written.
    #[test]
    fn short_buffer_is_refused() {
        let terminal = Terminal {
            code: ErrorCode::ServerFull,
            message: "full",
        };
        let mut buf = [0; 8];
        assert_eq!(
            terminal.encode(&mut buf),
            Err(TerminalError::BufferTooShort { needed: 14, got: 8 })
        );
        assert_eq!(buf, [0; 8]);
    }

    /// A payload without a whole code, or with a message that isn't UTF-8, is refused; an
    /// empty message is fine.
    #[test]
    fn bad_payloads_are_refused() {
        assert_eq!(Terminal::decode(&[]), Err(TerminalError::Truncated(0)));
        assert_eq!(Terminal::decode(&[1]), Err(TerminalError::Truncated(1)));
        assert_eq!(
            Terminal::decode(&[11, 0, 0xff]),
            Err(TerminalError::NotUtf8)
        );
        assert_eq!(
            Terminal::decode(&[11, 0]),
            Ok(Terminal {
                code: ErrorCode::Shutdown,
                message: ""
            })
        );
    }
}
