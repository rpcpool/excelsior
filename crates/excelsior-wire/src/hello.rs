//! The hello frame: the first frame a client sends, saying which protocol version it speaks
//! and who it is.
//!
//! It belongs to the framing, not to any codec: its type is in the frame header
//! ([`FrameKind::Hello`]), and its payload is fixed binary, so the server checks the version
//! and the token before it reads, let alone decodes, the `Join` behind it. The payload is:
//!
//! ```text
//! ┌──────────────────────┬──────────────┬──────────────┬──────────────────────────────┐
//! │ protocol_version     │ token_len    │ token: UTF-8 │ client_name: UTF-8, the rest │
//! │ (u16 LE)             │ (u8)         │              │ of the payload               │
//! └──────────────────────┴──────────────┴──────────────┴──────────────────────────────┘
//! ```
//!
//! The whole frame, header included, is at most [`MAX_HELLO_FRAME`] bytes. The layout
//! changes only with the [`PREAMBLE`], so a server reads a client's version whatever it is,
//! and refuses one it doesn't speak with a terminal frame instead of a reset.
//!
//! [`PREAMBLE`]: super::PREAMBLE

use thiserror::Error;

use super::{FrameKind, HEADER_LEN, frame_header};

/// Bytes of the protocol version at the start of the payload.
const VERSION_LEN: usize = 2;

/// Bytes of the token's length, after the version.
const TOKEN_LEN_LEN: usize = 1;

/// The longest token: room for any token an operator issues (a UUID is 36 bytes), and short
/// enough that its `u8` length never needs checking against its type.
pub const MAX_TOKEN: usize = 128;

/// The longest client name.
pub const MAX_CLIENT_NAME: usize = 64;

/// The longest hello payload.
pub const MAX_HELLO_PAYLOAD: usize = VERSION_LEN + TOKEN_LEN_LEN + MAX_TOKEN + MAX_CLIENT_NAME;

/// The longest hello frame, header included.
pub const MAX_HELLO_FRAME: usize = HEADER_LEN + MAX_HELLO_PAYLOAD;

/// A hello frame that couldn't be written or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HelloError {
    /// The token is longer than [`MAX_TOKEN`].
    #[error("token of {0} bytes exceeds {MAX_TOKEN}")]
    TokenTooLong(usize),
    /// The client name is longer than [`MAX_CLIENT_NAME`].
    #[error("client name of {0} bytes exceeds {MAX_CLIENT_NAME}")]
    NameTooLong(usize),
    /// The buffer can't hold the frame.
    #[error("buffer of {got} bytes for a hello frame of {needed}")]
    BufferTooShort {
        /// The frame's length.
        needed: usize,
        /// The buffer's length.
        got: usize,
    },
    /// The payload ends before its version, its token's length or its token.
    #[error("hello payload of {0} bytes is truncated")]
    Truncated(usize),
    /// The token or the client name isn't UTF-8.
    #[error("hello text isn't UTF-8")]
    NotUtf8,
}

/// The first frame of a connection: the client's protocol version, token and name.
///
/// # Examples
///
/// ```ignore
/// let hello = Hello { protocol_version: PROTOCOL_VERSION, token: "", client_name: "my-indexer" };
/// let mut frame = [0; MAX_HELLO_FRAME];
/// let len = hello.encode(&mut frame)?;
/// assert_eq!(Hello::decode(&frame[HEADER_LEN..len])?, hello);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello<'a> {
    /// The protocol version the client speaks.
    pub protocol_version: u16,
    /// The auth token, at most [`MAX_TOKEN`] bytes.
    pub token: &'a str,
    /// Free text identifying the client, for the server's logs, at most
    /// [`MAX_CLIENT_NAME`] bytes.
    pub client_name: &'a str,
}

impl<'a> Hello<'a> {
    /// Returns the frame's length, header included.
    ///
    /// # Returns
    ///
    /// The bytes [`Hello::encode`] writes.
    pub fn frame_len(&self) -> usize {
        HEADER_LEN + VERSION_LEN + TOKEN_LEN_LEN + self.token.len() + self.client_name.len()
    }

    /// Writes the whole frame, header included, at the start of `dst`.
    ///
    /// # Arguments
    ///
    /// * `dst` - At least [`Hello::frame_len`] bytes; [`MAX_HELLO_FRAME`] always suffices.
    ///
    /// # Returns
    ///
    /// The frame's length.
    ///
    /// # Errors
    ///
    /// Returns [`HelloError::TokenTooLong`] past [`MAX_TOKEN`], [`HelloError::NameTooLong`]
    /// past [`MAX_CLIENT_NAME`], or [`HelloError::BufferTooShort`]; nothing is written then.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, HelloError> {
        if self.token.len() > MAX_TOKEN {
            return Err(HelloError::TokenTooLong(self.token.len()));
        }
        // At most `MAX_TOKEN`, 128: fits the `u8` length.
        let token_len = self.token.len() as u8;
        if self.client_name.len() > MAX_CLIENT_NAME {
            return Err(HelloError::NameTooLong(self.client_name.len()));
        }
        let len = self.frame_len();
        let Some(frame) = dst.get_mut(..len) else {
            return Err(HelloError::BufferTooShort {
                needed: len,
                got: dst.len(),
            });
        };
        let (head, payload) = frame.split_at_mut(HEADER_LEN);
        head.copy_from_slice(&frame_header(FrameKind::Hello, len - HEADER_LEN));
        let (version, rest) = payload.split_at_mut(VERSION_LEN);
        version.copy_from_slice(&self.protocol_version.to_le_bytes());
        rest[0] = token_len;
        let (token, name) = rest[TOKEN_LEN_LEN..].split_at_mut(self.token.len());
        token.copy_from_slice(self.token.as_bytes());
        name.copy_from_slice(self.client_name.as_bytes());
        Ok(len)
    }

    /// Reads a hello frame's payload, the bytes after its header.
    ///
    /// # Arguments
    ///
    /// * `payload` - The payload.
    ///
    /// # Returns
    ///
    /// The [`Hello`], borrowing its token and name from `payload`.
    ///
    /// # Errors
    ///
    /// Returns [`HelloError::Truncated`] if the payload ends before its token does,
    /// [`HelloError::TokenTooLong`] past [`MAX_TOKEN`], [`HelloError::NameTooLong`] past
    /// [`MAX_CLIENT_NAME`], or [`HelloError::NotUtf8`].
    pub fn decode(payload: &'a [u8]) -> Result<Self, HelloError> {
        let truncated = HelloError::Truncated(payload.len());
        let (version, rest) = payload
            .split_first_chunk::<VERSION_LEN>()
            .ok_or(truncated)?;
        let (&token_len, rest) = rest.split_first().ok_or(truncated)?;
        let token_len = usize::from(token_len);
        // The `u8` length can say up to 255: the limit is checked before the bytes are.
        if token_len > MAX_TOKEN {
            return Err(HelloError::TokenTooLong(token_len));
        }
        let (token, name) = rest.split_at_checked(token_len).ok_or(truncated)?;
        if name.len() > MAX_CLIENT_NAME {
            return Err(HelloError::NameTooLong(name.len()));
        }
        let text = |bytes| std::str::from_utf8(bytes).map_err(|_| HelloError::NotUtf8);
        Ok(Self {
            protocol_version: u16::from_le_bytes(*version),
            token: text(token)?,
            client_name: text(name)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_kind_header;

    /// A frame round-trips through its header and payload, and the header says it is a hello
    /// frame of exactly its payload's length.
    #[test]
    fn frame_round_trips() {
        let hello = Hello {
            protocol_version: 1,
            token: "secret",
            client_name: "tester",
        };
        let mut buf = [0; MAX_HELLO_FRAME];
        let len = hello.encode(&mut buf).unwrap();
        assert_eq!(len, hello.frame_len());
        let header = *buf.first_chunk::<HEADER_LEN>().unwrap();
        assert_eq!(
            parse_kind_header(header, FrameKind::Hello, MAX_HELLO_PAYLOAD),
            Ok(len - HEADER_LEN)
        );
        assert_eq!(Hello::decode(&buf[HEADER_LEN..len]), Ok(hello));
        // The layout: version, token length, token, name.
        assert_eq!(&buf[HEADER_LEN..len], b"\x01\x00\x06secrettester");
    }

    /// The example in `PROTOCOL.md` is exactly what is encoded.
    #[test]
    fn documented_example() {
        let hello = Hello {
            protocol_version: 1,
            token: "abc",
            client_name: "bot",
        };
        let mut buf = [0; MAX_HELLO_FRAME];
        let len = hello.encode(&mut buf).unwrap();
        assert_eq!(
            buf[..len],
            [
                0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, // 9 bytes, no flag, hello
                0x01, 0x00, 0x03, b'a', b'b', b'c', b'b', b'o', b't'
            ]
        );
        assert_eq!(MAX_HELLO_PAYLOAD, 195, "the limit PROTOCOL.md states");
        assert_eq!(MAX_TOKEN, 128, "the limit PROTOCOL.md states");
    }

    /// The longest token and name fill the frame exactly; one byte more of either is
    /// refused, and nothing is written.
    #[test]
    fn limits() {
        let (token, name) = ("t".repeat(MAX_TOKEN), "n".repeat(MAX_CLIENT_NAME));
        let longest = Hello {
            protocol_version: u16::MAX,
            token: &token,
            client_name: &name,
        };
        let mut buf = [0; MAX_HELLO_FRAME];
        assert_eq!(longest.encode(&mut buf), Ok(MAX_HELLO_FRAME));
        assert_eq!(Hello::decode(&buf[HEADER_LEN..]), Ok(longest));

        let (longer_token, longer_name) =
            ("t".repeat(MAX_TOKEN + 1), "n".repeat(MAX_CLIENT_NAME + 1));
        let mut buf = [0; MAX_HELLO_FRAME + 1];
        let too_long = [
            (
                Hello {
                    token: &longer_token,
                    ..longest
                },
                HelloError::TokenTooLong(MAX_TOKEN + 1),
            ),
            (
                Hello {
                    client_name: &longer_name,
                    ..longest
                },
                HelloError::NameTooLong(MAX_CLIENT_NAME + 1),
            ),
        ];
        for (hello, expected) in too_long {
            assert_eq!(hello.encode(&mut buf), Err(expected));
            assert!(buf.iter().all(|&b| b == 0), "nothing written");
        }
        let mut payload = vec![1, 0, 0];
        payload.extend_from_slice(longer_name.as_bytes());
        assert_eq!(
            Hello::decode(&payload),
            Err(HelloError::NameTooLong(MAX_CLIENT_NAME + 1))
        );
    }

    /// A payload whose token length is past [`MAX_TOKEN`] is refused as too long, whether
    /// its bytes follow or not, up to the largest the `u8` length can say; exactly
    /// [`MAX_TOKEN`] reads.
    #[test]
    fn decode_refuses_a_token_past_the_limit() {
        for token_len in [MAX_TOKEN + 1, usize::from(u8::MAX)] {
            // The token's bytes all there, then none of them.
            for token_bytes in [token_len, 0] {
                let mut payload = vec![1, 0, token_len as u8];
                payload.resize(payload.len() + token_bytes, b't');
                assert_eq!(
                    Hello::decode(&payload),
                    Err(HelloError::TokenTooLong(token_len)),
                    "a token length of {token_len} with {token_bytes} bytes"
                );
            }
        }
        let mut payload = vec![1, 0, MAX_TOKEN as u8];
        payload.resize(payload.len() + MAX_TOKEN, b't');
        assert_eq!(
            Hello::decode(&payload).map(|hello| hello.token.len()),
            Ok(MAX_TOKEN)
        );
    }

    /// A buffer too short for the frame is refused before anything is written.
    #[test]
    fn short_buffer_is_refused() {
        let hello = Hello {
            protocol_version: 1,
            token: "",
            client_name: "me",
        };
        let mut buf = [0; 8];
        assert_eq!(
            hello.encode(&mut buf),
            Err(HelloError::BufferTooShort { needed: 13, got: 8 })
        );
        assert_eq!(buf, [0; 8]);
    }

    /// A payload that ends before its token does, or whose text isn't UTF-8, is refused;
    /// an empty token and name are fine.
    #[test]
    fn bad_payloads_are_refused() {
        for payload in [&[][..], &[1], &[1, 0], &[1, 0, 3, b'a', b'b']] {
            assert_eq!(
                Hello::decode(payload),
                Err(HelloError::Truncated(payload.len()))
            );
        }
        assert_eq!(Hello::decode(&[1, 0, 1, 0xff]), Err(HelloError::NotUtf8));
        assert_eq!(Hello::decode(&[1, 0, 0, 0xff]), Err(HelloError::NotUtf8));
        assert_eq!(
            Hello::decode(&[2, 0, 0]),
            Ok(Hello {
                protocol_version: 2,
                token: "",
                client_name: ""
            })
        );
    }
}
