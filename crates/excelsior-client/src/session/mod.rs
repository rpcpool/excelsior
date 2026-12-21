//! The client's core, apart from the runtime: what the runtime does with the bytes it
//! reads ([`frame`], [`decode`]), how a session's end is recorded, how a message the
//! runtime sends is framed, and resolving a server's name.

pub mod decode;
pub mod frame;

use std::{
    future::{Future, poll_fn},
    io,
    net::{SocketAddr, ToSocketAddrs},
    sync::Arc,
    thread,
};

use excelsior_proto::{ClientMessage, ClientMessageEncoder};
use excelsior_wire::{ErrorCode, HEADER_LEN, header};

use self::frame::Failure;
use crate::{
    alloc::AllocError,
    error::{JoinError, ProtocolError, RecvError},
    sync::oneshot,
};

/// Why a session ended, as the runtime, or the receiver checking an event, records it.
#[derive(Debug)]
pub enum End {
    /// The server ended the session with a terminal frame.
    Terminated {
        /// Why.
        code: ErrorCode,
        /// The detail.
        message: String,
    },
    /// The connection failed, or ended without a terminal frame.
    Io(io::Error),
    /// The server broke the protocol.
    Protocol(ProtocolError),
    /// The allocator had no room for a payload.
    Alloc(AllocError),
}

impl From<Failure> for End {
    /// Says why reading frames failed.
    ///
    /// # Arguments
    ///
    /// * `failure` - The failure.
    ///
    /// # Returns
    ///
    /// The [`End`].
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Io(e) => Self::Io(e),
            Failure::Protocol(e) => Self::Protocol(e),
            Failure::Alloc(e) => Self::Alloc(e),
        }
    }
}

impl From<ProtocolError> for End {
    /// Wraps a protocol error.
    ///
    /// # Arguments
    ///
    /// * `error` - The error.
    ///
    /// # Returns
    ///
    /// [`End::Protocol`].
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<End> for RecvError {
    /// Says why a session ended, as a receive reports it.
    ///
    /// # Arguments
    ///
    /// * `end` - Why.
    ///
    /// # Returns
    ///
    /// The [`RecvError`].
    fn from(end: End) -> Self {
        match end {
            End::Terminated { code, message } => Self::Terminated { code, message },
            End::Io(e) => Self::Io(e),
            End::Protocol(e) => Self::Protocol(e),
            End::Alloc(e) => Self::Alloc(e),
        }
    }
}

impl From<End> for JoinError {
    /// Says why a join failed.
    ///
    /// # Arguments
    ///
    /// * `end` - Why the connection ended before `Joined`.
    ///
    /// # Returns
    ///
    /// The [`JoinError`].
    fn from(end: End) -> Self {
        match end {
            End::Terminated { code, message } => Self::Terminated { code, message },
            End::Io(e) => Self::Io(e),
            End::Protocol(e) => Self::Protocol(e),
            End::Alloc(e) => Self::Alloc(e),
        }
    }
}

/// The longest payload a frame header can announce: its 32 length bits.
const MAX_FRAME_PAYLOAD: usize = excelsior_wire::MAX_FRAME_LEN;

/// Appends one message as a whole data frame: its header, then the encoder's payload.
///
/// # Arguments
///
/// * `encoder` - The client's encoder.
/// * `message` - The message.
/// * `out` - The connection's outgoing bytes.
///
/// # Returns
///
/// `Ok(())` once appended.
///
/// # Errors
///
/// The payload's length if it's past what a frame header can announce, which only an
/// encoder bloating its output past [`MAX_KEYS`](crate::MAX_KEYS)' bound can do: nothing
/// is appended then.
pub fn append_frame(
    encoder: &mut impl ClientMessageEncoder,
    message: &ClientMessage<'_>,
    out: &mut Vec<u8>,
) -> Result<(), usize> {
    append_frame_within(encoder, message, out, MAX_FRAME_PAYLOAD)
}

/// [`append_frame`] with the longest payload as `max_payload_len`, at most
/// [`MAX_FRAME_PAYLOAD`]: the tests reach the limit without a 4 GiB message.
///
/// # Errors
///
/// The payload's length if it's past `max_payload_len`: nothing is appended then.
fn append_frame_within(
    encoder: &mut impl ClientMessageEncoder,
    message: &ClientMessage<'_>,
    out: &mut Vec<u8>,
    max_payload_len: usize,
) -> Result<(), usize> {
    let start = out.len();
    out.extend_from_slice(&[0; HEADER_LEN]);
    encoder.encode(message, out);
    let len = out.len() - start - HEADER_LEN;
    if len > max_payload_len {
        out.truncate(start);
        return Err(len);
    }
    out[start..start + HEADER_LEN].copy_from_slice(&header(len));
    Ok(())
}

/// Resolves `name` on a thread of its own, never the caller's.
///
/// # Arguments
///
/// * `name` - The name.
/// * `port` - The port.
///
/// # Returns
///
/// A future of the name's addresses, at least one.
///
/// # Errors
///
/// The future returns the resolver's error, an error of kind
/// [`io::ErrorKind::NotFound`] if the name has no address, or the error spawning the
/// thread.
pub fn resolve(
    name: Arc<str>,
    port: u16,
) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send {
    let (answer, mut answered) = oneshot::channel();
    let spawned = thread::Builder::new()
        .name("exc1-resolve".into())
        .spawn(move || {
            let result = (&*name, port).to_socket_addrs().and_then(|addrs| {
                let addrs: Vec<_> = addrs.collect();
                if addrs.is_empty() {
                    Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{name} resolves to no address"),
                    ))
                } else {
                    Ok(addrs)
                }
            });
            // A thread that panics drops `answer` unsent instead: `Closed` below.
            answer.send(result);
        });
    async move {
        spawned?;
        poll_fn(|cx| answered.poll_recv(cx))
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::other(
                    "the resolving thread ended without an answer",
                ))
            })
    }
}

#[cfg(test)]
mod tests;
