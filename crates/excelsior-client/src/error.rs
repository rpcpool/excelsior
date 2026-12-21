//! What can go wrong, one type per operation, each holding only what can happen to it:
//! starting a client ([`StartError`]), connecting ([`ConnectError`]), joining
//! ([`JoinError`]), receiving ([`RecvError`]), changing the filter ([`UpdateError`]), and
//! allocating a payload's buffer ([`AllocError`]).

use std::io;

use excelsior_proto::{
    RequestId, delta::DeltaError, entries::EntryError, key_table::KeyTableApplyError,
};
use excelsior_wire::{
    DeltaReleaseError, ErrorCode, FrameError, KeyTableError, TerminalError, keys::ExpandError,
    zle::DecompressError,
};
use thiserror::Error;

use crate::addr::InvalidAddress;

/// Why a [`PayloadAllocator`](crate::alloc::PayloadAllocator) has no buffer for a
/// payload: not enough space for its bytes.
///
/// The client can't skip a message, so a receive that meets it ends the session
/// ([`RecvError::Alloc`]), as a join does ([`JoinError::Alloc`]).
///
/// # Examples
///
/// ```ignore
/// impl PayloadAllocator for MyPool {
///     fn alloc(&mut self, len: usize) -> Result<SlotMut, AllocError> {
///         self.claim(len).ok_or(AllocError::new(len))
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("no room for a payload of {requested} bytes")]
pub struct AllocError {
    /// The bytes asked for.
    requested: usize,
}

impl AllocError {
    /// Makes the error for a payload of `requested` bytes.
    ///
    /// # Arguments
    ///
    /// * `requested` - The payload's length, as [`PayloadAllocator::alloc`] was given it.
    ///
    /// [`PayloadAllocator::alloc`]: crate::alloc::PayloadAllocator::alloc
    ///
    /// # Returns
    ///
    /// The [`AllocError`].
    pub fn new(requested: usize) -> Self {
        Self { requested }
    }

    /// Returns the bytes asked for.
    ///
    /// # Returns
    ///
    /// The payload's length.
    pub fn requested(&self) -> usize {
        self.requested
    }
}

/// Why a client can't start. Nothing has connected then.
#[derive(Debug, Error)]
pub enum StartError {
    /// The token is longer than the hello frame allows.
    #[error("token of {len} bytes exceeds the {max}-byte limit")]
    TokenTooLong {
        /// The token's length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The IO thread couldn't start.
    #[error("can't start the IO thread: {0}")]
    Spawn(#[source] io::Error),
}

/// Why a connection couldn't be opened.
#[derive(Debug, Error)]
pub enum ConnectError {
    /// The address is a string that names no address. Nothing was tried.
    #[error(transparent)]
    InvalidAddress(#[from] InvalidAddress),
    /// The server's name doesn't resolve to any address.
    #[error("can't resolve the server's name: {0}")]
    Resolve(#[source] io::Error),
    /// None of the address's addresses connects; the error is the last one's. Also
    /// returned at once if the client's IO thread has stopped (its poll failed).
    #[error("can't connect: {0}")]
    Io(#[from] io::Error),
    /// The client has as many connections open as it can hold: one must close first.
    #[error("the client holds its limit of {max} connections")]
    TooManyConnections {
        /// The limit.
        max: usize,
    },
}

/// Why a join failed. The connection is closed then.
#[derive(Debug, Error)]
pub enum JoinError {
    /// No event kind was asked for: a session needs at least one. Nothing was sent.
    #[error("no event kind to subscribe to")]
    NoKinds,
    /// The filter has more addresses than one message can carry. Nothing was sent.
    #[error("a filter of {keys} addresses exceeds the {max}-address limit")]
    TooLarge {
        /// The filter's addresses, every list counted.
        keys: usize,
        /// The limit, [`MAX_KEYS`](crate::MAX_KEYS).
        max: usize,
    },
    /// The server refused the join with a terminal frame.
    #[error("the server refused the join ({code:?}): {message}")]
    Terminated {
        /// Why, as the protocol says it.
        code: ErrorCode,
        /// A detail for logs.
        message: String,
    },
    /// The payload allocator had no room for `Joined`.
    #[error("can't receive Joined: {0}")]
    Alloc(#[from] AllocError),
    /// The connection failed, or ended without a terminal frame, before `Joined`; or the
    /// client's IO thread stopped.
    #[error("connection failed: {0}")]
    Io(#[from] io::Error),
    /// The server sent something the protocol doesn't allow.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
}

/// Why a session ended.
///
/// A session ends once: the receive that meets the end returns its cause, after every
/// message received before it. What a receive after that returns is unspecified: today
/// it's [`RecvError::Closed`], and nothing should rely on that.
#[derive(Debug, Error)]
pub enum RecvError {
    /// The server ended the session with a terminal frame.
    #[error("the server ended the session ({code:?}): {message}")]
    Terminated {
        /// Why, as the protocol says it.
        code: ErrorCode,
        /// A detail for logs.
        message: String,
    },
    /// The payload allocator had no room for the next message. Its frame is never read,
    /// and the client closes the connection: a message can't be skipped.
    #[error("can't receive the next message: {0}")]
    Alloc(#[from] AllocError),
    /// The connection failed, or ended without a terminal frame.
    #[error("connection failed: {0}")]
    Io(#[from] io::Error),
    /// The server sent something the protocol doesn't allow.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// The session has ended; a previous receive returned why. Not part of the contract:
    /// see [`RecvError`].
    #[error("the session has ended")]
    Closed,
}

/// Why a filter change wasn't sent. The session carries on, unless it has ended.
#[derive(Debug, Error)]
pub enum UpdateError {
    /// The change has more addresses than one message can carry.
    #[error("a change of {keys} addresses exceeds the {max}-address limit")]
    TooLarge {
        /// The change's addresses, every list counted.
        keys: usize,
        /// The limit, [`MAX_KEYS`](crate::MAX_KEYS).
        max: usize,
    },
    /// Too many changes wait to be sent; the server takes at most a few a second.
    #[error("{capacity} changes already wait to be sent")]
    Full {
        /// How many may wait.
        capacity: usize,
    },
    /// The session has ended.
    #[error("the session has ended")]
    Closed,
}

/// Something the server sent that the protocol doesn't allow.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// A frame header that can't be accepted: an unknown kind, a kind a server never
    /// sends, a reserved bit set, or a payload past the limit.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// A terminal frame that doesn't parse.
    #[error("malformed terminal frame: {0}")]
    Terminal(#[from] TerminalError),
    /// A ZLE data frame that doesn't decompress.
    #[error("malformed ZLE frame: {0}")]
    Zle(#[from] DecompressError),
    /// A data frame with key references that doesn't expand: a bug, on one side or the
    /// other.
    #[error("malformed KEYS frame: {0}")]
    Keys(#[from] ExpandError),
    /// A data frame that isn't one `ServerMessage`.
    #[error("malformed message: {0}")]
    Malformed(#[from] protoview::DecodeError),
    /// An event or a `FilterUpdated` before `Joined`.
    #[error("message before Joined")]
    BeforeJoined,
    /// A second `Joined`.
    #[error("second Joined")]
    JoinedTwice,
    /// `Joined` names a wire protocol version other than this client's: the server
    /// speaks another on this connection, or, with 0, is older than the field. The join
    /// fails, and the connection closes.
    #[error("the server speaks wire protocol version {server}; this client speaks {client}")]
    VersionMismatch {
        /// The version `Joined` named; 0 if it named none.
        server: u32,
        /// This client's, [`PROTOCOL_VERSION`](crate::PROTOCOL_VERSION).
        client: u16,
    },
    /// A `FilterUpdated` that doesn't answer the oldest update in flight.
    #[error("FilterUpdated for unexpected request {0:?}")]
    UnknownRequest(RequestId),
    /// A malformed key table frame: a bug, on one side or the other.
    #[error("key table frame: {0}")]
    KeyTableFrame(#[from] KeyTableError),
    /// A key table frame whose version doesn't follow the last one's.
    #[error("key table: {0}")]
    KeyTable(#[from] KeyTableApplyError),
    /// An account entry frame malformed, or that doesn't rebuild exactly the payload it
    /// names: a bug, on one side or the other; nothing wrong was delivered.
    #[error("account entry: {0}")]
    AccountEntry(#[from] EntryError),
    /// An account delta frame malformed, or that doesn't expand to exactly the data it
    /// names (a patch for a delta entry not held or at another generation, a malformed
    /// patch, a wrong CRC): a bug, on one side or the other; nothing wrong was delivered.
    #[error("account delta: {0}")]
    AccountDelta(#[from] DeltaError),
    /// A malformed delta release frame: a bug, on one side or the other.
    #[error("delta release: {0}")]
    DeltaRelease(#[from] DeltaReleaseError),
}
