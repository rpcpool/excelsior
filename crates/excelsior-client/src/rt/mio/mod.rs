//! The mio runtime: [`MioRuntime`], whose IO thread owns every connection of its client.
//! It reads and frames what arrives, hands each [`Receiver`](crate::Receiver) its frames
//! through a ring, and writes what the [`Sender`](crate::Sender)s queue; it sleeps in the
//! poll while nothing happens. A [`Connector`] opens its streams: [`TcpConnector`] for TCP
//! and Unix sockets, `TlsConnector` for TLS over TCP (the `tls` feature, on by default),
//! or any [`TransportIO`].

pub(crate) mod io_thread;
mod tcp;
#[cfg(feature = "tls")]
mod tls;

use std::{
    io::{self, Read, Write},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

pub use self::tcp::{
    DEFAULT_KEEPALIVE_IDLE, DEFAULT_RECV_BUFFER, KEEPALIVE_INTERVAL, KEEPALIVE_PROBES, MioStream,
    TcpConnector,
};
#[cfg(feature = "tls")]
pub use self::tls::{TlsConnector, TlsConnectorBuilder, TlsError, TlsStream};

/// The IO thread's name unless [`MioRuntimeBuilder::thread_name`] sets another.
pub const DEFAULT_THREAD_NAME: &str = "exc1-client-mio-rt";
use super::{Runtime, Target, sealed};

/// A byte stream a [`MioRuntime`] runs a connection over: nonblocking, pollable by
/// `mio`, and owned by its IO thread alone. TCP and Unix sockets, or TLS over them.
///
/// Reads and writes are [`Read`] and [`Write`]'s, which TLS adapters implement:
///
/// * a write may be accepted without reaching the socket yet, as a TLS record that's
///   buffered: the IO thread [`flush`](Write::flush)es after writing, and waits for the
///   socket to be writable again while the flush would block;
/// * a read may leave bytes the stream holds back, as TLS does with what it decrypted:
///   the IO thread reads until a read would block, whatever the socket reports;
/// * a read may leave bytes to send, as a TLS handshake's next flight: the IO thread
///   flushes after reading when [`wants_flush`](TransportIO::wants_flush) says so.
///
/// Implemented for `mio`'s TCP and Unix streams, [`MioStream`], and, with the `tls`
/// feature, `TlsStream`.
///
/// # Examples
///
/// ```ignore
/// // TLS over TCP, with rustls's adapter doing the reads and writes:
/// impl TransportIO for TlsStream {
///     fn shutdown_write(&mut self) -> io::Result<()> {
///         self.tls.conn.send_close_notify();
///         self.tls.flush()?;
///         self.tls.sock.shutdown(Shutdown::Write)
///     }
/// }
/// ```
pub trait TransportIO: mio::event::Source + Read + Write + Send + 'static {
    /// Ends the sending side: what was written and flushed is the last the peer reads.
    /// A TCP shutdown; for TLS, a `close_notify` first.
    ///
    /// # Returns
    ///
    /// `Ok(())` once shut down.
    ///
    /// # Errors
    ///
    /// The stream's error; [`io::ErrorKind::WouldBlock`] if a `close_notify` couldn't be
    /// written yet, and the IO thread tries again once the socket is writable.
    fn shutdown_write(&mut self) -> io::Result<()>;

    /// Returns whether the stream has bytes to send that no write asked for, such as a
    /// TLS handshake's next flight after a read: the IO thread flushes after reading when
    /// it says so. A plain socket never has.
    ///
    /// # Returns
    ///
    /// `true` if the IO thread should flush; `false` by default.
    fn wants_flush(&self) -> bool {
        false
    }

    /// Makes closing the stream reset the connection, rather than end it gracefully:
    /// the IO thread asks for it when the application leaves a live session. The server
    /// then frees the session's place at once. A graceful close of a quiet subscriber
    /// holds the place until the server's keepalive finds the client gone, a minute or
    /// more, since the client's orphaned socket answers probes until its FIN times out.
    /// Does nothing by default.
    fn reset_on_close(&mut self) {}
}

/// Opens the byte stream a connection runs over, for a [`MioRuntime`]: TCP today, any
/// other byte stream tomorrow.
pub trait Connector {
    /// The stream.
    type IO: TransportIO;

    /// Starts opening a stream to `target`, without blocking, on the IO thread.
    ///
    /// A name has been resolved already: a connector is given each of its addresses in
    /// turn, until one connects.
    ///
    /// # Arguments
    ///
    /// * `target` - The server's address, resolved.
    ///
    /// # Returns
    ///
    /// The stream. It may still be connecting: its first write waits for it to become
    /// writable, as after a nonblocking `connect`.
    ///
    /// # Errors
    ///
    /// Returns the error if the stream can't even start connecting.
    fn connect(&mut self, target: Target<'_>) -> io::Result<Self::IO>;
}

/// Runs a client's connections on one IO thread of their own.
///
/// # Examples
///
/// ```ignore
/// // TCP and Unix sockets, unpinned:
/// let client = Client::builder().start(MioRuntime::default())?;
///
/// // Another transport:
/// let client = Client::builder().start(MioRuntime::new(MyConnector::new()))?;
/// ```
#[derive(Debug)]
pub struct MioRuntime<C = TcpConnector> {
    /// Opens the streams.
    connector: C,
    /// The IO thread's name.
    thread_name: String,
    /// The core the IO thread is pinned to, if any.
    core: Option<usize>,
    /// The most connections the IO thread holds at once.
    max_connections: usize,
    /// How long a connect and a join may take.
    deadlines: io_thread::Deadlines,
    /// The IO thread's delta pool, in bytes.
    delta_pool_size: usize,
}

impl Default for MioRuntime {
    /// Returns a runtime over TCP and Unix sockets whose IO thread isn't pinned to a core.
    ///
    /// # Returns
    ///
    /// The runtime.
    fn default() -> Self {
        Self::new(TcpConnector::new())
    }
}

impl<C: Connector> MioRuntime<C> {
    /// Returns a runtime over `connector`'s transport whose IO thread isn't pinned to a
    /// core.
    ///
    /// # Arguments
    ///
    /// * `connector` - Opens the connections' streams.
    ///
    /// # Returns
    ///
    /// The runtime.
    pub fn new(connector: C) -> Self {
        Self::builder(connector).build()
    }

    /// Returns a builder, to pin the IO thread to a core.
    ///
    /// # Arguments
    ///
    /// * `connector` - Opens the connections' streams.
    ///
    /// # Returns
    ///
    /// A [`MioRuntimeBuilder`] with the defaults.
    pub fn builder(connector: C) -> MioRuntimeBuilder<C> {
        MioRuntimeBuilder {
            runtime: MioRuntime {
                connector,
                thread_name: DEFAULT_THREAD_NAME.to_owned(),
                core: None,
                max_connections: io_thread::DEFAULT_MAX_CONNECTIONS,
                deadlines: io_thread::Deadlines {
                    connect: io_thread::DEFAULT_CONNECT_TIMEOUT,
                    join: io_thread::DEFAULT_JOIN_TIMEOUT,
                },
                delta_pool_size: crate::alloc::DEFAULT_DELTA_POOL_SIZE,
            },
        }
    }
}

impl<C: Connector + Send + 'static> sealed::Sealed for MioRuntime<C> {
    /// Spawns the IO thread, pinned if asked.
    ///
    /// # Arguments
    ///
    /// * `encoder` - Encodes the connections' messages, on the thread.
    ///
    /// # Returns
    ///
    /// The client's handle on the thread.
    ///
    /// # Errors
    ///
    /// The error spawning the thread, creating its poll, or pinning it;
    /// [`io::ErrorKind::InvalidInput`] for a connection limit past
    /// [`MAX_CONNECTIONS_LIMIT`](crate::MAX_CONNECTIONS_LIMIT), or a thread name holding a
    /// NUL byte.
    fn launch<E>(self, encoder: E) -> io::Result<Arc<io_thread::DriverHandle>>
    where
        E: excelsior_proto::ClientMessageEncoder + Send + 'static,
    {
        io_thread::start(
            self.connector,
            self.thread_name,
            self.core,
            self.max_connections,
            encoder,
            self.deadlines,
            self.delta_pool_size,
        )
    }
}

impl<C: Connector + Send + 'static> Runtime for MioRuntime<C> {}

/// Builds a [`MioRuntime`].
///
/// # Examples
///
/// ```ignore
/// // The IO thread named, pinned to core 3, holding up to 64 connections at once.
/// let runtime = MioRuntime::builder(TcpConnector::new())
///     .thread_name("indexer-mio")
///     .core(3)
///     .max_connections(NonZeroUsize::new(64).unwrap())
///     .build();
/// let client = Client::builder().start(runtime)?;
/// ```
#[derive(Debug)]
pub struct MioRuntimeBuilder<C> {
    /// The runtime so far.
    runtime: MioRuntime<C>,
}

impl<C: Connector> MioRuntimeBuilder<C> {
    /// Names the IO thread: [`DEFAULT_THREAD_NAME`] unless set.
    ///
    /// Linux shows only a thread name's first 15 bytes (in `top`, `ps` or
    /// `/proc/<pid>/task/*/comm`), so a name that must tell runtimes apart there should
    /// differ within them. The default shows as `exc1-client-mio`.
    ///
    /// # Arguments
    ///
    /// * `thread_name` - The name, without a NUL byte; with one, the client fails to start
    ///   with [`StartError::Spawn`](crate::StartError::Spawn).
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn thread_name(mut self, thread_name: impl Into<String>) -> Self {
        self.runtime.thread_name = thread_name.into();
        self
    }

    /// Pins the IO thread to a core.
    ///
    /// # Arguments
    ///
    /// * `core` - The core's id.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn core(mut self, core: usize) -> Self {
        self.runtime.core = Some(core);
        self
    }

    /// Sets the most connections the runtime holds at once, each one session:
    /// [`DEFAULT_MAX_CONNECTIONS`](crate::DEFAULT_MAX_CONNECTIONS) unless set. A connect
    /// past it fails with [`ConnectError::TooManyConnections`](crate::ConnectError::TooManyConnections).
    ///
    /// The IO thread's tables are sized for it when the client starts: a few hundred
    /// bytes per connection, and a connection's read-ahead buffer once it opens.
    ///
    /// # Arguments
    ///
    /// * `max_connections` - The limit, at most
    ///   [`MAX_CONNECTIONS_LIMIT`](crate::MAX_CONNECTIONS_LIMIT); past it, the client
    ///   fails to start with [`StartError::Spawn`](crate::StartError::Spawn).
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn max_connections(mut self, max_connections: NonZeroUsize) -> Self {
        self.runtime.max_connections = max_connections.get();
        self
    }

    /// Sets how long a connect may take, from the TCP connect to the opening written, the
    /// TLS handshake included: [`DEFAULT_CONNECT_TIMEOUT`](crate::DEFAULT_CONNECT_TIMEOUT)
    /// unless set. Past it, the connect fails with
    /// [`ConnectError::Io`](crate::ConnectError::Io) of kind
    /// [`TimedOut`](std::io::ErrorKind::TimedOut).
    ///
    /// # Arguments
    ///
    /// * `timeout` - The time; one too long for the clock to hold, such as
    ///   [`Duration::MAX`], is no deadline.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.runtime.deadlines.connect = timeout;
        self
    }

    /// Sets how long the server may take to answer a `Join`:
    /// [`DEFAULT_JOIN_TIMEOUT`](crate::DEFAULT_JOIN_TIMEOUT) unless set. Past it, the join
    /// fails with an IO error of kind [`TimedOut`](std::io::ErrorKind::TimedOut), and the
    /// connection closes.
    ///
    /// # Arguments
    ///
    /// * `timeout` - The time; one too long for the clock to hold, such as
    ///   [`Duration::MAX`], is no deadline.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn join_timeout(mut self, timeout: Duration) -> Self {
        self.runtime.deadlines.join = timeout;
        self
    }

    /// Sizes the IO thread's delta pool to `bytes`, rounded down to 4 KiB
    /// ([`DEFAULT_DELTA_POOL_SIZE`](crate::alloc::DEFAULT_DELTA_POOL_SIZE) unless set; 0
    /// puts every block on the heap). Its sessions keep their account entries and delta
    /// entries there, one block per entry. The pool is mapped and touched when the client
    /// starts, so an entry never faults memory in on the IO thread. A block that finds no
    /// room in it comes from the heap, counted (`exc1.client.delta.heap_fallbacks`): the
    /// session goes on.
    ///
    /// No account entry is freed during a session, so a session's account entries take at
    /// most 8 MiB with the server's default settings (2,048 entries of 4 KiB): about 15
    /// sessions per 125 MiB. The protocol bounds them at 4,096 entries of 16 KiB, 64 MiB,
    /// whatever the server sends. A delta entry holds an account's whole data, up to
    /// 10 MiB, until a delta release frees it.
    pub fn delta_pool_size(mut self, bytes: usize) -> Self {
        self.runtime.delta_pool_size = bytes;
        self
    }

    /// Returns the runtime.
    ///
    /// # Returns
    ///
    /// The [`MioRuntime`].
    pub fn build(self) -> MioRuntime<C> {
        self.runtime
    }
}
