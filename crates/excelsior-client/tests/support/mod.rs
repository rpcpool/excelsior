//! A scripted excelsior server for the client's tests: it accepts connections, reads what
//! the client sends, and writes whatever each test tells it to, valid or not.
//!
//! Everything waits at most [`WAIT`], so a broken client fails a test instead of hanging
//! it. No async runtime: futures run on `futures-lite`'s `block_on`, and [`within`] bounds
//! them with a deadline woken by a sleeping thread.

#![allow(dead_code, reason = "each test file uses part of the harness")]

use std::{
    future::Future,
    io::{self, Read, Write},
    mem::MaybeUninit,
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use excelsior_client::{
    Client, ClientBuilder, Connection, Kind, Message, MioRuntime, Receiver, RecvError, Sender,
    ServerAddr, StartError, Subscription, TcpConnector,
    alloc::{ByteSize, PayloadAllocator},
    encode::ClientMessageEncoder,
    filter,
};
use excelsior_prost::v1::{
    self, ClientMessage, ServerMessage, client_message, event, server_message,
};
use excelsior_wire::{
    ErrorCode, FrameKind, HEADER_LEN, Hello, MAX_HELLO_PAYLOAD, MAX_TERMINAL_FRAME,
    PROTOCOL_VERSION, Terminal, frame_header, header, parse_data_header, parse_kind_header,
};
use prost::Message as _;
use uuid::Uuid;

/// The longest any step of a test waits.
pub const WAIT: Duration = Duration::from_secs(5);

/// The send buffer [`ServerEnd::send_until_full`] stalls a client with. Left to the
/// kernel, a loopback socket's grows to `tcp_wmem`'s max (4 MiB, about 230,000 slot
/// events), and the client takes longer than [`WAIT`] to read back enough of that
/// backlog for [`ServerEnd::send_pending`]'s write on a loaded machine.
const STALL_SEND_BUFFER: libc::c_int = 64 << 10;

/// The receive buffer a client asks for when a test stalls one of its sessions
/// ([`TestRuntime::start_stalling`]), so [`ServerEnd::send_until_full`] fills the socket
/// within its million events.
///
/// The client's default is 32 MiB, which Linux doubles. Where `net.core.rmem_max` allows
/// it, a probe on a loaded machine saw all million slot events (12 MB) sit unread in the
/// client's 64 MiB buffer, the server's writes coalesced into large segments: the
/// socket never filled. On a quiet machine each event went out in a segment of its own,
/// whose overhead filled the buffer long before, so the tests passed.
pub const STALL_RECV_BUFFER: ByteSize = ByteSize::kib(64);

/// The session id [`ServerEnd::send_joined`] reports: a UUIDv7.
pub const SESSION_ID: Uuid = Uuid::from_u128(0x0190_e7a4_5b2c_7d3e_9f01_2345_6789_abcd);

/// The instance id [`ServerEnd::send_joined`] reports.
pub const INSTANCE: u64 = 0xfeed_beef;

/// The server version [`ServerEnd::send_joined`] reports.
pub const SERVER_VERSION: &str = "excelsior-geyser-plugin/0.1.0 (agave/4.3.2)";

/// The accounts kept for deltas that [`ServerEnd::send_joined`] reports.
pub const DELTA_MAX_ACCOUNTS: u32 = 4096;

/// The minimum data length for a delta that [`ServerEnd::send_joined`] reports.
pub const DELTA_MIN_DATA_LEN: u32 = 4096;

/// The longest client frame the test server reads, the real server's default.
const MAX_CLIENT_FRAME: usize = 256 << 10;

/// A runtime a test runs its client on: every API test runs once per runtime, through
/// [`runtime_tests!`].
pub trait TestRuntime {
    /// Starts `builder`'s client on this runtime.
    ///
    /// # Arguments
    ///
    /// * `builder` - The client's settings.
    ///
    /// # Returns
    ///
    /// The running [`Client`].
    ///
    /// # Errors
    ///
    /// As [`ClientBuilder::start`].
    fn start<E>(builder: ClientBuilder<E>) -> Result<Client, StartError>
    where
        E: ClientMessageEncoder + Send + 'static;

    /// Starts `builder`'s client on this runtime, each TCP socket's receive buffer fixed
    /// at [`STALL_RECV_BUFFER`]: for a test that stalls a session with
    /// [`ServerEnd::send_until_full`].
    ///
    /// # Arguments
    ///
    /// * `builder` - The client's settings.
    ///
    /// # Returns
    ///
    /// The running [`Client`].
    ///
    /// # Errors
    ///
    /// As [`ClientBuilder::start`].
    fn start_stalling<E>(builder: ClientBuilder<E>) -> Result<Client, StartError>
    where
        E: ClientMessageEncoder + Send + 'static;
}

/// [`MioRuntime`]: the client's own IO thread.
pub struct Mio;

impl TestRuntime for Mio {
    fn start<E>(builder: ClientBuilder<E>) -> Result<Client, StartError>
    where
        E: ClientMessageEncoder + Send + 'static,
    {
        builder.start(MioRuntime::default())
    }

    fn start_stalling<E>(builder: ClientBuilder<E>) -> Result<Client, StartError>
    where
        E: ClientMessageEncoder + Send + 'static,
    {
        builder.start(MioRuntime::new(
            TcpConnector::new().recv_buffer(Some(STALL_RECV_BUFFER)),
        ))
    }
}

/// Runs each listed test, a function generic over [`TestRuntime`], once per runtime: as
/// `on_mio::<name>`; a runtime added later gets a module of its own.
#[macro_export]
macro_rules! runtime_tests {
    ($($name:ident),* $(,)?) => {
        mod on_mio {
            $(
                #[test]
                fn $name() {
                    super::$name::<$crate::support::Mio>();
                }
            )*
        }

    };
}

/// A listener on a free loopback port, plain or TLS, or on a Unix socket.
pub struct FakeServer {
    /// The listener, nonblocking so accepting can give up.
    listener: Listener,
}

/// A [`FakeServer`]'s listener.
enum Listener {
    /// On a loopback port.
    Tcp(TcpListener),
    /// On a Unix socket, at a path removed when the server drops.
    Unix(UnixListener, PathBuf),
    /// On a loopback port, each connection a TLS session with this configuration.
    Tls(TcpListener, Arc<rustls::ServerConfig>),
}

impl FakeServer {
    /// Listens on a free loopback port.
    ///
    /// # Returns
    ///
    /// The server.
    pub fn bind() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        Self {
            listener: Listener::Tcp(listener),
        }
    }

    /// Listens on a free loopback port for TLS: each connection's handshake runs on the
    /// first read or write of its [`ServerEnd`].
    ///
    /// # Arguments
    ///
    /// * `config` - The server's TLS configuration.
    ///
    /// # Returns
    ///
    /// The server.
    pub fn bind_tls(config: Arc<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        Self {
            listener: Listener::Tls(listener, config),
        }
    }

    /// Listens on a Unix socket at a path of its own in the temporary directory.
    ///
    /// # Returns
    ///
    /// The server.
    pub fn bind_unix() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "excelsior-client-test-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind a Unix socket");
        listener.set_nonblocking(true).expect("nonblocking");
        Self {
            listener: Listener::Unix(listener, path),
        }
    }

    /// Returns the loopback address a TCP server listens on.
    ///
    /// # Returns
    ///
    /// The listener's address.
    ///
    /// # Panics
    ///
    /// If the server listens on a Unix socket.
    pub fn addr(&self) -> SocketAddr {
        match &self.listener {
            Listener::Tcp(listener) | Listener::Tls(listener, _) => {
                listener.local_addr().expect("local address")
            }
            Listener::Unix(..) => panic!("a Unix socket server has no IP address"),
        }
    }

    /// Returns the path a Unix socket server listens on.
    ///
    /// # Returns
    ///
    /// The socket's path.
    ///
    /// # Panics
    ///
    /// If the server listens on TCP.
    pub fn path(&self) -> &Path {
        match &self.listener {
            Listener::Unix(_, path) => path,
            Listener::Tcp(_) | Listener::Tls(..) => panic!("a TCP server has no path"),
        }
    }

    /// Returns the address clients connect to, whichever kind it is.
    ///
    /// # Returns
    ///
    /// The [`ServerAddr`].
    pub fn server_addr(&self) -> ServerAddr {
        match &self.listener {
            Listener::Tcp(_) | Listener::Tls(..) => ServerAddr::Socket(self.addr()),
            Listener::Unix(_, path) => ServerAddr::Unix(path.clone()),
        }
    }

    /// Starts a client with the defaults, on runtime `R`.
    ///
    /// # Returns
    ///
    /// The [`Client`].
    pub fn client<R: TestRuntime>(&self) -> Client {
        R::start(Client::builder()).expect("start the client")
    }

    /// Accepts the next connection.
    ///
    /// # Returns
    ///
    /// The server's end of it.
    ///
    /// # Panics
    ///
    /// If no client connects within [`WAIT`].
    pub fn accept(&self) -> ServerEnd {
        let deadline = Instant::now() + WAIT;
        loop {
            match self.try_accept() {
                Ok(stream) => {
                    return ServerEnd {
                        stream,
                        pending: Vec::new(),
                    };
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no client connected");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
    }

    /// Returns whether a connection is waiting to be accepted.
    ///
    /// # Returns
    ///
    /// `true` if a client has connected.
    pub fn has_connection(&self) -> bool {
        match self.try_accept() {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
            Err(e) => panic!("accept: {e}"),
        }
    }

    /// Accepts a connection if one waits, blocking with timeouts once accepted.
    ///
    /// # Returns
    ///
    /// The connection's stream.
    ///
    /// # Errors
    ///
    /// `WouldBlock` if none waits, or the accept's error.
    fn try_accept(&self) -> io::Result<Stream> {
        let stream = match &self.listener {
            Listener::Tcp(listener) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(WAIT))?;
                stream.set_write_timeout(Some(WAIT))?;
                Stream::Tcp(stream)
            }
            Listener::Unix(listener, _) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(WAIT))?;
                stream.set_write_timeout(Some(WAIT))?;
                Stream::Unix(stream)
            }
            Listener::Tls(listener, config) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(WAIT))?;
                stream.set_write_timeout(Some(WAIT))?;
                let connection =
                    rustls::ServerConnection::new(Arc::clone(config)).map_err(io::Error::other)?;
                Stream::Tls(Box::new(rustls::StreamOwned::new(connection, stream)))
            }
        };
        Ok(stream)
    }
}

impl Drop for FakeServer {
    /// Removes a Unix socket's file.
    fn drop(&mut self) {
        if let Listener::Unix(_, path) = &self.listener {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The server's end of a connection: TCP, Unix, or TLS over TCP.
enum Stream {
    /// Over TCP.
    Tcp(TcpStream),
    /// Over a Unix socket.
    Unix(UnixStream),
    /// TLS over TCP; each write is flushed into the socket at once.
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Stream {
    /// Returns the TCP socket under a TCP or TLS stream.
    ///
    /// # Returns
    ///
    /// The socket, or [`None`] for a Unix socket.
    fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Tcp(stream) => Some(stream),
            Self::Tls(stream) => Some(&stream.sock),
            Self::Unix(_) => None,
        }
    }

    /// Returns the stream's fd.
    ///
    /// # Returns
    ///
    /// The raw fd.
    fn raw_fd(&self) -> std::os::fd::RawFd {
        match self {
            Self::Tcp(stream) => std::os::fd::AsRawFd::as_raw_fd(stream),
            Self::Unix(stream) => std::os::fd::AsRawFd::as_raw_fd(stream),
            Self::Tls(stream) => std::os::fd::AsRawFd::as_raw_fd(&stream.sock),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Unix(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Unix(stream) => stream.write(buf),
            // Flushed at once, so a test's write reaches the socket as on plain TCP.
            Self::Tls(stream) => {
                let written = stream.write(buf)?;
                stream.flush()?;
                Ok(written)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Unix(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// What a client's hello frame said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloSeen {
    /// The protocol version.
    pub protocol_version: u16,
    /// The token.
    pub token: String,
    /// The client's name.
    pub client_name: String,
}

/// The server's end of one accepted connection.
pub struct ServerEnd {
    /// The socket.
    stream: Stream,
    /// What [`ServerEnd::send_until_full`] couldn't write: the rest of a frame the
    /// client's full socket cut, written first by [`ServerEnd::send_pending`].
    pending: Vec<u8>,
}

impl ServerEnd {
    /// Reads the client's 4-byte preamble.
    ///
    /// # Returns
    ///
    /// The preamble's bytes.
    pub fn read_preamble(&mut self) -> [u8; 4] {
        let mut preamble = [0; 4];
        self.stream.read_exact(&mut preamble).expect("preamble");
        preamble
    }

    /// Reads the client's hello frame.
    ///
    /// # Returns
    ///
    /// What it said.
    pub fn read_hello(&mut self) -> HelloSeen {
        let len = parse_kind_header(self.read_header(), FrameKind::Hello, MAX_HELLO_PAYLOAD)
            .expect("a hello frame header");
        let payload = self.read_exact(len);
        let hello = Hello::decode(&payload).expect("a valid hello");
        HelloSeen {
            protocol_version: hello.protocol_version,
            token: hello.token.to_owned(),
            client_name: hello.client_name.to_owned(),
        }
    }

    /// Reads what a connection sends first: the preamble, checked, and the hello.
    ///
    /// # Returns
    ///
    /// What the hello said.
    pub fn read_opening(&mut self) -> HelloSeen {
        assert_eq!(&self.read_preamble(), b"EXC1");
        self.read_hello()
    }

    /// Reads one data frame's payload, whatever it holds.
    ///
    /// # Returns
    ///
    /// The payload.
    pub fn read_payload(&mut self) -> Vec<u8> {
        let len = parse_data_header(self.read_header(), MAX_CLIENT_FRAME).expect("a data frame");
        self.read_exact(len)
    }

    /// Reads one `ClientMessage`.
    ///
    /// # Returns
    ///
    /// Its kind.
    pub fn read_message(&mut self) -> client_message::Kind {
        ClientMessage::decode(self.read_payload().as_slice())
            .expect("a ClientMessage")
            .kind
            .expect("a ClientMessage with a kind")
    }

    /// Reads a `Join`.
    ///
    /// # Returns
    ///
    /// The `Join`.
    pub fn read_join(&mut self) -> v1::Join {
        match self.read_message() {
            client_message::Kind::Join(join) => join,
            other => panic!("expected a Join, got {other:?}"),
        }
    }

    /// Reads an `UpdateFilter`.
    ///
    /// # Returns
    ///
    /// The `UpdateFilter`.
    pub fn read_update(&mut self) -> v1::UpdateFilter {
        match self.read_message() {
            client_message::Kind::UpdateFilter(update) => update,
            other => panic!("expected an UpdateFilter, got {other:?}"),
        }
    }

    /// Reads the opening and the `Join`, and accepts the join with
    /// [`ServerEnd::send_joined`].
    ///
    /// # Returns
    ///
    /// The `Join`.
    pub fn accept_join(&mut self) -> v1::Join {
        self.read_opening();
        let join = self.read_join();
        self.send_joined();
        join
    }

    /// Sends one `ServerMessage`.
    ///
    /// # Arguments
    ///
    /// * `kind` - What it holds.
    ///
    /// # Returns
    ///
    /// The payload's length.
    pub fn send(&mut self, kind: server_message::Kind) -> usize {
        let payload = ServerMessage { kind: Some(kind) }.encode_to_vec();
        self.send_data(&payload);
        payload.len()
    }

    /// Sends a data frame holding `payload`, whatever it is.
    ///
    /// # Arguments
    ///
    /// * `payload` - The frame's payload.
    pub fn send_data(&mut self, payload: &[u8]) {
        let mut frame = header(payload.len()).to_vec();
        frame.extend_from_slice(payload);
        self.send_raw(&frame);
    }

    /// Sends `Joined`, as [`SESSION_ID`] of [`INSTANCE`], from [`SERVER_VERSION`].
    ///
    /// # Returns
    ///
    /// The payload's length.
    pub fn send_joined(&mut self) -> usize {
        self.send(server_message::Kind::Joined(v1::Joined {
            session_id: SESSION_ID.as_bytes().to_vec(),
            instance_id: INSTANCE,
            server_version: SERVER_VERSION.to_owned(),
            protocol_version: u32::from(PROTOCOL_VERSION),
            delta_max_accounts: DELTA_MAX_ACCOUNTS,
            delta_min_data_len: DELTA_MIN_DATA_LEN,
        }))
    }

    /// Returns a slot-status event for `slot`.
    ///
    /// # Arguments
    ///
    /// * `slot` - The event's slot.
    ///
    /// # Returns
    ///
    /// The message's kind.
    fn slot_event(slot: u64) -> server_message::Kind {
        server_message::Kind::Event(v1::Event {
            payload: Some(event::Payload::SlotStatus(v1::SlotStatus {
                slot,
                ..v1::SlotStatus::default()
            })),
        })
    }

    /// Sends a slot-status event for `slot`.
    ///
    /// # Arguments
    ///
    /// * `slot` - The event's slot.
    ///
    /// # Returns
    ///
    /// The payload's length.
    pub fn send_slot(&mut self, slot: u64) -> usize {
        self.send(Self::slot_event(slot))
    }

    /// Sends a slot-status event for `slot`, unless the connection is gone.
    ///
    /// # Arguments
    ///
    /// * `slot` - The event's slot.
    ///
    /// # Returns
    ///
    /// `false` if the write failed or timed out.
    pub fn try_send_slot(&mut self, slot: u64) -> bool {
        let payload = ServerMessage {
            kind: Some(Self::slot_event(slot)),
        }
        .encode_to_vec();
        let mut frame = header(payload.len()).to_vec();
        frame.extend_from_slice(&payload);
        self.stream.write_all(&frame).is_ok()
    }

    /// Sends `FilterUpdated`.
    ///
    /// # Arguments
    ///
    /// * `request_id` - The update's id.
    ///
    /// # Returns
    ///
    /// The payload's length.
    pub fn send_filter_updated(&mut self, request_id: u64) -> usize {
        self.send(server_message::Kind::FilterUpdated(v1::FilterUpdated {
            request_id,
        }))
    }

    /// Sends a terminal frame.
    ///
    /// # Arguments
    ///
    /// * `code` - Why the session ends.
    /// * `message` - The detail.
    pub fn send_terminal(&mut self, code: ErrorCode, message: &str) {
        let mut frame = [0; MAX_TERMINAL_FRAME];
        let len = Terminal { code, message }
            .encode(&mut frame)
            .expect("a terminal frame");
        self.send_raw(&frame[..len]);
    }

    /// Sends a frame header of any kind and length, with no payload.
    ///
    /// # Arguments
    ///
    /// * `kind` - The header's kind.
    /// * `len` - The length it announces.
    pub fn send_header(&mut self, kind: FrameKind, len: usize) {
        self.send_raw(&frame_header(kind, len));
    }

    /// Sends bytes as they are.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The bytes.
    pub fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("send");
    }

    /// Sends slot-status events for `first_slot`, `first_slot + 1`, … until the client's
    /// socket takes no more, without waiting: the client has stopped reading. The rest of
    /// the last frame, cut where the socket filled, waits for [`ServerEnd::send_pending`].
    ///
    /// The socket's send buffer is fixed at [`STALL_SEND_BUFFER`] first, so the backlog
    /// stays a few thousand events whatever the kernel's autotuning would grow it to. The
    /// client's receive buffer must be small too: start it with
    /// [`TestRuntime::start_stalling`].
    ///
    /// # Arguments
    ///
    /// * `first_slot` - The first event's slot.
    ///
    /// # Returns
    ///
    /// How many events were started, the last one perhaps cut.
    ///
    /// # Panics
    ///
    /// If the write fails, or the socket never fills within a million events.
    pub fn send_until_full(&mut self, first_slot: u64) -> u64 {
        assert!(self.pending.is_empty(), "send the pending bytes first");
        self.set_send_buffer(STALL_SEND_BUFFER);
        self.set_nonblocking(true);
        let mut started = 0;
        while started < 1_000_000 {
            let payload = ServerMessage {
                kind: Some(Self::slot_event(first_slot + started)),
            }
            .encode_to_vec();
            let mut frame = header(payload.len()).to_vec();
            frame.extend_from_slice(&payload);
            let mut written = 0;
            while written < frame.len() {
                match self.stream.write(&frame[written..]) {
                    Ok(n) => written += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("send: {e}"),
                }
            }
            if written < frame.len() {
                if written > 0 {
                    started += 1;
                    self.pending = frame[written..].to_vec();
                }
                self.set_nonblocking(false);
                return started;
            }
            started += 1;
        }
        panic!(
            "the client's socket never filled: was it started with \
             TestRuntime::start_stalling?"
        );
    }

    /// Writes the rest of the frame [`ServerEnd::send_until_full`] cut, waiting for the
    /// client to make room.
    pub fn send_pending(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        self.send_raw(&pending);
    }

    /// Fixes the socket's send buffer, which turns the kernel's autotuning of it off.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The size asked for; Linux doubles it for its bookkeeping.
    ///
    /// # Panics
    ///
    /// If the kernel refuses the size.
    fn set_send_buffer(&mut self, bytes: libc::c_int) {
        let fd = self.stream.raw_fd();
        // SAFETY: `bytes` is a valid `SO_SNDBUF` value for the stream's open socket.
        let set = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&bytes as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "SO_SNDBUF: {}", io::Error::last_os_error());
    }

    /// Switches the socket between blocking, with [`WAIT`]'s timeouts, and not.
    ///
    /// # Arguments
    ///
    /// * `nonblocking` - Whether writes and reads return at once.
    fn set_nonblocking(&mut self, nonblocking: bool) {
        let result = match &self.stream {
            Stream::Tcp(stream) => stream.set_nonblocking(nonblocking),
            Stream::Unix(stream) => stream.set_nonblocking(nonblocking),
            Stream::Tls(stream) => stream.sock.set_nonblocking(nonblocking),
        };
        result.expect("switch the socket's blocking mode");
    }

    /// Resets the connection, as a crashed server or a middlebox does: the client reads a
    /// connection reset, not the end of the stream.
    ///
    /// # Panics
    ///
    /// Over a Unix socket, which has no reset.
    pub fn reset(self) {
        let Some(stream) = self.stream.tcp() else {
            panic!("only a TCP connection resets");
        };
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `linger` is a valid `SO_LINGER` value for the stream's open socket.
        let set = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(stream),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "set SO_LINGER");
        // Closed with a zero linger: the kernel sends a reset.
        drop(self);
    }

    /// Ends the connection from the server's side, as a server that goes away does: the
    /// client reads the end of the stream. Over TLS, a `close_notify` comes first, so the
    /// end is a clean one.
    pub fn close(&mut self) {
        if let Stream::Tls(stream) = &mut self.stream {
            stream.conn.send_close_notify();
            stream.flush().expect("send close_notify");
        }
        self.close_without_notify();
    }

    /// Updates the server's TLS sending key: a `KeyUpdate` asking the client to update
    /// its own too, which it must answer before anything else it sends.
    ///
    /// # Panics
    ///
    /// If the connection isn't TLS.
    pub fn update_tls_key(&mut self) {
        let Stream::Tls(stream) = &mut self.stream else {
            panic!("not a TLS connection");
        };
        stream.conn.refresh_traffic_keys().expect("a key update");
        stream.flush().expect("send the KeyUpdate");
    }

    /// Ends the connection with no TLS `close_notify`, as a TLS stream cut short: the
    /// TCP end of stream alone.
    pub fn close_without_notify(&mut self) {
        let result = match &self.stream {
            Stream::Unix(stream) => stream.shutdown(std::net::Shutdown::Both),
            stream => stream
                .tcp()
                .expect("TCP or TLS")
                .shutdown(std::net::Shutdown::Both),
        };
        result.expect("shut the connection down");
    }

    /// Returns the server name the TLS client asked for (SNI).
    ///
    /// # Returns
    ///
    /// The name, or [`None`] if it sent none or the connection isn't TLS.
    pub fn server_name(&self) -> Option<String> {
        match &self.stream {
            Stream::Tls(stream) => stream.conn.server_name().map(str::to_owned),
            Stream::Tcp(_) | Stream::Unix(_) => None,
        }
    }

    /// Returns whether the client has closed its sending side: the next read is the end
    /// of the stream.
    ///
    /// # Returns
    ///
    /// `true` at the end of the stream or a reset, `false` if bytes arrive instead.
    ///
    /// # Panics
    ///
    /// If nothing arrives within [`WAIT`].
    pub fn client_closed(&mut self) -> bool {
        let mut byte = [0; 1];
        match self.stream.read(&mut byte) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => true,
            Err(e) => panic!("waiting for the client to close: {e}"),
        }
    }

    /// Reads until the client closes or the connection fails, whatever comes before: for
    /// a TLS server whose handshake the client gives up.
    ///
    /// # Returns
    ///
    /// `Ok(())` at the end of the stream, or the read's error.
    ///
    /// # Errors
    ///
    /// The read's error: a TLS alert, a reset, or [`WAIT`] passing.
    pub fn client_closed_or_failed(&mut self) -> io::Result<()> {
        let mut buf = [0; 256];
        loop {
            if self.stream.read(&mut buf)? == 0 {
                return Ok(());
            }
        }
    }

    /// Reads a frame header.
    ///
    /// # Returns
    ///
    /// Its 4 bytes.
    fn read_header(&mut self) -> [u8; HEADER_LEN] {
        let mut header = [0; HEADER_LEN];
        self.stream.read_exact(&mut header).expect("a frame header");
        header
    }

    /// Reads exactly `len` bytes.
    ///
    /// # Arguments
    ///
    /// * `len` - How many.
    ///
    /// # Returns
    ///
    /// The bytes.
    fn read_exact(&mut self, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        self.stream.read_exact(&mut bytes).expect("a payload");
        bytes
    }
}

/// Runs the server's side of an exchange on its own thread, while the test awaits the
/// client's side.
///
/// # Arguments
///
/// * `end` - The server's end.
/// * `steps` - What the server does.
///
/// # Returns
///
/// The thread, which gives the end back.
pub fn script(
    mut end: ServerEnd,
    steps: impl FnOnce(&mut ServerEnd) + Send + 'static,
) -> JoinHandle<ServerEnd> {
    thread::spawn(move || {
        steps(&mut end);
        end
    })
}

/// A future ready at a deadline, woken by a thread that sleeps until then.
struct Deadline {
    /// When it's ready.
    at: Instant,
    /// Whether the timer thread has it.
    armed: bool,
}

impl Future for Deadline {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= self.at {
            return Poll::Ready(());
        }
        if !self.armed {
            self.armed = true;
            timer()
                .send((self.at, cx.waker().clone()))
                .expect("the timer thread runs for the whole test binary");
        }
        Poll::Pending
    }
}

/// The deadlines waiting to be woken, one thread for every [`Deadline`] of the test
/// binary: a thread per deadline, each asleep for [`WAIT`], would pile up past the
/// system's thread limit in tests that receive thousands of messages.
///
/// # Returns
///
/// Where to send a deadline and the waker to wake at it.
fn timer() -> &'static std::sync::mpsc::Sender<(Instant, std::task::Waker)> {
    static TIMER: std::sync::OnceLock<std::sync::mpsc::Sender<(Instant, std::task::Waker)>> =
        std::sync::OnceLock::new();
    TIMER.get_or_init(|| {
        let (deadlines, waiting) = std::sync::mpsc::channel::<(Instant, std::task::Waker)>();
        thread::spawn(move || {
            let mut pending: Vec<(Instant, std::task::Waker)> = Vec::new();
            loop {
                let now = Instant::now();
                pending.retain(|(at, waker)| {
                    let due = *at <= now;
                    if due {
                        waker.wake_by_ref();
                    }
                    !due
                });
                let next = pending.iter().map(|(at, _)| *at).min();
                let received = match next {
                    Some(at) => waiting.recv_timeout(at.saturating_duration_since(now)),
                    None => waiting
                        .recv()
                        .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected),
                };
                match received {
                    Ok(deadline) => pending.push(deadline),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        deadlines
    })
}

/// Runs a future to completion on the calling thread, for at most [`WAIT`].
///
/// # Arguments
///
/// * `future` - The future.
///
/// # Returns
///
/// Its output.
///
/// # Panics
///
/// If it isn't done within [`WAIT`].
pub fn within<F: Future>(future: F) -> F::Output {
    let deadline = Deadline {
        at: Instant::now() + WAIT,
        armed: false,
    };
    futures_lite::future::block_on(futures_lite::future::or(
        async { Some(future.await) },
        async {
            deadline.await;
            None
        },
    ))
    .expect("not done within WAIT")
}

/// Connects `client` to `server`.
///
/// # Arguments
///
/// * `client` - The client.
/// * `server` - The server to connect to.
///
/// # Returns
///
/// The [`Connection`].
///
/// # Panics
///
/// If the connection fails, or takes longer than [`WAIT`].
pub fn connect(client: &Client, server: &FakeServer) -> Connection {
    within(client.connect(server.server_addr())).expect("connect")
}

/// Builds a subscription to `kinds`, each kind that takes rules with one rule of every
/// event.
///
/// # Arguments
///
/// * `kinds` - The kinds.
///
/// # Returns
///
/// The subscription.
pub fn subscription_of(kinds: impl IntoIterator<Item = Kind>) -> Subscription {
    let mut subscription = Subscription::new();
    for kind in kinds {
        match kind {
            Kind::Account => {
                subscription.account_rule(filter::account().any());
            }
            Kind::Transaction => {
                subscription.transaction_rule(filter::transaction().any());
            }
            Kind::DeshredTransaction => {
                subscription.deshred_transaction_rule(filter::transaction().any());
            }
            Kind::Program => {
                subscription.program_rule(filter::program().any());
            }
            Kind::Entry => subscription.entry(),
            Kind::BlockMeta => subscription.block_meta(),
            Kind::BlockFooter => subscription.block_footer(),
        }
    }
    subscription
}

/// Opens a session on `client`: connects, and joins with `subscription`, while the server
/// accepts the join with [`ServerEnd::send_joined`].
///
/// # Arguments
///
/// * `server` - The server.
/// * `client` - A client reaching it.
/// * `subscription` - The subscription to join with.
///
/// # Returns
///
/// The session's halves, and the server's end with the `Join` it read.
pub fn session_with(
    server: &FakeServer,
    client: &Client,
    subscription: Subscription,
) -> (Sender, Receiver, ServerEnd, v1::Join) {
    let connection = connect(client, server);
    let end = server.accept();
    let (sent, join) = std::sync::mpsc::channel();
    let server_side = script(end, move |end| {
        sent.send(end.accept_join()).expect("the test waits");
    });
    let (sender, receiver) = within(connection.join(subscription)).expect("join");
    let end = server_side.join().expect("the server's side");
    (sender, receiver, end, join.recv().expect("the Join"))
}

/// Opens a slot-status session on `client`, with an empty filter, reading payloads into
/// buffers from `allocator`.
///
/// # Arguments
///
/// * `server` - The server.
/// * `client` - A client reaching it.
/// * `allocator` - The session's allocator.
///
/// # Returns
///
/// The session's halves and the server's end.
pub fn session_on<A: PayloadAllocator>(
    server: &FakeServer,
    client: &Client,
    allocator: A,
) -> (Sender, Receiver<A>, ServerEnd) {
    let connection = connect(client, server);
    let server_side = script(server.accept(), |end| {
        end.accept_join();
    });
    let (sender, receiver) =
        within(connection.join_with(allocator, subscription_of([Kind::BlockMeta]))).expect("join");
    (
        sender,
        receiver,
        server_side.join().expect("the server's side"),
    )
}

/// Opens a slot-status session on `client`, with an empty filter.
///
/// # Arguments
///
/// * `server` - The server.
/// * `client` - A client reaching it.
///
/// # Returns
///
/// The session's halves and the server's end.
pub fn session(server: &FakeServer, client: &Client) -> (Sender, Receiver, ServerEnd) {
    let (sender, receiver, end, _) =
        session_with(server, client, subscription_of([Kind::BlockMeta]));
    (sender, receiver, end)
}

/// Receives the next message, waiting at most [`WAIT`].
///
/// # Arguments
///
/// * `receiver` - The session's receiver.
///
/// # Returns
///
/// The message.
///
/// # Panics
///
/// If the session ends, or no message arrives in time.
pub fn next<A: PayloadAllocator>(receiver: &mut Receiver<A>) -> Message<A::Buf> {
    within(receiver.recv_one()).expect("the session is running")
}

/// [`Receiver::recv_into_slice`] with a batch of one, for tests that take one message at a time.
pub trait RecvOne<A: PayloadAllocator> {
    /// Waits for the next message, or the session's end.
    fn recv_one(&mut self) -> impl Future<Output = Result<Message<A::Buf>, RecvError>> + Send;
}

impl<A: PayloadAllocator> RecvOne<A> for Receiver<A> {
    async fn recv_one(&mut self) -> Result<Message<A::Buf>, RecvError> {
        let mut messages = [const { MaybeUninit::uninit() }];
        assert_eq!(
            self.recv_into_slice(&mut messages).await?,
            1,
            "a batch of one"
        );
        let [message] = messages;
        // SAFETY: `recv_into_slice` initialized the one element it counted.
        Ok(unsafe { message.assume_init() })
    }
}

/// Receives the next message and returns the slot of the slot-status event it must be.
///
/// # Arguments
///
/// * `receiver` - The session's receiver.
///
/// # Returns
///
/// The event's slot.
///
/// # Panics
///
/// As [`next`], or if the message isn't a slot-status event.
pub fn next_slot<A: PayloadAllocator>(receiver: &mut Receiver<A>) -> u64 {
    slot_of(next(receiver))
}

/// Returns the slot of a slot-status event.
///
/// # Arguments
///
/// * `message` - The message.
///
/// # Returns
///
/// The event's slot.
///
/// # Panics
///
/// If the message isn't a slot-status event.
pub fn slot_of<B: AsRef<[u8]>>(message: Message<B>) -> u64 {
    use excelsior_client::views::event::Payload;
    let Message::Event(event) = message else {
        panic!("expected an event, got {message:?}");
    };
    match event.payload() {
        Some(Payload::SlotStatus(status)) => status.slot(),
        other => panic!("expected a slot status, got {other:?}"),
    }
}

/// Receives until the session ends, waiting at most [`WAIT`].
///
/// # Arguments
///
/// * `receiver` - The session's receiver.
///
/// # Returns
///
/// Why the session ended.
///
/// # Panics
///
/// If a message arrives instead, or nothing does in time.
pub fn end_of<A: PayloadAllocator>(receiver: &mut Receiver<A>) -> RecvError {
    match within(receiver.recv_one()) {
        Err(e) => e,
        Ok(message) => panic!("expected the session to end, got {message:?}"),
    }
}

/// One data point a [`TestMeter`] collected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Point {
    /// The instrument's name.
    pub name: String,
    /// Its attributes, as `key=value`, sorted.
    pub labels: Vec<String>,
    /// Its value.
    pub value: u64,
}

/// A meter provider whose instruments a test collects when it likes, as an
/// application's SDK would.
pub struct TestMeter {
    /// The provider.
    provider: opentelemetry_sdk::metrics::SdkMeterProvider,
    /// Its reader.
    reader: std::sync::Arc<opentelemetry_sdk::metrics::ManualReader>,
}

impl TestMeter {
    /// Builds a provider with a manual reader.
    ///
    /// # Returns
    ///
    /// The [`TestMeter`].
    pub fn new() -> Self {
        let reader =
            std::sync::Arc::new(opentelemetry_sdk::metrics::ManualReader::builder().build());
        let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
            .with_reader(SharedReader(std::sync::Arc::clone(&reader)))
            .build();
        Self { provider, reader }
    }

    /// Returns the meter to register with.
    ///
    /// # Returns
    ///
    /// A meter.
    pub fn meter(&self) -> opentelemetry::metrics::Meter {
        use opentelemetry::metrics::MeterProvider as _;
        self.provider.meter("test")
    }

    /// Collects every `u64` sum and gauge.
    ///
    /// # Returns
    ///
    /// Every data point.
    pub fn collect(&self) -> Vec<Point> {
        use opentelemetry_sdk::metrics::{
            data::{AggregatedMetrics, MetricData, ResourceMetrics},
            reader::MetricReader as _,
        };
        let mut collected = ResourceMetrics::default();
        self.reader.collect(&mut collected).expect("a collection");
        let mut points = Vec::new();
        for metric in collected.scope_metrics().flat_map(|scope| scope.metrics()) {
            let AggregatedMetrics::U64(data) = metric.data() else {
                continue;
            };
            let labels = |kvs: &mut dyn Iterator<Item = &opentelemetry::KeyValue>| {
                let mut labels: Vec<String> =
                    kvs.map(|kv| format!("{}={}", kv.key, kv.value)).collect();
                labels.sort();
                labels
            };
            let mut push = |labels, value| {
                points.push(Point {
                    name: metric.name().to_owned(),
                    labels,
                    value,
                });
            };
            match data {
                MetricData::Sum(sum) => sum
                    .data_points()
                    .for_each(|p| push(labels(&mut p.attributes()), p.value())),
                MetricData::Gauge(gauge) => gauge
                    .data_points()
                    .for_each(|p| push(labels(&mut p.attributes()), p.value())),
                _ => {}
            }
        }
        points
    }

    /// Returns the value of one data point.
    ///
    /// # Arguments
    ///
    /// * `name` - The instrument's name.
    /// * `labels` - Its attributes, as `key=value`, in any order.
    ///
    /// # Returns
    ///
    /// The value, or [`None`] if no such point was collected.
    pub fn value(&self, name: &str, labels: &[&str]) -> Option<u64> {
        let mut labels: Vec<String> = labels.iter().map(|label| (*label).to_owned()).collect();
        labels.sort();
        self.collect()
            .into_iter()
            .find(|point| point.name == name && point.labels == labels)
            .map(|point| point.value)
    }
}

/// The manual reader the provider and the [`TestMeter`] share.
#[derive(Debug)]
struct SharedReader(std::sync::Arc<opentelemetry_sdk::metrics::ManualReader>);

impl opentelemetry_sdk::metrics::reader::MetricReader for SharedReader {
    fn register_pipeline(&self, pipeline: std::sync::Weak<opentelemetry_sdk::metrics::Pipeline>) {
        self.0.register_pipeline(pipeline);
    }

    fn collect(
        &self,
        rm: &mut opentelemetry_sdk::metrics::data::ResourceMetrics,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.collect(rm)
    }

    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn temporality(
        &self,
        kind: opentelemetry_sdk::metrics::InstrumentKind,
    ) -> opentelemetry_sdk::metrics::Temporality {
        self.0.temporality(kind)
    }
}

/// An account event whose data is `size` zero bytes.
///
/// # Arguments
///
/// * `size` - The data's length.
///
/// # Returns
///
/// The message's kind, to send.
pub fn account_of_size(size: usize) -> server_message::Kind {
    server_message::Kind::Event(v1::Event {
        payload: Some(event::Payload::Account(v1::Account {
            slot: 1,
            data: vec![0; size],
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            ..v1::Account::default()
        })),
    })
}
