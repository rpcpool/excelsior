//! TCP and Unix sockets, the protocol's transports today, for a
//! [`MioRuntime`](super::MioRuntime).

use std::{
    fs,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr},
    time::Duration,
};

use mio::{
    Interest, Registry, Token,
    event::Source,
    net::{TcpStream, UnixStream},
};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};

use super::{Connector, TransportIO};
use crate::{alloc::ByteSize, rt::Target};

/// The receive buffer (`SO_RCVBUF`) a [`TcpConnector`] asks for on each TCP connection
/// unless [`TcpConnector::recv_buffer`] says otherwise: 32 MiB.
///
/// TCP never has more data in flight than the receiver has room for, so the buffer bounds
/// a connection's throughput at about its size divided by the round trip: 32 MiB keeps up
/// with 1 Gbit/s over a round trip of up to about 250 ms. Linux's autotuning stops at
/// `net.ipv4.tcp_rmem`'s maximum, 6 MiB by default, which falls behind 1 Gbit/s past
/// about 30 ms.
pub const DEFAULT_RECV_BUFFER: ByteSize = ByteSize::mib(32);

/// Where Linux keeps the largest `SO_RCVBUF` an unprivileged socket may set.
const RMEM_MAX_PATH: &str = "/proc/sys/net/core/rmem_max";

/// Connects over TCP or a Unix socket, as the target says: the default transport of a
/// [`MioRuntime`](super::MioRuntime).
///
/// Each TCP socket gets its receive buffer before it connects, so the window it
/// advertises can grow to it: [`DEFAULT_RECV_BUFFER`] unless
/// [`recv_buffer`](Self::recv_buffer) sets another size, or leaves it to the kernel.
///
/// # Examples
///
/// ```ignore
/// let client = Client::builder().start(MioRuntime::new(TcpConnector::new()))?;
/// let tcp = client.connect("10.0.0.5:7700").await?;
/// let unix = client.connect("unix:/run/excelsior.sock").await?;
///
/// // A 64 MiB receive buffer, for a fast stream over a long path.
/// let connector = TcpConnector::new().recv_buffer(Some(ByteSize::mib(64)));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct TcpConnector {
    /// The `SO_RCVBUF` to set on each TCP socket, or [`None`] for the kernel's autotuning.
    recv_buffer: Option<ByteSize>,
    /// How long a TCP connection may stay silent before keepalive probes it, or [`None`]
    /// for no keepalive.
    keepalive: Option<Duration>,
}

impl TcpConnector {
    /// Returns a connector over TCP and Unix sockets, whose TCP sockets ask for a
    /// receive buffer of [`DEFAULT_RECV_BUFFER`].
    ///
    /// # Returns
    ///
    /// The connector.
    pub fn new() -> Self {
        Self {
            recv_buffer: Some(DEFAULT_RECV_BUFFER),
            keepalive: Some(DEFAULT_KEEPALIVE_IDLE),
        }
    }

    /// Sets TCP keepalive on each TCP socket: after `idle` without a byte either way, the
    /// kernel probes the server every [`KEEPALIVE_INTERVAL`], and ends the connection with
    /// an error after [`KEEPALIVE_PROBES`] unanswered (where the platform lets the count
    /// be set). A server or path that died without a FIN or a reset (a crash, a dropped
    /// route) is then found even while nothing flows, as the protocol asks of clients.
    /// [`DEFAULT_KEEPALIVE_IDLE`] unless set.
    ///
    /// Keepalive probes only an idle connection: while the client has bytes the server
    /// hasn't acknowledged (an `UpdateFilter`, a TLS key update), the kernel retransmits
    /// instead, for about 16 minutes on Linux's defaults. So on Linux the same deadline is
    /// set as `TCP_USER_TIMEOUT` too: `idle` plus the probes' time, 45 s by default,
    /// whether or not data waits. Elsewhere the system's retransmission timeout stays.
    ///
    /// # Arguments
    ///
    /// * `idle` - The silence before the first probe, in whole seconds from 1 s to
    ///   32,767 s (Linux's range for `TCP_KEEPIDLE`); [`None`] turns keepalive off. A
    ///   value outside fails every connect with [`io::ErrorKind::InvalidInput`].
    ///
    /// # Returns
    ///
    /// The connector.
    pub fn keepalive(mut self, idle: Option<Duration>) -> Self {
        self.keepalive = idle;
        self
    }

    /// Sets the receive buffer (`SO_RCVBUF`) of each TCP socket, set before it connects.
    /// Unix sockets keep the kernel's.
    ///
    /// Setting `SO_RCVBUF` turns the kernel's autotuning off, and Linux silently caps it
    /// at `net.core.rmem_max` (208 KiB by default): a capped buffer would be far smaller
    /// than what autotuning reaches. So when the size is over `net.core.rmem_max`, the
    /// socket keeps autotuning instead, and each connect logs a warning naming the
    /// sysctl to raise.
    ///
    /// # Arguments
    ///
    /// * `size` - The buffer, from 1 byte to `i32::MAX` bytes; the kernel doubles it, for
    ///   its bookkeeping, up to `i32::MAX`. [`None`] leaves it to the kernel's autotuning.
    ///   A size out of range fails every connect with [`io::ErrorKind::InvalidInput`].
    ///
    /// # Returns
    ///
    /// The connector.
    pub fn recv_buffer(mut self, size: Option<ByteSize>) -> Self {
        self.recv_buffer = size;
        self
    }
}

impl Default for TcpConnector {
    /// Returns [`TcpConnector::new`]'s connector.
    ///
    /// # Returns
    ///
    /// The connector.
    fn default() -> Self {
        Self::new()
    }
}

impl Connector for TcpConnector {
    type IO = MioStream;

    /// Starts a nonblocking connect to `target`.
    ///
    /// # Arguments
    ///
    /// * `target` - An IP address, or a Unix socket's path.
    ///
    /// # Returns
    ///
    /// The connecting stream.
    ///
    /// # Errors
    ///
    /// Returns the error if the connect can't start.
    fn connect(&mut self, target: Target<'_>) -> io::Result<MioStream> {
        match target {
            Target::Inet { addr, .. } => {
                let stream = connect_tcp(addr, self.recv_buffer, self.keepalive)?;
                // Frames go out as soon as they are written, never held back by Nagle's
                // algorithm.
                stream.set_nodelay(true)?;
                Ok(MioStream::Tcp(stream))
            }
            Target::Unix(path) => Ok(MioStream::Unix(UnixStream::connect(path)?)),
        }
    }
}

/// How long a TCP connection may stay silent, by default, before keepalive probes it:
/// the server's own default (`keepalive.idle_secs`).
pub const DEFAULT_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// The time between keepalive probes: the server's default (`keepalive.interval_secs`).
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// The unanswered probes that end a connection, where the platform lets the count be
/// set: the server's default (`keepalive.count`). With [`DEFAULT_KEEPALIVE_IDLE`], a dead
/// server is found 45 s after the last byte.
pub const KEEPALIVE_PROBES: u32 = 3;

/// Returns how long a connection may go unanswered before it is given up on: `idle`,
/// then every probe. On Linux it is the socket's `TCP_USER_TIMEOUT` too, so data waiting
/// for an acknowledgement is given up on as soon as an idle connection would be.
///
/// # Arguments
///
/// * `idle` - The silence before the first keepalive probe.
///
/// # Returns
///
/// `idle` plus [`KEEPALIVE_PROBES`] times [`KEEPALIVE_INTERVAL`].
// Only Linux sets `TCP_USER_TIMEOUT`; the tests check the value everywhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn dead_after(idle: Duration) -> Duration {
    idle + KEEPALIVE_INTERVAL * KEEPALIVE_PROBES
}

/// The longest keepalive idle time: Linux's `MAX_TCP_KEEPIDLE`.
const MAX_KEEPALIVE_IDLE: Duration = Duration::from_secs(32_767);

/// Checks a keepalive idle time is one the system takes: whole seconds, 1 s to
/// [`MAX_KEEPALIVE_IDLE`].
///
/// # Arguments
///
/// * `idle` - The silence before the first probe.
///
/// # Returns
///
/// `Ok(())` if it is.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] naming the range, rather than the kernel's bare
/// `EINVAL`, or a fraction of a second the system would drop silently.
fn check_keepalive_idle(idle: Duration) -> io::Result<()> {
    if idle < Duration::from_secs(1) || idle > MAX_KEEPALIVE_IDLE || idle.subsec_nanos() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("keepalive idle {idle:?} must be whole seconds, from 1 s to 32,767 s"),
        ));
    }
    Ok(())
}

/// Returns the keepalive settings of a socket.
///
/// # Arguments
///
/// * `idle` - The silence before the first probe.
///
/// # Returns
///
/// The settings.
fn keepalive_params(idle: Duration) -> TcpKeepalive {
    let params = TcpKeepalive::new()
        .with_time(idle)
        .with_interval(KEEPALIVE_INTERVAL);
    // The probe count can be set on Linux and macOS; elsewhere, the system's stays.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let params = params.with_retries(KEEPALIVE_PROBES);
    params
}

/// What to do with a TCP socket's receive buffer, before it connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecvBufferPlan {
    /// Leave it to the kernel's autotuning, as asked.
    Kernel,
    /// Set `SO_RCVBUF` to this many bytes.
    Set(usize),
    /// Leave it to the kernel's autotuning, since `net.core.rmem_max` would cap the size
    /// asked for.
    OverLimit {
        /// The size asked for.
        requested: ByteSize,
        /// `net.core.rmem_max`, in bytes.
        rmem_max: u64,
    },
}

/// Carries out a receive buffer plan on a socket not connected yet.
///
/// # Arguments
///
/// * `plan` - What [`plan_recv_buffer`] decided.
/// * `addr` - The server, for the log.
/// * `set` - Sets `SO_RCVBUF` to that many bytes.
///
/// A size the system refuses keeps the kernel's buffer, with a warning, as a size over
/// Linux's `rmem_max` does: macOS refuses more than `kern.ipc.maxsockbuf` (8 MiB by
/// default) with `ENOBUFS`, under the client's default, and a buffer is no reason to
/// fail the connection.
///
/// # Returns
///
/// `Ok(())` once the plan is carried out, or a refused size given up.
///
/// # Errors
///
/// None today; the [`io::Result`] keeps the caller's `?` should a setting become fatal.
fn apply_recv_buffer(
    plan: RecvBufferPlan,
    addr: SocketAddr,
    set: impl FnOnce(usize) -> io::Result<()>,
) -> io::Result<()> {
    match plan {
        RecvBufferPlan::Kernel => {}
        RecvBufferPlan::Set(bytes) => {
            if let Err(err) = set(bytes) {
                log::warn!(
                    "the system refused a receive buffer of {bytes} bytes ({err}): the \
                     connection to {addr} keeps the kernel's; on macOS, raise \
                     `kern.ipc.maxsockbuf`, or ask for less"
                );
            }
        }
        RecvBufferPlan::OverLimit {
            requested,
            rmem_max,
        } => log::warn!(
            "net.core.rmem_max is {rmem_max} bytes, under the receive buffer of {} \
             ({} bytes) asked for: the kernel would cap it and stop autotuning, so the \
             connection to {addr} keeps autotuning; raise it with \
             `sysctl -w net.core.rmem_max={}`",
            requested.display().iec(),
            requested.as_u64(),
            requested.as_u64(),
        ),
    }
    Ok(())
}

/// Decides what to do with a TCP socket's receive buffer.
///
/// # Arguments
///
/// * `requested` - The size asked for, or [`None`] for the kernel's autotuning.
/// * `rmem_max` - `net.core.rmem_max` in bytes, or [`None`] if it can't be read.
///
/// # Returns
///
/// The plan: the size asked for, unless it is over `rmem_max`. An unknown `rmem_max`
/// sets the size anyway, as the best guess.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a size of 0, or past `i32::MAX`: `SO_RCVBUF` is
/// an `int`.
fn plan_recv_buffer(
    requested: Option<ByteSize>,
    rmem_max: Option<u64>,
) -> io::Result<RecvBufferPlan> {
    let Some(requested) = requested else {
        return Ok(RecvBufferPlan::Kernel);
    };
    let bytes = requested.as_u64();
    // `SO_RCVBUF` takes a C `int`; 0 would shrink the buffer to the kernel's minimum.
    if bytes == 0 || bytes > i32::MAX as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "a receive buffer of {bytes} bytes: it must be 1 to {} bytes",
                i32::MAX
            ),
        ));
    }
    match rmem_max {
        // Linux caps the size at `rmem_max`, and no setting brings autotuning back.
        Some(rmem_max) if bytes > rmem_max => Ok(RecvBufferPlan::OverLimit {
            requested,
            rmem_max,
        }),
        // At most `i32::MAX`, checked above, so it fits a `usize` on every platform.
        _ => Ok(RecvBufferPlan::Set(bytes as usize)),
    }
}

/// Reads `net.core.rmem_max`.
///
/// # Returns
///
/// The limit in bytes, or [`None`] if it can't be read (no `/proc`).
fn read_rmem_max() -> Option<u64> {
    fs::read_to_string(RMEM_MAX_PATH).ok()?.trim().parse().ok()
}

/// Starts a nonblocking TCP connect to `addr`, with the receive buffer set first.
///
/// # Arguments
///
/// * `addr` - The server's address.
/// * `recv_buffer` - The `SO_RCVBUF` to ask for, or [`None`] for the kernel's autotuning.
/// * `keepalive` - The silence before keepalive probes, or [`None`] for none.
///
/// # Returns
///
/// The connecting stream.
///
/// # Errors
///
/// Returns the error if the socket can't be made, its receive buffer is out of range
/// ([`io::ErrorKind::InvalidInput`]), or the connect can't start. A buffer the system
/// refuses is logged and given up, not an error.
fn connect_tcp(
    addr: SocketAddr,
    recv_buffer: Option<ByteSize>,
    keepalive: Option<Duration>,
) -> io::Result<TcpStream> {
    // Only a plan that sets the buffer needs the limit: the common path reads `/proc` once.
    let rmem_max = if recv_buffer.is_some() {
        read_rmem_max()
    } else {
        None
    };
    let plan = plan_recv_buffer(recv_buffer, rmem_max)?;
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    if let Some(idle) = keepalive {
        check_keepalive_idle(idle)?;
        socket.set_tcp_keepalive(&keepalive_params(idle))?;
        // Keepalive doesn't probe while data waits for an acknowledgement: the
        // retransmissions' own timeout would take about 16 minutes (tcp_retries2).
        #[cfg(target_os = "linux")]
        socket.set_tcp_user_timeout(Some(dead_after(idle)))?;
    }
    // Before the connect: the window scale is fixed by the SYN, from the buffer then.
    apply_recv_buffer(plan, addr, |bytes| socket.set_recv_buffer_size(bytes))?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        // A nonblocking connect goes on in the background: the stream's first write
        // waits for it to become writable, as `mio::net::TcpStream::connect` does.
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    Ok(TcpStream::from_std(socket.into()))
}

impl TransportIO for TcpStream {
    /// Shuts the socket's sending side down.
    ///
    /// # Returns
    ///
    /// `Ok(())`.
    ///
    /// # Errors
    ///
    /// The socket's.
    fn shutdown_write(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    /// Sets a zero linger (`SO_LINGER`), so closing the socket sends a reset.
    fn reset_on_close(&mut self) {
        // Failing only leaves a graceful close: the server finds the client gone later.
        let _ = socket2::SockRef::from(&*self).set_linger(Some(Duration::ZERO));
    }
}

impl TransportIO for UnixStream {
    /// Shuts the socket's sending side down.
    ///
    /// # Returns
    ///
    /// `Ok(())`.
    ///
    /// # Errors
    ///
    /// The socket's.
    fn shutdown_write(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

impl TransportIO for MioStream {
    /// Shuts the sending side of whichever socket it is down.
    ///
    /// # Returns
    ///
    /// `Ok(())`.
    ///
    /// # Errors
    ///
    /// The socket's.
    fn shutdown_write(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown_write(),
            Self::Unix(stream) => stream.shutdown_write(),
        }
    }

    /// Makes a TCP socket's close a reset; a Unix socket's close is final at once.
    fn reset_on_close(&mut self) {
        match self {
            Self::Tcp(stream) => stream.reset_on_close(),
            Self::Unix(stream) => stream.reset_on_close(),
        }
    }
}

/// A [`TcpConnector`]'s stream: TCP or a Unix socket.
///
/// # Examples
///
/// ```ignore
/// let stream = TcpConnector::new().connect(Target::Unix(Path::new("/run/x.sock")))?;
/// assert!(matches!(stream, MioStream::Unix(_)));
/// ```
#[derive(Debug)]
pub enum MioStream {
    /// A TCP stream.
    Tcp(TcpStream),
    /// A Unix socket stream.
    Unix(UnixStream),
}

impl Read for MioStream {
    /// Reads from the stream inside.
    ///
    /// # Arguments
    ///
    /// * `buf` - Where the bytes go.
    ///
    /// # Returns
    ///
    /// How many bytes were read.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Unix(stream) => stream.read(buf),
        }
    }
}

impl Write for MioStream {
    /// Writes to the stream inside.
    ///
    /// # Arguments
    ///
    /// * `buf` - The bytes.
    ///
    /// # Returns
    ///
    /// How many bytes were written.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Unix(stream) => stream.write(buf),
        }
    }

    /// Writes several buffers to the stream inside, in one call.
    ///
    /// # Arguments
    ///
    /// * `bufs` - The buffers.
    ///
    /// # Returns
    ///
    /// How many bytes were written.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write_vectored(bufs),
            Self::Unix(stream) => stream.write_vectored(bufs),
        }
    }

    /// Flushes the stream inside.
    ///
    /// # Returns
    ///
    /// `Ok(())`.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Unix(stream) => stream.flush(),
        }
    }
}

impl Source for MioStream {
    /// Registers the stream inside.
    ///
    /// # Arguments
    ///
    /// * `registry` - The poll's registry.
    /// * `token` - Its token.
    /// * `interests` - What to watch for.
    ///
    /// # Returns
    ///
    /// `Ok(())` once registered.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.register(registry, token, interests),
            Self::Unix(stream) => stream.register(registry, token, interests),
        }
    }

    /// Changes the stream inside's registration.
    ///
    /// # Arguments
    ///
    /// * `registry` - The poll's registry.
    /// * `token` - Its token.
    /// * `interests` - What to watch for.
    ///
    /// # Returns
    ///
    /// `Ok(())` once changed.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.reregister(registry, token, interests),
            Self::Unix(stream) => stream.reregister(registry, token, interests),
        }
    }

    /// Deregisters the stream inside.
    ///
    /// # Arguments
    ///
    /// * `registry` - The poll's registry.
    ///
    /// # Returns
    ///
    /// `Ok(())` once deregistered.
    ///
    /// # Errors
    ///
    /// The stream's.
    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.deregister(registry),
            Self::Unix(stream) => stream.deregister(registry),
        }
    }
}

#[cfg(test)]
mod tests;
