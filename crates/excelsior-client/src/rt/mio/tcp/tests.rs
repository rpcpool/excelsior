//! Tests of [`TcpConnector`]: it opens the stream the target names, sets what the client
//! relies on (Nagle off, the receive buffer), and reports a target it can't reach.

use std::{
    net::{SocketAddr, TcpListener},
    os::unix::net::UnixListener,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::*;

/// A path for a Unix socket of this test's own, removed first if a run left it behind.
///
/// # Returns
///
/// The path.
fn socket_path() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "excelsior-client-net-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    path
}

/// An IP address opens a TCP stream, with Nagle's algorithm off, so a frame goes out as
/// soon as it's written.
#[test]
fn an_ip_address_opens_tcp_without_nagle() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("an address");
    let stream = TcpConnector::new()
        .connect(Target::Inet { addr, name: None })
        .expect("connect");
    match stream {
        MioStream::Tcp(stream) => assert!(stream.nodelay().expect("nodelay"), "Nagle is off"),
        MioStream::Unix(_) => panic!("a TCP target opened a Unix socket"),
    }
}

/// Opens a TCP stream to a local listener with `connector`.
///
/// # Arguments
///
/// * `connector` - The connector.
///
/// # Returns
///
/// The stream and the listener, kept so the connection stays.
fn open(mut connector: TcpConnector) -> (TcpStream, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("an address");
    match connector
        .connect(Target::Inet { addr, name: None })
        .expect("connect")
    {
        MioStream::Tcp(stream) => (stream, listener),
        MioStream::Unix(_) => panic!("a TCP target opened a Unix socket"),
    }
}

/// A TCP socket probes a silent server by default, with the server's own settings: 30 s
/// of silence, then a probe every 5 s, 3 unanswered ending it.
#[test]
fn tcp_sockets_keep_alive_by_default() {
    let (stream, _listener) = open(TcpConnector::new());
    let socket = socket2::SockRef::from(&stream);
    assert!(socket.keepalive().expect("SO_KEEPALIVE"));
    assert_eq!(
        socket.tcp_keepalive_time().expect("idle"),
        DEFAULT_KEEPALIVE_IDLE
    );
    assert_eq!(
        socket.tcp_keepalive_interval().expect("interval"),
        KEEPALIVE_INTERVAL
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(
        socket.tcp_keepalive_retries().expect("count"),
        KEEPALIVE_PROBES
    );
    // 30 s, then 3 probes 5 s apart: given up on 45 s after the last answer, data
    // waiting or not.
    assert_eq!(dead_after(DEFAULT_KEEPALIVE_IDLE), Duration::from_secs(45));
    #[cfg(target_os = "linux")]
    assert_eq!(
        socket.tcp_user_timeout().expect("TCP_USER_TIMEOUT"),
        Some(Duration::from_secs(45))
    );
}

/// Another idle time is the socket's; none turns keepalive off.
#[test]
fn keepalive_can_be_tuned_or_turned_off() {
    let idle = Duration::from_secs(7);
    let (stream, _listener) = open(TcpConnector::new().keepalive(Some(idle)));
    let socket = socket2::SockRef::from(&stream);
    assert_eq!(socket.tcp_keepalive_time().expect("idle"), idle);
    #[cfg(target_os = "linux")]
    assert_eq!(
        socket.tcp_user_timeout().expect("TCP_USER_TIMEOUT"),
        Some(Duration::from_secs(22))
    );
    let (stream, _listener) = open(TcpConnector::new().keepalive(None));
    let socket = socket2::SockRef::from(&stream);
    assert!(!socket.keepalive().expect("SO_KEEPALIVE"));
    // No liveness asked for: the system's retransmission timeout.
    #[cfg(target_os = "linux")]
    assert_eq!(socket.tcp_user_timeout().expect("TCP_USER_TIMEOUT"), None);
}

/// A keepalive idle time outside whole seconds from 1 s to 32,767 s fails the connect
/// with an error naming the range; each end of the range connects.
#[test]
fn a_keepalive_idle_outside_its_range_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    for idle in [
        Duration::ZERO,
        Duration::from_millis(500),
        Duration::from_millis(1_500),
        MAX_KEEPALIVE_IDLE + Duration::from_secs(1),
    ] {
        let err = TcpConnector::new()
            .keepalive(Some(idle))
            .connect(Target::Inet { addr, name: None })
            .expect_err("out of range");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{idle:?}");
        assert!(err.to_string().contains("32,767"), "{err}");
    }
    for idle in [Duration::from_secs(1), MAX_KEEPALIVE_IDLE] {
        let (stream, _listener) = open(TcpConnector::new().keepalive(Some(idle)));
        assert_eq!(
            socket2::SockRef::from(&stream)
                .tcp_keepalive_time()
                .expect("idle"),
            idle
        );
    }
}

/// The receive buffer a socket has: Linux reports twice what was set, for its bookkeeping.
///
/// # Arguments
///
/// * `stream` - The stream.
///
/// # Returns
///
/// `SO_RCVBUF` in bytes.
fn recv_buffer_of(stream: &MioStream) -> usize {
    match stream {
        MioStream::Tcp(stream) => socket2::SockRef::from(stream)
            .recv_buffer_size()
            .expect("SO_RCVBUF"),
        MioStream::Unix(_) => panic!("a TCP target opened a Unix socket"),
    }
}

/// The receive buffer of a fresh TCP socket nobody set it on: what autotuning starts
/// from (`net.ipv4.tcp_rmem`'s default).
///
/// # Returns
///
/// `SO_RCVBUF` in bytes.
fn autotuned_recv_buffer() -> usize {
    Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .expect("a socket")
        .recv_buffer_size()
        .expect("SO_RCVBUF")
}

/// Connects to a listener of its own through `connector`.
///
/// # Arguments
///
/// * `connector` - The connector.
///
/// # Returns
///
/// The stream, and the listener, kept open while the stream is checked.
fn connect_with(mut connector: TcpConnector) -> (MioStream, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    let stream = connector
        .connect(Target::Inet { addr, name: None })
        .expect("connect");
    (stream, listener)
}

/// A new connector, and the default one, ask for [`DEFAULT_RECV_BUFFER`], 32 MiB.
#[test]
fn the_default_recv_buffer_is_32_mib() {
    assert_eq!(DEFAULT_RECV_BUFFER, ByteSize::mib(32));
    assert_eq!(TcpConnector::new().recv_buffer, Some(DEFAULT_RECV_BUFFER));
    assert_eq!(
        TcpConnector::default().recv_buffer,
        Some(DEFAULT_RECV_BUFFER)
    );
    assert_eq!(TcpConnector::new().recv_buffer(None).recv_buffer, None);
}

/// No size asked for leaves the buffer to the kernel, whatever the limit.
#[test]
fn no_size_plans_autotuning() {
    for rmem_max in [None, Some(0), Some(u64::MAX)] {
        assert_eq!(
            plan_recv_buffer(None, rmem_max).expect("a plan"),
            RecvBufferPlan::Kernel,
            "rmem_max {rmem_max:?}"
        );
    }
}

/// A size up to `net.core.rmem_max`, that limit included, is set.
#[test]
fn a_size_within_rmem_max_is_set() {
    let max = 64 << 20;
    for bytes in [1, 32 << 20, max - 1, max] {
        assert_eq!(
            plan_recv_buffer(Some(ByteSize::b(bytes)), Some(max)).expect("a plan"),
            RecvBufferPlan::Set(bytes as usize),
            "{bytes} bytes"
        );
    }
}

/// A size one byte over `net.core.rmem_max` keeps autotuning, and says why.
#[test]
fn a_size_over_rmem_max_keeps_autotuning() {
    let max = 212_992;
    assert_eq!(
        plan_recv_buffer(Some(ByteSize::b(max + 1)), Some(max)).expect("a plan"),
        RecvBufferPlan::OverLimit {
            requested: ByteSize::b(max + 1),
            rmem_max: max,
        }
    );
    assert_eq!(
        plan_recv_buffer(Some(DEFAULT_RECV_BUFFER), Some(max)).expect("a plan"),
        RecvBufferPlan::OverLimit {
            requested: DEFAULT_RECV_BUFFER,
            rmem_max: max,
        }
    );
}

/// Without a known limit the size is set anyway, up to `i32::MAX`.
#[test]
fn an_unknown_limit_sets_the_size() {
    for bytes in [1, 32 << 20, i32::MAX as u64] {
        assert_eq!(
            plan_recv_buffer(Some(ByteSize::b(bytes)), None).expect("a plan"),
            RecvBufferPlan::Set(bytes as usize),
            "{bytes} bytes"
        );
    }
}

/// A size of 0, or one past `i32::MAX`, is refused whatever the limit: `SO_RCVBUF` is an
/// `int`, and 0 would shrink the buffer to nothing.
#[test]
fn a_size_out_of_range_is_invalid() {
    for bytes in [0, i32::MAX as u64 + 1, u64::MAX] {
        for rmem_max in [None, Some(0), Some(u64::MAX)] {
            let error =
                plan_recv_buffer(Some(ByteSize::b(bytes)), rmem_max).expect_err("out of range");
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "{bytes} bytes, rmem_max {rmem_max:?}"
            );
        }
    }
}

/// A size out of range fails the connect itself, before any socket is made.
#[test]
fn a_size_out_of_range_fails_the_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    let error = TcpConnector::new()
        .recv_buffer(Some(ByteSize::b(0)))
        .connect(Target::Inet { addr, name: None })
        .expect_err("a buffer of 0");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

/// A size the kernel allows is set on the socket: 64 KiB is under the smallest
/// `net.core.rmem_max` Linux ships (208 KiB), and Linux reports it doubled.
#[test]
fn a_size_within_the_limit_is_set_on_the_socket() {
    let (stream, _listener) =
        connect_with(TcpConnector::new().recv_buffer(Some(ByteSize::kib(64))));
    assert_eq!(recv_buffer_of(&stream), 2 * (64 << 10));
}

/// The default buffer is set when `net.core.rmem_max` allows it, and autotuning kept
/// otherwise: never a buffer the kernel capped.
#[test]
fn the_default_is_set_or_autotuning_kept() {
    let rmem_max = read_rmem_max().expect("net.core.rmem_max");
    let (stream, _listener) = connect_with(TcpConnector::new());
    let expected = if DEFAULT_RECV_BUFFER.as_u64() <= rmem_max {
        2 * DEFAULT_RECV_BUFFER.as_u64() as usize
    } else {
        autotuned_recv_buffer()
    };
    assert_eq!(recv_buffer_of(&stream), expected);
}

/// A size over `net.core.rmem_max` leaves the socket's buffer as the kernel made it.
#[test]
fn a_size_over_the_limit_leaves_the_socket_autotuned() {
    let rmem_max = read_rmem_max().expect("net.core.rmem_max");
    let (stream, _listener) =
        connect_with(TcpConnector::new().recv_buffer(Some(ByteSize::b(rmem_max + 1))));
    assert_eq!(recv_buffer_of(&stream), autotuned_recv_buffer());
}

/// No size leaves the socket's buffer as the kernel made it.
#[test]
fn no_size_leaves_the_socket_autotuned() {
    let (stream, _listener) = connect_with(TcpConnector::new().recv_buffer(None));
    assert_eq!(recv_buffer_of(&stream), autotuned_recv_buffer());
}

/// A connection the server refuses still starts: the refusal shows on the stream, as
/// with any nonblocking connect, not as the connect's error.
#[test]
fn a_refused_connection_starts_and_fails_on_the_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    // Nothing listens on the port once the listener is gone.
    drop(listener);
    let mut stream = TcpConnector::new()
        .connect(Target::Inet { addr, name: None })
        .expect("the connect starts");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match stream.write(b"EXC1") {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the refusal never showed"
                );
                std::thread::yield_now();
            }
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
                break;
            }
            Ok(written) => panic!("wrote {written} bytes to a refused connection"),
        }
    }
}

/// The name a target was resolved from doesn't change what's opened.
#[test]
fn a_named_target_opens_its_address() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    let stream = TcpConnector::new()
        .connect(Target::Inet {
            addr,
            name: Some("localhost"),
        })
        .expect("connect");
    assert!(matches!(stream, MioStream::Tcp(_)));
}

/// A path opens a Unix socket.
#[test]
fn a_path_opens_a_unix_socket() {
    let path = socket_path();
    let _listener = UnixListener::bind(&path).expect("bind");
    let stream = TcpConnector::new()
        .connect(Target::Unix(&path))
        .expect("connect");
    assert!(matches!(stream, MioStream::Unix(_)));
    let _ = std::fs::remove_file(&path);
}

/// A Unix socket that doesn't exist is reported at once, as not found.
#[test]
fn a_missing_unix_socket_is_not_found() {
    let path = socket_path();
    match TcpConnector::new().connect(Target::Unix(&path)) {
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        Ok(stream) => panic!("connected to nothing: {stream:?}"),
    }
}

/// A TCP stream asked to reset on close is reset when dropped: the peer reads a
/// connection reset, not the end of the stream. A Unix stream ignores it and closes.
#[test]
fn reset_on_close_resets_a_tcp_stream() {
    use std::io::Read as _;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    let mut tcp = TcpConnector::new()
        .connect(Target::Inet { addr, name: None })
        .expect("connect");
    let (mut peer, _) = listener.accept().expect("accept");
    tcp.reset_on_close();
    drop(tcp);
    let err = peer.read(&mut [0; 1]).expect_err("a reset");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

    let path = socket_path();
    let unix_listener = UnixListener::bind(&path).expect("bind");
    let mut unix = TcpConnector::new()
        .connect(Target::Unix(&path))
        .expect("connect");
    let (mut peer, _) = unix_listener.accept().expect("accept");
    unix.reset_on_close();
    drop(unix);
    assert_eq!(peer.read(&mut [0; 1]).expect("read"), 0, "closed");
    let _ = std::fs::remove_file(&path);
}

/// Ending the sending side of either kind of stream is a shutdown the peer reads as the
/// end of the stream.
#[test]
fn shutdown_write_ends_the_sending_side() {
    use std::io::Read as _;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("an address");
    let mut tcp = TcpConnector::new()
        .connect(Target::Inet { addr, name: None })
        .expect("connect");
    let (mut peer, _) = listener.accept().expect("accept");
    tcp.shutdown_write().expect("shut down");
    assert_eq!(
        peer.read(&mut [0; 1]).expect("read"),
        0,
        "the end of the stream"
    );

    let path = socket_path();
    let unix_listener = UnixListener::bind(&path).expect("bind");
    let mut unix = TcpConnector::new()
        .connect(Target::Unix(&path))
        .expect("connect");
    let (mut peer, _) = unix_listener.accept().expect("accept");
    unix.shutdown_write().expect("shut down");
    assert_eq!(
        peer.read(&mut [0; 1]).expect("read"),
        0,
        "the end of the stream"
    );
    let _ = std::fs::remove_file(&path);
}

/// A receive buffer the system refuses to set doesn't fail the connection: macOS
/// refuses more than `kern.ipc.maxsockbuf` (8 MiB by default) with `ENOBUFS`, under the
/// client's default 32 MiB. The connection keeps the kernel's buffer, as when Linux's
/// `rmem_max` is too low.
#[test]
fn a_refused_receive_buffer_keeps_the_kernels() {
    let addr: SocketAddr = "127.0.0.1:7000".parse().unwrap();
    let refused = |_| Err(io::Error::from_raw_os_error(libc::ENOBUFS));
    assert!(apply_recv_buffer(RecvBufferPlan::Set(32 << 20), addr, refused).is_ok());
    // A plan that sets nothing never calls the setter.
    let never = |_| -> io::Result<()> { panic!("set") };
    assert!(apply_recv_buffer(RecvBufferPlan::Kernel, addr, never).is_ok());
    // Set when the system takes it.
    let mut set = None;
    apply_recv_buffer(RecvBufferPlan::Set(1 << 20), addr, |bytes| {
        set = Some(bytes);
        Ok(())
    })
    .unwrap();
    assert_eq!(set, Some(1 << 20));
}
