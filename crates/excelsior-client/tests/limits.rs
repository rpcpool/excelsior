//! A runtime's connection limit: [`DEFAULT_MAX_CONNECTIONS`] at once unless built with
//! another, the next refused before anything connects, and a closed connection's slot
//! taken again. A binary of its own: the largest limit holds over two thousand file
//! descriptors.

mod support;

use std::{io, num::NonZeroUsize, thread};

use excelsior_client::{
    Client, ConnectError, DEFAULT_MAX_CONNECTIONS, MAX_CONNECTIONS_LIMIT, MioRuntime, StartError,
    TcpConnector,
};
use support::{FakeServer, WAIT, within};

/// Raises this process's open-file limit to hold `needed` descriptors, if the hard limit
/// allows.
///
/// # Arguments
///
/// * `needed` - The descriptors needed.
///
/// # Returns
///
/// `false` if the hard limit is too low.
fn allow_files(needed: u64) -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit` to write.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    if limit.rlim_cur >= needed {
        return true;
    }
    if limit.rlim_max < needed {
        return false;
    }
    limit.rlim_cur = needed;
    // SAFETY: `limit` is a valid `rlimit` to read.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0 }
}

/// Checks a client holds `limit` connections at once: the next is refused before
/// anything connects, and once one closes, its slot is taken again.
///
/// # Arguments
///
/// * `client` - A client whose runtime's limit is `limit`.
/// * `limit` - The limit.
fn holds_its_limit_of_connections(client: &Client, limit: usize) {
    if !allow_files(4 * limit as u64 + 256) {
        eprintln!("skipped: the open-file limit can't be raised high enough");
        return;
    }
    let server = FakeServer::bind();
    let mut connections = Vec::with_capacity(limit);
    thread::scope(|scope| {
        let accepting = scope.spawn(|| (0..limit + 1).map(|_| server.accept()).collect::<Vec<_>>());
        for _ in 0..limit {
            connections.push(within(client.connect(server.addr())).expect("connect"));
        }
        match within(client.connect(server.addr())) {
            Err(ConnectError::TooManyConnections { max }) => assert_eq!(max, limit),
            other => panic!("expected the limit, got {other:?}"),
        }

        drop(connections.pop());
        let deadline = std::time::Instant::now() + WAIT;
        let again = loop {
            match within(client.connect(server.addr())) {
                Ok(connection) => break connection,
                Err(ConnectError::TooManyConnections { .. }) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the slot never came back"
                    );
                    thread::yield_now();
                }
                Err(other) => panic!("connect: {other}"),
            }
        };
        connections.push(again);
        let ends = accepting.join().expect("the accepting thread");
        assert_eq!(ends.len(), limit + 1);
    });
}

/// A client started with a runtime of the given limit.
///
/// # Arguments
///
/// * `limit` - The runtime's limit.
///
/// # Returns
///
/// The client.
fn client_with_limit(limit: usize) -> Client {
    let runtime = MioRuntime::builder(TcpConnector::new())
        .max_connections(NonZeroUsize::new(limit).expect("a limit"))
        .build();
    Client::builder().start(runtime).expect("start")
}

/// A default runtime holds [`DEFAULT_MAX_CONNECTIONS`] connections: 8.
#[test]
fn the_default_runtime_holds_eight_connections() {
    assert_eq!(DEFAULT_MAX_CONNECTIONS, 8);
    let client = Client::builder()
        .start(MioRuntime::default())
        .expect("start");
    holds_its_limit_of_connections(&client, DEFAULT_MAX_CONNECTIONS);
}

/// A runtime of one connection holds one.
#[test]
fn a_runtime_of_one_holds_one() {
    holds_its_limit_of_connections(&client_with_limit(1), 1);
}

/// A limit that isn't a multiple of 64 holds exactly that many: the claim bitmap's last
/// word is cut short.
#[test]
fn a_limit_across_bitmap_words_holds_exactly_that_many() {
    holds_its_limit_of_connections(&client_with_limit(65), 65);
}

/// A runtime of 1,024 connections holds them all.
#[test]
fn a_large_runtime_holds_its_limit() {
    holds_its_limit_of_connections(&client_with_limit(1024), 1024);
}

/// A limit past [`MAX_CONNECTIONS_LIMIT`] fails the client's start.
#[test]
fn a_limit_past_the_largest_fails_to_start() {
    let runtime = MioRuntime::builder(TcpConnector::new())
        .max_connections(NonZeroUsize::new(MAX_CONNECTIONS_LIMIT + 1).expect("a limit"))
        .build();
    match Client::builder().start(runtime) {
        Err(StartError::Spawn(error)) => assert_eq!(error.kind(), io::ErrorKind::InvalidInput),
        other => panic!("expected the start to fail, got {other:?}"),
    }
}
