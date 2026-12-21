//! A join the server never answers fails at its deadline; one it answers runs past it.

mod support;
use support::subscription_of;

use std::{io, thread, time::Duration};

use excelsior_client::{Client, JoinError, Kind, MioRuntime, TcpConnector};
use support::{FakeServer, connect, next_slot, within};

/// Starts a client whose joins time out after `join_timeout`.
///
/// # Arguments
///
/// * `join_timeout` - The join's deadline.
///
/// # Returns
///
/// The client.
fn client(join_timeout: Duration) -> Client {
    let runtime = MioRuntime::builder(TcpConnector::new())
        .join_timeout(join_timeout)
        .build();
    Client::builder().start(runtime).expect("start")
}

/// A server that reads the `Join` and never answers: the join fails with `TimedOut` at
/// its deadline, not later, and not never.
#[test]
fn a_join_the_server_never_answers_times_out() {
    let server = FakeServer::bind();
    let client = client(Duration::from_millis(300));
    thread::scope(|scope| {
        let silent = scope.spawn(|| {
            let mut end = server.accept();
            end.read_opening();
            end.read_join();
            // Held open, silent, until the client gives up.
            end.client_closed_or_failed()
        });
        let connection = connect(&client, &server);
        let started = std::time::Instant::now();
        let err = within(connection.join(subscription_of([Kind::BlockMeta]))).unwrap_err();
        let JoinError::Io(err) = err else {
            panic!("expected an IO error, got {err:?}");
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(started.elapsed() >= Duration::from_millis(300));
        // The client closed the connection.
        let _ = silent.join();
    });
}

/// A join answered in time runs past its deadline: the deadline was for `Joined` only.
#[test]
fn a_session_outlives_its_join_deadline() {
    let server = FakeServer::bind();
    let client = client(Duration::from_millis(100));
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut end = server.accept();
            end.accept_join();
            thread::sleep(Duration::from_millis(300));
            end.send_slot(9);
        });
        let connection = connect(&client, &server);
        let (_sender, mut receiver) =
            within(connection.join(subscription_of([Kind::BlockMeta]))).unwrap();
        assert_eq!(next_slot(&mut receiver), 9);
    });
}
