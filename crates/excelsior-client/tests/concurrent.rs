//! Many connections over one runtime at once: sessions receiving and changing filters on
//! their own threads, connects racing each other and the limit, one session's end or
//! stall leaving the others alone, and connection slots reused under churn.

mod support;
use support::subscription_of;

use std::{
    collections::HashSet,
    num::NonZeroUsize,
    sync::{Arc, Barrier},
    thread,
};

use excelsior_client::{
    Client, ConnectError, DEFAULT_MAX_CONNECTIONS, ErrorCode, Message, MioRuntime, RecvError,
    TcpConnector,
};
use support::{FakeServer, TestRuntime, WAIT, end_of, next, next_slot, script, session, within};

/// A client on a runtime holding at most `limit` connections.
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

/// As many sessions as the default runtime holds receive at once, each on its own thread,
/// each its own events in order.
fn every_session_of_a_full_runtime_receives_at_once<R: TestRuntime>() {
    const EVENTS: u64 = 2_000;
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let mut threads = Vec::new();
    for index in 0..DEFAULT_MAX_CONNECTIONS as u64 {
        let (sender, mut receiver, server_end) = session(&server, &client);
        let base = index * 1_000_000;
        let sending = script(server_end, move |end| {
            for slot in 0..EVENTS {
                end.send_slot(base + slot);
            }
        });
        threads.push(thread::spawn(move || {
            for slot in 0..EVENTS {
                assert_eq!(next_slot(&mut receiver), base + slot, "session {index}");
            }
            drop(sender);
            sending.join().expect("the server's side");
        }));
    }
    for thread in threads {
        thread.join().expect("a session's thread");
    }
}

/// Sessions opened from many threads at once each get a connection and a session of
/// their own.
fn sessions_opened_from_many_threads_at_once<R: TestRuntime>() {
    let server = Arc::new(FakeServer::bind());
    let client = Arc::new(R::start(Client::builder()).expect("start"));
    let count = DEFAULT_MAX_CONNECTIONS;
    let accepting = {
        let server = Arc::clone(&server);
        thread::spawn(move || {
            (0..count)
                .map(|index| {
                    let mut end = server.accept();
                    end.accept_join();
                    end.send_slot(index as u64);
                    end
                })
                .collect::<Vec<_>>()
        })
    };
    let start = Arc::new(Barrier::new(count));
    let openers: Vec<_> = (0..count)
        .map(|_| {
            let (client, server, start) =
                (Arc::clone(&client), Arc::clone(&server), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                let connection = within(client.connect(server.server_addr())).expect("connect");
                let (_sender, mut receiver) =
                    within(connection.join(subscription_of([excelsior_client::Kind::BlockMeta])))
                        .expect("join");
                next_slot(&mut receiver)
            })
        })
        .collect();
    let slots: HashSet<u64> = openers
        .into_iter()
        .map(|opener| opener.join().expect("an opening thread"))
        .collect();
    assert_eq!(
        slots,
        (0..count as u64).collect(),
        "one session per connection"
    );
    accepting.join().expect("the accepting thread");
}

/// Connects racing past the limit: exactly the limit's worth succeed, and every other is
/// refused with the limit, opening nothing.
fn connects_racing_past_the_limit_get_exactly_the_limit() {
    const LIMIT: usize = 4;
    const TRIES: usize = 12;
    let server = Arc::new(FakeServer::bind());
    let client = Arc::new(client_with_limit(LIMIT));
    let accepting = {
        let server = Arc::clone(&server);
        thread::spawn(move || (0..LIMIT).map(|_| server.accept()).collect::<Vec<_>>())
    };
    let start = Arc::new(Barrier::new(TRIES));
    let tries: Vec<_> = (0..TRIES)
        .map(|_| {
            let (client, server, start) =
                (Arc::clone(&client), Arc::clone(&server), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                within(client.connect(server.server_addr()))
            })
        })
        .collect();
    let results: Vec<_> = tries
        .into_iter()
        .map(|try_| try_.join().expect("a connecting thread"))
        .collect();
    let connected = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(connected, LIMIT);
    for result in &results {
        if let Err(e) = result {
            assert!(
                matches!(e, ConnectError::TooManyConnections { max: LIMIT }),
                "{e}"
            );
        }
    }
    assert_eq!(accepting.join().expect("the accepting thread").len(), LIMIT);
}

/// One session ending, by a terminal frame or a reset, leaves the others receiving.
fn one_session_ending_leaves_the_others_running<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_s0, mut ended, mut ended_end) = session(&server, &client);
    let (_s1, mut reset, reset_end) = session(&server, &client);
    let mut running: Vec<_> = (0..3).map(|_| session(&server, &client)).collect();

    ended_end.send_terminal(ErrorCode::Shutdown, "bye");
    reset_end.reset();
    assert!(matches!(end_of(&mut ended), RecvError::Terminated { .. }));
    assert!(matches!(end_of(&mut reset), RecvError::Io(_)));

    for slot in 0..100 {
        for (_, receiver, server_end) in &mut running {
            server_end.send_slot(slot);
            assert_eq!(next_slot(receiver), slot);
        }
    }
}

/// Filter changes from many senders on their own threads each reach their own server end,
/// and each `FilterUpdated` reaches its own receiver, in order.
fn changes_on_many_sessions_from_many_threads<R: TestRuntime>() {
    const CHANGES: u64 = 10;
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let mut threads = Vec::new();
    for index in 0..4 {
        let (mut sender, mut receiver, server_end) = session(&server, &client);
        let answering = script(server_end, |end| {
            for expected in 1..=CHANGES {
                let update = end.read_update();
                assert_eq!(update.request_id, expected);
                end.send_filter_updated(update.request_id);
            }
        });
        let changing = thread::spawn(move || {
            for _ in 0..CHANGES {
                sender.change_filter().send().expect("a change");
            }
            sender
        });
        threads.push(thread::spawn(move || {
            for expected in 1..=CHANGES {
                match next(&mut receiver) {
                    Message::FilterUpdated(id) => assert_eq!(id.get(), expected, "session {index}"),
                    other => panic!("expected FilterUpdated, got {other:?}"),
                }
            }
            drop(changing.join().expect("the changing thread"));
            answering.join().expect("the server's side");
        }));
    }
    for thread in threads {
        thread.join().expect("a session's thread");
    }
}

/// A session whose receiver stopped reading, its socket full, doesn't slow the others on
/// the same runtime.
fn a_stalled_session_doesnt_slow_the_others<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client =
        R::start_stalling(Client::builder().receive_queue(NonZeroUsize::MIN)).expect("start");
    let (_stalled_sender, mut stalled, mut stalled_end) = session(&server, &client);
    let stalled_count = stalled_end.send_until_full(0);
    let mut running: Vec<_> = (0..3).map(|_| session(&server, &client)).collect();
    for slot in 0..1_000 {
        for (_, receiver, server_end) in &mut running {
            server_end.send_slot(slot);
            assert_eq!(next_slot(receiver), slot);
        }
    }
    let finishing = script(stalled_end, |end| end.send_pending());
    for slot in 0..stalled_count {
        assert_eq!(
            next_slot(&mut stalled),
            slot,
            "the stalled session lost nothing"
        );
    }
    finishing.join().expect("the server's side");
}

/// Connections opened and dropped over and over from several threads reuse the runtime's
/// connection slots: every connect gets one, waiting while all are taken.
fn connection_slots_are_reused_under_churn() {
    const LIMIT: usize = 4;
    const THREADS: usize = 4;
    const ROUNDS: usize = 25;
    let server = Arc::new(FakeServer::bind());
    let client = Arc::new(client_with_limit(LIMIT));
    let accepting = {
        let server = Arc::clone(&server);
        // Accepts every connection, and keeps it, so a client's close is its own.
        thread::spawn(move || {
            (0..THREADS * ROUNDS)
                .map(|_| server.accept())
                .collect::<Vec<_>>()
        })
    };
    let churners: Vec<_> = (0..THREADS)
        .map(|_| {
            let (client, server) = (Arc::clone(&client), Arc::clone(&server));
            thread::spawn(move || {
                for _ in 0..ROUNDS {
                    let deadline = std::time::Instant::now() + WAIT;
                    let connection = loop {
                        match within(client.connect(server.server_addr())) {
                            Ok(connection) => break connection,
                            Err(ConnectError::TooManyConnections { .. }) => {
                                assert!(std::time::Instant::now() < deadline, "no slot freed");
                                thread::yield_now();
                            }
                            Err(e) => panic!("connect: {e}"),
                        }
                    };
                    drop(connection);
                }
            })
        })
        .collect();
    for churner in churners {
        churner.join().expect("a churning thread");
    }
    assert_eq!(
        accepting.join().expect("the accepting thread").len(),
        THREADS * ROUNDS
    );
}

runtime_tests!(
    every_session_of_a_full_runtime_receives_at_once,
    sessions_opened_from_many_threads_at_once,
    one_session_ending_leaves_the_others_running,
    changes_on_many_sessions_from_many_threads,
    a_stalled_session_doesnt_slow_the_others,
);

/// The tests that build their own runtime, to set its limit.
mod on_a_runtime_of_their_own {
    use super::*;

    #[test]
    fn connects_racing_past_the_limit() {
        connects_racing_past_the_limit_get_exactly_the_limit();
    }

    #[test]
    fn slots_reused_under_churn() {
        connection_slots_are_reused_under_churn();
    }
}
