//! IO errors, end to end: a connection reset at each point of a session, a stream cut
//! inside a header or a large payload, and what the session's handles say afterwards.

mod support;
use support::subscription_of;

use std::{io, num::NonZeroUsize, thread, time::Duration};

use excelsior_client::{Client, JoinError, Kind, RecvError, UpdateError};
use excelsior_wire::FrameKind;
use support::{
    FakeServer, RecvOne, TestRuntime, WAIT, connect, end_of, next_slot, script, session, within,
};

/// Returns whether an end is a connection reset, or the end of the stream a reset can
/// also show as when the client's last read raced it.
///
/// # Arguments
///
/// * `error` - The receive's error.
///
/// # Returns
///
/// `true` for either.
fn is_reset(error: &RecvError) -> bool {
    matches!(
        error,
        RecvError::Io(e) if matches!(
            e.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
        )
    )
}

/// A reset after events ends the session with a connection reset, once the events before
/// it are received.
fn a_reset_ends_the_session_after_the_events_before_it<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_sender, mut receiver, mut server_end) = session(&server, &client);
    for slot in 0..3 {
        server_end.send_slot(slot);
        assert_eq!(next_slot(&mut receiver), slot);
    }
    server_end.reset();
    match end_of(&mut receiver) {
        RecvError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionReset),
        other => panic!("expected a reset, got {other:?}"),
    }
    assert!(
        matches!(end_of(&mut receiver), RecvError::Closed),
        "told once"
    );
}

/// A reset while events are held back: the receiver gets the events the runtime had
/// read, in order with none skipped, then the reset.
fn a_reset_while_events_are_held_back<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder().receive_queue(NonZeroUsize::MIN)).expect("start");
    let (_sender, mut receiver, mut server_end) = session(&server, &client);
    for slot in 0..200 {
        server_end.send_slot(slot);
    }
    // Let the queue fill and the runtime park.
    thread::sleep(Duration::from_millis(20));
    server_end.reset();
    let mut expected = 0;
    let end = loop {
        match within(receiver.recv_one()) {
            Ok(message) => {
                assert_eq!(
                    support::slot_of(message),
                    expected,
                    "in order, none skipped"
                );
                expected += 1;
            }
            Err(end) => break end,
        }
    };
    assert!(is_reset(&end), "expected a reset, got {end:?}");
}

/// A reset before `Joined` fails the join with the connection's error.
fn a_reset_before_joined_fails_the_join<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let connection = connect(&client, &server);
    let server_side = script(server.accept(), |end| {
        end.read_opening();
        end.read_join();
    });
    let joining =
        thread::spawn(move || within(connection.join(subscription_of([Kind::BlockMeta]))));
    server_side.join().expect("the server's side").reset();
    match joining.join().expect("the joining thread") {
        Err(JoinError::Io(e)) => assert!(
            matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
            ),
            "{e}"
        ),
        other => panic!("expected the join to fail, got {other:?}"),
    }
}

/// After a reset, the sender refuses changes: the session is over.
fn changes_after_a_reset_are_refused<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (mut sender, mut receiver, server_end) = session(&server, &client);
    server_end.reset();
    assert!(is_reset(&end_of(&mut receiver)));
    assert!(matches!(
        sender.change_filter().send(),
        Err(UpdateError::Closed)
    ));
}

/// A reset with changes still queued ends the session, and the sender, writing into the
/// broken connection, finds it closed rather than failing silently.
fn a_reset_while_changes_are_written_closes_the_sender<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (mut sender, mut receiver, server_end) = session(&server, &client);
    server_end.reset();
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        match sender.change_filter().send() {
            Ok(_) | Err(UpdateError::Full { .. }) => {
                assert!(std::time::Instant::now() < deadline, "never closed");
                thread::sleep(Duration::from_millis(1));
            }
            Err(UpdateError::Closed) => break,
            Err(other) => panic!("unexpected: {other}"),
        }
    }
    assert!(is_reset(&end_of(&mut receiver)));
}

/// A stream cut inside a frame header is an unexpected end.
fn a_stream_cut_inside_a_header_is_an_unexpected_end<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_sender, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_slot(1);
    server_end.send_raw(&[0x10, 0x00]);
    server_end.close();
    assert_eq!(next_slot(&mut receiver), 1);
    match end_of(&mut receiver) {
        RecvError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected the end of the stream, got {other:?}"),
    }
}

/// A stream cut inside a large payload, the part read straight into its buffer, is an
/// unexpected end, and the buffer goes back.
fn a_stream_cut_inside_a_large_payload_is_an_unexpected_end<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_sender, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_header(FrameKind::Data, 1 << 20);
    server_end.send_raw(&vec![0; 300 << 10]);
    server_end.close();
    match end_of(&mut receiver) {
        RecvError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected the end of the stream, got {other:?}"),
    }
}

/// A reset on a session whose receiver waits on another thread wakes it with the error.
fn a_reset_wakes_a_waiting_receiver<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_sender, mut receiver, server_end) = session(&server, &client);
    let waiting = thread::spawn(move || end_of(&mut receiver));
    thread::sleep(Duration::from_millis(20));
    server_end.reset();
    let end = waiting.join().expect("the receiving thread");
    assert!(is_reset(&end), "expected a reset, got {end:?}");
}

runtime_tests!(
    a_reset_ends_the_session_after_the_events_before_it,
    a_reset_while_events_are_held_back,
    a_reset_before_joined_fails_the_join,
    changes_after_a_reset_are_refused,
    a_reset_while_changes_are_written_closes_the_sender,
    a_stream_cut_inside_a_header_is_an_unexpected_end,
    a_stream_cut_inside_a_large_payload_is_an_unexpected_end,
    a_reset_wakes_a_waiting_receiver,
);
