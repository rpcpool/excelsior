//! Tests of the counters and of how connect failures and session ends are classified.
//! What the runtime counts, and the instruments an SDK collects, are tested with a real
//! client in `tests/metrics.rs`.

use std::{io, thread};

use excelsior_wire::ErrorCode;

use super::*;
use crate::{alloc::AllocError, error::ProtocolError};

/// An owned counter adds what it's given, wrapping past the largest count.
#[test]
fn an_owned_counter_adds_and_wraps() {
    let counter = OwnedCounter::default();
    counter.add(3);
    counter.add(4);
    assert_eq!(counter.get(), 7);
    counter.add(u64::MAX);
    assert_eq!(counter.get(), 6, "wrapped");
}

/// A shared counter counts every increment from every thread.
#[test]
fn a_shared_counter_counts_every_thread() {
    let counter = Arc::new(SharedCounter::default());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let counter = Arc::clone(&counter);
            thread::spawn(move || {
                for _ in 0..10_000 {
                    counter.increment();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a counting thread");
    }
    assert_eq!(counter.get(), 80_000);
}

/// Every known terminal code has an index of its own and a distinct name; a code this
/// version doesn't know is `_OTHER`.
#[test]
fn every_terminal_code_has_its_own_place() {
    let mut seen = std::collections::HashSet::new();
    for (index, (code, name)) in TERMINAL_CODES.iter().enumerate() {
        assert!(seen.insert(*name), "{name} twice");
        if let Some(code) = code {
            assert_eq!(terminal_code_index(*code), index, "{name}");
        }
    }
    assert_eq!(
        TERMINAL_CODES[terminal_code_index(ErrorCode::Unknown(999))].1,
        "_OTHER"
    );
}

/// A connect's outcome counts as opened, or as failed by its cause, each cause apart.
#[test]
fn connects_are_counted_by_outcome() {
    let counters = RuntimeCounters::default();
    counters.count_connect(&Ok::<(), ConnectError>(()));
    let failures: [(fn() -> ConnectError, u64); 4] = [
        (
            || {
                ConnectError::InvalidAddress(
                    "no port".parse::<crate::ServerAddr>().expect_err("no port"),
                )
            },
            1,
        ),
        (|| ConnectError::Resolve(io::ErrorKind::NotFound.into()), 2),
        (|| ConnectError::TooManyConnections { max: 8 }, 3),
        (
            || ConnectError::Io(io::ErrorKind::ConnectionRefused.into()),
            4,
        ),
    ];
    for (make, times) in failures {
        for _ in 0..times {
            counters.count_connect(&Err::<(), _>(make()));
        }
        let failure = ConnectFailure::of(&make()) as usize;
        assert_eq!(counters.connections_failed[failure].get(), times);
        assert_eq!(ConnectFailure::ALL[failure].0, ConnectFailure::of(&make()));
    }
    assert_eq!(counters.connections_opened.get(), 1);
}

/// A session's end counts by its cause; a terminal frame by its code.
#[test]
fn session_ends_are_counted_by_cause() {
    let counters = RuntimeCounters::default();
    let terminated = |code| End::Terminated {
        code,
        message: String::new(),
    };
    counters.count_session_end(&terminated(ErrorCode::Shutdown));
    counters.count_session_end(&terminated(ErrorCode::Shutdown));
    counters.count_session_end(&terminated(ErrorCode::SlowConsumer));
    counters.count_session_end(&terminated(ErrorCode::Unknown(77)));
    counters.count_session_end(&End::Io(io::ErrorKind::ConnectionReset.into()));
    counters.count_session_end(&End::Protocol(ProtocolError::JoinedTwice));
    counters.count_session_end(&End::Protocol(ProtocolError::JoinedTwice));
    counters.count_session_end(&End::Alloc(AllocError::new(10)));

    let ends = SessionEnds {
        terminated: std::array::from_fn(|index| counters.sessions_terminated[index].get()),
        io: counters.sessions_io.get(),
        protocol: counters.sessions_protocol.get(),
        alloc: counters.sessions_alloc.get(),
    };
    assert_eq!(ends.terminated_with(ErrorCode::Shutdown), 2);
    assert_eq!(ends.terminated_with(ErrorCode::SlowConsumer), 1);
    assert_eq!(
        ends.terminated_with(ErrorCode::Unknown(5)),
        1,
        "every unknown code"
    );
    assert_eq!(ends.terminated_with(ErrorCode::TooManyUpdates), 0);
    assert_eq!(ends.terminated(), 4);
    assert_eq!((ends.io, ends.protocol, ends.alloc), (1, 2, 1));
}

/// The counters sit on cache lines of their own.
#[test]
fn the_counters_are_padded_to_their_own_lines() {
    assert_eq!(std::mem::align_of::<RuntimeCounters>(), 128);
}
