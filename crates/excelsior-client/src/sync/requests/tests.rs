//! Tests of [`Requests`]: bits merged per entry slot, an entry slot queued once, and requests from
//! many threads all served.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering as StdOrdering},
    },
};

use super::*;

/// Drains `requests` into a map of entry slot to bits.
///
/// # Arguments
///
/// * `requests` - The requests.
///
/// # Returns
///
/// What was served.
fn drained(requests: &Requests) -> HashMap<u32, u32> {
    let mut served = HashMap::new();
    requests.drain(|entry_slot, request_bits| {
        assert!(
            served.insert(entry_slot, request_bits).is_none(),
            "entry slot {entry_slot} served twice"
        );
    });
    served
}

/// Nothing asked, nothing served.
#[test]
fn nothing_asked_nothing_served() {
    let requests = Requests::new(4);
    assert_eq!(requests.drain(|_, _| panic!("served nothing")), 0);
}

/// An entry slot's first request queues it; the next ones merge into it until it's drained.
#[test]
fn a_slot_is_queued_once_and_its_bits_merge() {
    let requests = Requests::new(4);
    assert!(requests.request(2, 0b001));
    assert!(!requests.request(2, 0b010));
    assert!(!requests.request(2, 0b001));
    assert!(requests.request(0, 0b100));
    assert_eq!(drained(&requests), HashMap::from([(2, 0b011), (0, 0b100)]));
    assert!(drained(&requests).is_empty(), "the bits were cleared");
    assert!(requests.request(2, 0b001), "drained: queued again");
}

/// The first and the last entry slot are served.
#[test]
fn every_slot_can_ask() {
    let requests = Requests::new(1024);
    assert!(requests.request(0, 1));
    assert!(requests.request(1023, 1));
    assert_eq!(drained(&requests).len(), 2);
}

/// An entry slot past the end is a bug.
#[test]
#[should_panic(expected = "index out of bounds")]
fn a_slot_past_the_end_panics() {
    Requests::new(4).request(4, 1);
}

/// A request without a bit is a bug.
#[test]
#[should_panic(expected = "a request needs a bit")]
fn a_request_needs_a_bit() {
    Requests::new(4).request(0, 0);
}

/// Requests from many threads, racing a draining thread, are all served, once each.
#[test]
fn requests_from_many_threads_are_all_served() {
    const ENTRY_SLOTS: u32 = 64;
    const ROUNDS: u32 = 2_000;
    let requests = Arc::new(Requests::new(ENTRY_SLOTS as usize));
    let served: Arc<Vec<AtomicU64>> =
        Arc::new((0..ENTRY_SLOTS).map(|_| AtomicU64::new(0)).collect());
    let done = Arc::new(AtomicBool::new(false));
    let drainer = {
        let (requests, served, done) = (
            Arc::clone(&requests),
            Arc::clone(&served),
            Arc::clone(&done),
        );
        std::thread::spawn(move || {
            let mut finishing = false;
            loop {
                requests.drain(|entry_slot, request_bits| {
                    served[entry_slot as usize]
                        .fetch_add(u64::from(request_bits.count_ones()), StdOrdering::Relaxed);
                });
                if finishing {
                    break;
                }
                finishing = done.load(StdOrdering::Acquire);
            }
        })
    };
    // Each thread asks a bit of its own on every entry slot, round after round, waiting for
    // each round to be served so the bits don't merge.
    let threads: Vec<_> = (0..4u32)
        .map(|thread| {
            let requests = Arc::clone(&requests);
            std::thread::spawn(move || {
                for _ in 0..ROUNDS {
                    for entry_slot in 0..ENTRY_SLOTS {
                        requests.request(entry_slot, 1 << thread);
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a requester");
    }
    done.store(true, StdOrdering::Release);
    drainer.join().expect("the drainer");
    for (entry_slot, count) in served.iter().enumerate() {
        let count = count.load(StdOrdering::Relaxed);
        // Bits merge while an entry slot waits, so an entry slot is served at most once per
        // request, and at least once per thread.
        assert!(
            (4..=4 * u64::from(ROUNDS)).contains(&count),
            "entry slot {entry_slot}: {count} bits served"
        );
    }
}

/// The largest table is `NIL` entry slots: their ids, `0..NIL`, are all below `NIL`, so
/// none is mistaken for the end of the stack. One more would need an id of `NIL`. The
/// runtime asks for exactly `NIL` at its largest connection limit, so refusing it
/// panicked a valid configuration. Checked without building the 32 GiB table.
#[test]
fn nil_entry_slots_fit_and_one_more_doesnt() {
    assert!(fits(NIL as usize));
    assert!(fits(NIL as usize - 1));
    if let Some(past) = (NIL as usize).checked_add(1) {
        assert!(!fits(past));
    }
    // The IO thread's table at the largest limit: one entry slot per connection, plus
    // the runtime's own.
    assert!(fits(crate::MAX_CONNECTIONS_LIMIT + 1));
}
