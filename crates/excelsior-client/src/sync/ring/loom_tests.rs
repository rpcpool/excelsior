//! Loom models of the ring: values handed between threads, and the park handshake.

use loom::{sync::Arc as LoomArc, thread};

use super::*;

/// Values pushed on one thread are popped on another, in order, without a data race.
#[test]
fn values_cross_threads() {
    loom::model(|| {
        let (mut producer, mut consumer) = channel::<usize>(2);
        let thread = thread::spawn(move || {
            for value in 0..3 {
                while producer.push(value).is_err() {
                    thread::yield_now();
                }
            }
        });
        let mut expected = 0;
        while expected < 3 {
            let popped = consumer.pop();
            if let Some(value) = popped.value {
                assert_eq!(value, expected);
                expected += 1;
            } else {
                thread::yield_now();
            }
        }
        thread.join().expect("the producer");
    });
}

/// A producer that parks is never stranded: either its park finds room, or the
/// consumer, popping until it finds the ring empty, reports a resume.
#[test]
fn a_park_is_never_missed() {
    loom::model(|| {
        let (mut producer, mut consumer) = channel::<usize>(1);
        producer.push(0).expect("room");
        let thread = thread::spawn(move || {
            // The consumer may have popped already: then the push goes through, and
            // there's nothing to park for.
            producer.push(1).is_err() && producer.park()
        });
        let mut resumed = false;
        // Drain: the value, then the empty pop that ends a drain.
        loop {
            let popped = consumer.pop();
            resumed |= popped.resume;
            if popped.value.is_none() {
                break;
            }
        }
        let parked = thread.join().expect("the producer");
        assert!(!parked || resumed, "a parked producer was never resumed");
    });
}

/// Values left in the ring are dropped once both ends are gone, whichever goes last.
#[test]
fn leftovers_are_dropped_once() {
    loom::model(|| {
        let value = LoomArc::new(());
        let (mut producer, consumer) = channel(2);
        producer.push(LoomArc::clone(&value)).expect("room");
        let thread = thread::spawn(move || drop(consumer));
        drop(producer);
        thread.join().expect("the consumer");
        assert_eq!(LoomArc::strong_count(&value), 1);
    });
}
