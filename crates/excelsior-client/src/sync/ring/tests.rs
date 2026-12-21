//! Tests of the ring: order, a full ring, an empty one, values dropped once, and the
//! park handshake.

use std::sync::{
    Arc as StdArc,
    atomic::{AtomicUsize as StdAtomicUsize, Ordering as StdOrdering},
};

use super::*;

/// Pops a value, which must be there, and returns it with the resume flag.
///
/// # Arguments
///
/// * `consumer` - The consumer.
///
/// # Returns
///
/// The value, and whether the pop resumed the producer.
fn take<T: Send>(consumer: &mut Consumer<T>) -> (T, bool) {
    let popped = consumer.pop();
    (popped.value.expect("a value"), popped.resume)
}

/// Values come out in the order they went in.
#[test]
fn values_come_out_in_order() {
    let (mut producer, mut consumer) = channel(4);
    for value in 0..4 {
        producer.push(value).expect("room");
    }
    for value in 0..4 {
        assert_eq!(take(&mut consumer), (value, false));
    }
    let empty = consumer.pop();
    assert!(empty.value.is_none());
    assert!(!empty.resume);
}

/// A full ring gives the value back, and takes it once a pop frees room; across the
/// wrap, too.
#[test]
fn a_full_ring_gives_the_value_back() {
    let (mut producer, mut consumer) = channel(2);
    producer.push(1).expect("room");
    producer.push(2).expect("room");
    assert!(!producer.has_room());
    assert_eq!(producer.push(3), Err(3));
    assert_eq!(take(&mut consumer).0, 1);
    assert!(producer.has_room());
    producer.push(3).expect("room");
    for expected in [2, 3] {
        assert_eq!(take(&mut consumer).0, expected);
    }
    for round in 0..10 {
        producer.push(round).expect("room");
        assert_eq!(take(&mut consumer).0, round);
    }
}

/// Capacity rounds up to a power of two.
#[test]
fn capacity_rounds_up() {
    let (mut producer, _consumer) = channel(5);
    for value in 0..8 {
        producer.push(value).expect("room for 8");
    }
    assert_eq!(producer.push(8), Err(8));
}

/// A ring of no capacity is a bug.
#[test]
#[should_panic(expected = "ring capacity must be non-zero")]
fn zero_capacity_panics() {
    let _ = channel::<u8>(0);
}

/// A value that counts its drops.
struct Counted(StdArc<StdAtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_add(1, StdOrdering::Relaxed);
    }
}

/// Every value is dropped exactly once: popped ones by whoever took them, the rest with
/// the ring, whichever end goes last; a value given back by a full ring is the caller's.
#[test]
fn every_value_is_dropped_once() {
    for consumer_last in [false, true] {
        let drops = StdArc::new(StdAtomicUsize::new(0));
        let (mut producer, mut consumer) = channel(4);
        for _ in 0..4 {
            assert!(producer.push(Counted(StdArc::clone(&drops))).is_ok());
        }
        let refused = producer.push(Counted(StdArc::clone(&drops)));
        assert!(refused.is_err());
        drop(refused);
        assert_eq!(drops.load(StdOrdering::Relaxed), 1, "the refused one");
        drop(take(&mut consumer));
        assert_eq!(drops.load(StdOrdering::Relaxed), 2, "the popped one");
        if consumer_last {
            drop(producer);
            assert_eq!(
                drops.load(StdOrdering::Relaxed),
                2,
                "not while an end lives"
            );
            drop(consumer);
        } else {
            drop(consumer);
            assert_eq!(
                drops.load(StdOrdering::Relaxed),
                2,
                "not while an end lives"
            );
            drop(producer);
        }
        assert_eq!(
            drops.load(StdOrdering::Relaxed),
            5,
            "the three left in the ring"
        );
    }
}

/// A producer that parks on a full ring is resumed by the next pop, once.
#[test]
fn a_parked_producer_is_resumed_by_the_next_pop_once() {
    let (mut producer, mut consumer) = channel(2);
    producer.push(1).expect("room");
    producer.push(2).expect("room");
    assert_eq!(producer.push(3), Err(3));
    assert!(producer.park());
    assert_eq!(take(&mut consumer), (1, true));
    assert_eq!(take(&mut consumer), (2, false), "resumed once only");
    producer.push(3).expect("room after the resume");
}

/// The empty pop that ends a drain resumes a producer the pops before it missed.
#[test]
fn an_empty_pop_resumes_a_parked_producer() {
    let (mut producer, mut consumer) = channel(1);
    producer.push(1).expect("room");
    assert_eq!(producer.push(2), Err(2));
    // As if the pop's check had run before the park: the value is gone, the flag set.
    assert_eq!(take(&mut consumer), (1, false));
    producer.shared.parked.store(true, Ordering::SeqCst);
    let popped = consumer.pop();
    assert!(popped.value.is_none());
    assert!(popped.resume);
}

/// A park that finds room, because a pop freed it meanwhile, unparks itself: the
/// producer pushes now, and no pop reports a resume.
#[test]
fn a_park_that_finds_room_unparks() {
    let (mut producer, mut consumer) = channel(1);
    producer.push(1).expect("room");
    assert_eq!(producer.push(2), Err(2));
    assert_eq!(take(&mut consumer), (1, false));
    assert!(!producer.park());
    producer.push(2).expect("room");
    assert_eq!(take(&mut consumer), (2, false));
}

/// Across threads, every value arrives in order, with the producer parking whenever
/// the ring is full and waiting for the consumer's resume.
#[test]
fn values_cross_threads_in_order_with_parking() {
    const N: usize = 200_000;
    let (mut producer, mut consumer) = channel(8);
    let resumed = StdArc::new(std::sync::atomic::AtomicBool::new(false));
    let resumes = StdArc::clone(&resumed);
    let parks = StdArc::new(StdAtomicUsize::new(0));
    let parked = StdArc::clone(&parks);
    let thread = std::thread::spawn(move || {
        let mut value = 0;
        while value < N {
            match producer.push(value) {
                Ok(()) => value += 1,
                Err(_) => {
                    if producer.park() {
                        parked.fetch_add(1, StdOrdering::Relaxed);
                        while !resumes.swap(false, StdOrdering::Acquire) {
                            std::hint::spin_loop();
                        }
                    }
                }
            }
        }
    });
    let mut expected = 0;
    while expected < N {
        let popped = consumer.pop();
        if popped.resume {
            resumed.store(true, StdOrdering::Release);
        }
        if let Some(value) = popped.value {
            assert_eq!(value, expected);
            expected += 1;
        }
    }
    thread.join().expect("the producer");
    assert!(
        parks.load(StdOrdering::Relaxed) > 0,
        "the ring filled at least once"
    );
}
