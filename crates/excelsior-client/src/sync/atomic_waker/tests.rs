//! Tests of [`AtomicWaker`]: what a wake finds, re-registering, and wakes racing
//! registrations across threads.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize as StdAtomicUsize, Ordering as StdOrdering},
    },
    task::Wake,
};

use super::*;

/// A waker counting its wakes.
#[derive(Default)]
struct Counter(StdAtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, StdOrdering::Relaxed);
    }
}

/// A counter, and a waker of it.
///
/// # Returns
///
/// Both.
fn counting() -> (Arc<Counter>, Waker) {
    let counter = Arc::new(Counter::default());
    (Arc::clone(&counter), Waker::from(counter))
}

/// A wake with nothing registered does nothing.
#[test]
fn a_wake_with_nothing_registered_does_nothing() {
    let waker = AtomicWaker::new();
    waker.wake();
    assert!(waker.take().is_none());
}

/// A wake wakes the registered waker once, and unregisters it.
#[test]
fn a_wake_wakes_the_registered_waker_once() {
    let waker_slot = AtomicWaker::new();
    let (counter, waker) = counting();
    waker_slot.register(&waker);
    waker_slot.wake();
    waker_slot.wake();
    assert_eq!(counter.0.load(StdOrdering::Relaxed), 1);
}

/// A registration replaces the waker before it: only the latest is woken.
#[test]
fn the_latest_registration_wins() {
    let waker_slot = AtomicWaker::new();
    let (first, first_waker) = counting();
    let (second, second_waker) = counting();
    waker_slot.register(&first_waker);
    waker_slot.register(&second_waker);
    waker_slot.wake();
    assert_eq!(first.0.load(StdOrdering::Relaxed), 0);
    assert_eq!(second.0.load(StdOrdering::Relaxed), 1);
}

/// Registering the same task again keeps the waker registered.
#[test]
fn registering_the_same_task_again_keeps_it() {
    let waker_slot = AtomicWaker::new();
    let (counter, waker) = counting();
    waker_slot.register(&waker);
    waker_slot.register(&waker.clone());
    assert!(waker_slot.take().is_some());
    assert!(waker_slot.take().is_none());
    assert_eq!(counter.0.load(StdOrdering::Relaxed), 0, "take doesn't wake");
}

/// Across threads, a task that registers then checks a flag never misses the flag's
/// wake: it sees the flag, or it's woken.
#[test]
fn a_wake_racing_a_registration_is_never_lost() {
    for _ in 0..10_000 {
        let waker_slot = Arc::new(AtomicWaker::new());
        let flag = Arc::new(AtomicBool::new(false));
        let (counter, waker) = counting();
        let (shared_waker_slot, waking_flag) = (Arc::clone(&waker_slot), Arc::clone(&flag));
        let thread = std::thread::spawn(move || {
            waking_flag.store(true, StdOrdering::SeqCst);
            shared_waker_slot.wake();
        });
        waker_slot.register(&waker);
        let seen = flag.load(StdOrdering::SeqCst);
        thread.join().expect("the waking thread");
        assert!(seen || counter.0.load(StdOrdering::Relaxed) == 1);
    }
}
