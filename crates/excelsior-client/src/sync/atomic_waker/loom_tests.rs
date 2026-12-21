//! Loom models of [`AtomicWaker`]: a wake racing a registration is never lost.

use std::{sync::Arc, task::Wake};

use loom::{
    sync::{Arc as LoomArc, atomic::AtomicBool},
    thread,
};

use super::*;

/// A waker counting its wakes in a loom atomic.
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A task registers, then checks a flag another thread sets before waking: it sees the
/// flag, or it is woken.
#[test]
fn a_wake_racing_a_registration_is_never_lost() {
    loom::model(|| {
        let waker_slot = LoomArc::new(AtomicWaker::new());
        let flag = LoomArc::new(AtomicBool::new(false));
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let (shared_waker_slot, waking_flag) = (LoomArc::clone(&waker_slot), LoomArc::clone(&flag));
        let thread = thread::spawn(move || {
            waking_flag.store(true, Ordering::Release);
            shared_waker_slot.wake();
        });
        waker_slot.register(&waker);
        let seen = flag.load(Ordering::Acquire);
        thread.join().expect("the waking thread");
        assert!(seen || counter.0.load(Ordering::Relaxed) == 1);
    });
}

/// Two registrations of different tasks, each racing a wake: the waker woken is always
/// one that was registered, and a wake after both finds the second.
#[test]
fn registrations_and_wakes_interleave() {
    loom::model(|| {
        let waker_slot = LoomArc::new(AtomicWaker::new());
        let first = Arc::new(Counter(AtomicUsize::new(0)));
        let second = Arc::new(Counter(AtomicUsize::new(0)));
        let waking = LoomArc::clone(&waker_slot);
        let thread = thread::spawn(move || waking.wake());
        waker_slot.register(&Waker::from(Arc::clone(&first)));
        waker_slot.register(&Waker::from(Arc::clone(&second)));
        thread.join().expect("the waking thread");
        waker_slot.wake();
        let woken = first.0.load(Ordering::Relaxed) + second.0.load(Ordering::Relaxed);
        assert!((1..=3).contains(&woken), "{woken} wakes");
        assert_eq!(
            second.0.load(Ordering::Relaxed),
            1,
            "the last registration is woken"
        );
    });
}
