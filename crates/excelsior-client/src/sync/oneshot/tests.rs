//! Tests of the one-shot: a value taken once, a sender gone without sending, values
//! never taken dropped, and a receiving task woken.

use std::{
    sync::{
        Arc as StdArc,
        atomic::{AtomicUsize as StdAtomicUsize, Ordering as StdOrdering},
    },
    task::{Wake, Waker},
};

use super::*;

/// A waker counting its wakes.
#[derive(Default)]
struct Counter(StdAtomicUsize);

impl Wake for Counter {
    fn wake(self: StdArc<Self>) {
        self.0.fetch_add(1, StdOrdering::Relaxed);
    }
}

/// A sent value is taken once; after it, the channel is closed.
#[test]
fn a_value_is_taken_once() {
    let (sender, mut receiver) = channel();
    assert_eq!(receiver.try_recv(), Ok(None));
    sender.send(7);
    assert_eq!(receiver.try_recv(), Ok(Some(7)));
    assert_eq!(receiver.try_recv(), Err(Closed));
}

/// A sender dropped without sending closes the channel.
#[test]
fn a_sender_gone_without_sending_closes_it() {
    let (sender, mut receiver) = channel::<u8>();
    drop(sender);
    assert_eq!(receiver.try_recv(), Err(Closed));
}

/// A value that counts its drops.
struct Counted(StdArc<StdAtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_add(1, StdOrdering::Relaxed);
    }
}

/// A value sent and never taken is dropped with the channel, once; a taken one is the
/// receiver's.
#[test]
fn values_are_dropped_once() {
    let drops = StdArc::new(StdAtomicUsize::new(0));
    let (sender, receiver) = channel();
    sender.send(Counted(StdArc::clone(&drops)));
    drop(receiver);
    assert_eq!(drops.load(StdOrdering::Relaxed), 1);

    let (sender, mut receiver) = channel();
    sender.send(Counted(StdArc::clone(&drops)));
    let taken = receiver.try_recv().expect("open").expect("sent");
    drop(receiver);
    assert_eq!(
        drops.load(StdOrdering::Relaxed),
        1,
        "taken: not dropped with the channel"
    );
    drop(taken);
    assert_eq!(drops.load(StdOrdering::Relaxed), 2);
}

/// A waiting task is woken by the send, and by a sender dropped without sending.
#[test]
fn a_waiting_task_is_woken() {
    for send in [true, false] {
        let counter = StdArc::new(Counter::default());
        let waker = Waker::from(StdArc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let (sender, mut receiver) = channel();
        assert!(receiver.poll_recv(&mut cx).is_pending());
        if send {
            sender.send(1);
            assert_eq!(receiver.poll_recv(&mut cx), Poll::Ready(Ok(1)));
        } else {
            drop(sender);
            assert_eq!(receiver.poll_recv(&mut cx), Poll::Ready(Err(Closed)));
        }
        assert_eq!(counter.0.load(StdOrdering::Relaxed), 1);
    }
}

/// A value crosses threads.
#[test]
fn a_value_crosses_threads() {
    let (sender, mut receiver) = channel();
    std::thread::spawn(move || sender.send(String::from("addrs")));
    let value = loop {
        if let Some(value) = receiver.try_recv().expect("open") {
            break value;
        }
        std::thread::yield_now();
    };
    assert_eq!(value, "addrs");
}
