//! Loom models of the one-shot: the value handed over without a data race, a waiting
//! task never left asleep, and a value never taken dropped once.

use std::{sync::Arc as StdArc, task::Wake};

use loom::{sync::Arc as LoomArc, thread};

use super::*;

/// A waker counting its wakes in a loom atomic.
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: StdArc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A task polls while another thread sends or drops the sender: it gets the outcome
/// now, or it's woken to get it.
#[test]
fn a_waiting_task_is_never_left_asleep() {
    for send in [true, false] {
        loom::model(move || {
            let (sender, mut receiver) = channel::<usize>();
            let thread = thread::spawn(move || {
                if send {
                    sender.send(5);
                } else {
                    drop(sender);
                }
            });
            let counter = StdArc::new(Counter(AtomicUsize::new(0)));
            let waker = std::task::Waker::from(StdArc::clone(&counter));
            let first = receiver.poll_recv(&mut Context::from_waker(&waker));
            thread.join().expect("the sender");
            let outcome = match first {
                Poll::Ready(outcome) => outcome,
                Poll::Pending => {
                    assert_eq!(counter.0.load(Ordering::Relaxed), 1, "never woken");
                    match receiver.poll_recv(&mut Context::from_waker(&waker)) {
                        Poll::Ready(outcome) => outcome,
                        Poll::Pending => panic!("woken, yet still pending"),
                    }
                }
            };
            assert_eq!(outcome, if send { Ok(5) } else { Err(Closed) });
        });
    }
}

/// A value sent and never taken is dropped once, whichever end goes last.
#[test]
fn a_value_never_taken_is_dropped_once() {
    loom::model(|| {
        let value = LoomArc::new(());
        let (sender, receiver) = channel();
        let sent = LoomArc::clone(&value);
        let thread = thread::spawn(move || sender.send(sent));
        drop(receiver);
        thread.join().expect("the sender");
        assert_eq!(LoomArc::strong_count(&value), 1);
    });
}
