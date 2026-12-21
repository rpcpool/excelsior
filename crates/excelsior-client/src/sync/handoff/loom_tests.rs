//! Loom models of the handoff: a handle and a stopping thread never both miss a value.

use loom::{sync::Arc, thread};

use super::*;

/// A handle hands a value over while the thread stops: either the thread's last look
/// takes it, or the handle sees the thread stopped. Never neither, which would leave the
/// handle waiting for good.
#[test]
fn a_value_is_never_missed_by_both() {
    loom::model(|| {
        let shared = Arc::new((Handoff::<u32>::default(), ThreadStop::default()));
        let handle = {
            let shared = Arc::clone(&shared);
            thread::spawn(move || {
                let (cell, stop) = &*shared;
                // SAFETY: the handle owns the empty cell.
                stop.hand_over(|| unsafe { cell.put(1) }).thread_running
            })
        };
        let (cell, stop) = &*shared;
        let taken = stop.stop_then(|| cell.take());
        let thread_running = handle.join().unwrap();
        assert!(
            taken.is_some() || !thread_running,
            "the value was missed by both sides"
        );
    });
}

/// A value put on one thread is read whole on the other, without a data race, and taken
/// once.
#[test]
fn a_value_is_taken_once_without_a_race() {
    loom::model(|| {
        let cell = Arc::new(Handoff::<u32>::default());
        let putter = {
            let cell = Arc::clone(&cell);
            // SAFETY: the putting thread owns the empty cell.
            thread::spawn(move || unsafe { cell.put(5) })
        };
        let first = cell.take();
        putter.join().unwrap();
        let second = cell.take();
        assert_eq!(
            [first, second].into_iter().flatten().collect::<Vec<_>>(),
            [5]
        );
    });
}
