use std::{sync::Arc, thread};

use super::*;

/// An empty cell gives nothing.
#[test]
fn an_empty_cell_gives_nothing() {
    let cell = Handoff::<u32>::default();
    assert_eq!(cell.take(), None);
}

/// A value put is taken once, and the cell is empty again, ready for the next put.
#[test]
fn a_value_is_taken_once_then_the_cell_is_reused() {
    let cell = Handoff::default();
    // SAFETY: the test owns the empty cell.
    unsafe { cell.put(7) };
    assert_eq!(cell.take(), Some(7));
    assert_eq!(cell.take(), None, "taken already");
    // SAFETY: empty again, and still the test's.
    unsafe { cell.put(8) };
    assert_eq!(cell.take(), Some(8));
}

/// A value never taken is dropped with the cell.
#[test]
fn a_value_left_in_the_cell_is_dropped_with_it() {
    let value = Arc::new(());
    let cell = Handoff::default();
    // SAFETY: the test owns the empty cell.
    unsafe { cell.put(Arc::clone(&value)) };
    assert_eq!(Arc::strong_count(&value), 2);
    drop(cell);
    assert_eq!(Arc::strong_count(&value), 1);
}

/// A value put on one thread is taken on another.
#[test]
fn a_value_crosses_threads() {
    let cell = Arc::new(Handoff::default());
    let putter = {
        let cell = Arc::clone(&cell);
        // SAFETY: the putting thread owns the empty cell.
        thread::spawn(move || unsafe { cell.put(String::from("connect")) })
    };
    putter.join().unwrap();
    assert_eq!(cell.take().as_deref(), Some("connect"));
}

/// A handover before the stop sees the thread running, and returns what it did; one after
/// sees it stopped.
#[test]
fn a_handover_sees_whether_the_thread_stopped() {
    let stop = ThreadStop::default();
    assert!(!stop.is_stopped());
    let handed = stop.hand_over(|| 3);
    assert_eq!(
        handed,
        Handed {
            result: 3,
            thread_running: true,
        }
    );
    assert_eq!(stop.stop_then(|| "looked"), "looked");
    assert!(stop.is_stopped());
    let handed = stop.hand_over(|| 4);
    assert_eq!(handed.result, 4, "the handover still runs");
    assert!(!handed.thread_running);
}

/// The thread's last look runs after it marks itself stopped: a handover made inside the
/// last look already sees the mark.
#[test]
fn the_last_look_comes_after_the_mark() {
    let stop = ThreadStop::default();
    stop.stop_then(|| assert!(stop.is_stopped()));
}
