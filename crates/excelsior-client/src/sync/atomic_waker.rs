//! One task's [`Waker`], registered on one thread and woken from another, with no lock.
//!
//! The algorithm is the one `futures`' and tokio's `AtomicWaker` use: a state word that
//! is a tiny try-lock around the waker's cell. A registration that races a wake never
//! loses it: either the wake finds the new waker, or the registration sees the wake and
//! wakes its own waker at once.

use std::task::Waker;

use super::{
    atomic::{AtomicUsize, Ordering},
    cell::UnsafeCell,
};

/// Nobody touches the cell.
const WAITING: usize = 0;
/// A registration holds the cell.
const REGISTERING: usize = 0b01;
/// A wake holds the cell, or asked the registration holding it to wake.
const WAKING: usize = 0b10;

/// A task's waker, shared between the task that registers it and the thread that wakes
/// it.
///
/// # Examples
///
/// ```ignore
/// // The waiting task, before it checks its condition again:
/// waker.register(cx.waker());
/// if ready() { return Poll::Ready(..) }
/// // The waking thread, after making the condition true:
/// waker.wake();
/// ```
pub struct AtomicWaker {
    /// `WAITING`, `REGISTERING`, `WAKING`, or `REGISTERING | WAKING`.
    state: AtomicUsize,
    /// The registered waker; touched only by whoever moved `state` away from `WAITING`.
    waker: UnsafeCell<Option<Waker>>,
}

// SAFETY: the cell is accessed only by the one thread that moved `state` from `WAITING`
// to `REGISTERING` or `WAKING`, and handed back with `Release`; wakers are `Send + Sync`.
unsafe impl Send for AtomicWaker {}

// SAFETY: as for `Send`.
unsafe impl Sync for AtomicWaker {}

impl Default for AtomicWaker {
    /// Returns an empty waker slot.
    ///
    /// # Returns
    ///
    /// The slot.
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AtomicWaker {
    /// Prints the state word, never the waker, which is another thread's to touch.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtomicWaker")
            .field("state", &self.state.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AtomicWaker {
    /// Returns an empty waker slot.
    ///
    /// # Returns
    ///
    /// The slot.
    pub fn new() -> Self {
        Self {
            state: AtomicUsize::new(WAITING),
            waker: UnsafeCell::new(None),
        }
    }

    /// Registers `waker` to be woken by the next [`AtomicWaker::wake`]. The caller then
    /// checks its condition again: a wake from before the registration was spent.
    ///
    /// # Arguments
    ///
    /// * `waker` - The task's waker; not cloned if the one registered wakes the same task.
    pub fn register(&self, waker: &Waker) {
        // Acquire: the cell's last writer released it.
        match self
            .state
            .compare_exchange(WAITING, REGISTERING, Ordering::Acquire, Ordering::Acquire)
            .unwrap_or_else(|state| state)
        {
            WAITING => {
                // SAFETY: the move to `REGISTERING` gives this thread the cell.
                self.waker.with_mut(|cell| unsafe {
                    if !(*cell).as_ref().is_some_and(|old| old.will_wake(waker)) {
                        *cell = Some(waker.clone());
                    }
                });
                // AcqRel: releases the cell; acquires a wake that came meanwhile.
                if let Err(actual) = self.state.compare_exchange(
                    REGISTERING,
                    WAITING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    // A wake came while registering, and left the waker to this thread.
                    debug_assert_eq!(actual, REGISTERING | WAKING);
                    // SAFETY: still `REGISTERING`: the cell is this thread's.
                    let woken = self.waker.with_mut(|cell| unsafe { (*cell).take() });
                    // AcqRel: releases the cell to the next registration.
                    self.state.swap(WAITING, Ordering::AcqRel);
                    if let Some(woken) = woken {
                        woken.wake();
                    }
                }
            }
            WAKING => {
                // A wake holds the cell right now: it may miss this waker, so wake it here.
                waker.wake_by_ref();
            }
            state => {
                // Another registration: impossible, there's one registering task.
                debug_assert!(state == REGISTERING || state == REGISTERING | WAKING);
            }
        }
    }

    /// Wakes the registered waker, if any, and unregisters it.
    pub fn wake(&self) {
        if let Some(waker) = self.take() {
            waker.wake();
        }
    }

    /// Takes the registered waker out, if any.
    ///
    /// # Returns
    ///
    /// The waker, or `None` if none is registered, or a registration is under way: it
    /// then wakes its own waker.
    pub fn take(&self) -> Option<Waker> {
        // AcqRel: acquires the cell from its last writer; the `WAKING` bit tells a
        // registration under way to wake.
        match self.state.fetch_or(WAKING, Ordering::AcqRel) {
            WAITING => {
                // SAFETY: the move to `WAKING` gives this thread the cell.
                let waker = self.waker.with_mut(|cell| unsafe { (*cell).take() });
                // Release: hands the cell back.
                self.state.fetch_and(!WAKING, Ordering::Release);
                waker
            }
            state => {
                debug_assert!(
                    state == REGISTERING || state == REGISTERING | WAKING || state == WAKING
                );
                None
            }
        }
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests;
