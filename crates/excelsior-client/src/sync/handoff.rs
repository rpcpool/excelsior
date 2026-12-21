//! Handing values to a thread that may stop: a handle puts a value where the thread
//! looks, and learns whether the thread will still see it, or must answer itself.
//!
//! The thread marks itself stopped, then takes a last look at every [`Handoff`] (and
//! whatever else handles hand it, such as a ring). A handle hands its value over, then
//! looks at the mark. Each side's store and load are split by a `SeqCst` fence, as the
//! ring's park handshake is ([`ring`](super::ring)): of the two loads, at least one sees
//! the other side's store. So either the thread's last look finds the value, or the
//! handle sees the mark; both may happen, and then the thread answers a handle that
//! answered itself already.
//!
//! ```text
//!  handle                                 thread
//!  ──────                                 ──────
//!  hand over (put, push, ask)             mark stopped
//!  fence(SeqCst)                          fence(SeqCst)
//!  stopped?  yes: answer itself           last look: take what was handed over
//! ```

use super::{
    atomic::{AtomicBool, Ordering, fence},
    cell::UnsafeCell,
};

/// One value handed from a handle to a thread: put by the handle, taken once by the
/// thread, on its usual path or at its last look.
///
/// # Examples
///
/// ```ignore
/// // The handle, which alone puts into this cell until the thread has taken the value:
/// // SAFETY: the cell is this handle's: empty, and nobody else puts into it.
/// unsafe { cell.put(connect) };
/// // The thread:
/// if let Some(connect) = cell.take() { open(connect) }
/// ```
pub struct Handoff<T> {
    /// The value, while it is handed over.
    value: UnsafeCell<Option<T>>,
    /// Set once the value is written, cleared by the take that owns it.
    full: AtomicBool,
}

// SAFETY: the value is written only by the one handle that puts, before `full` is set
// with `Release`, and read only by the take whose exchange cleared `full` with
// `Acquire`: the two accesses never overlap, and `T: Send` moves it between threads.
unsafe impl<T: Send> Sync for Handoff<T> {}

// SAFETY: as for `Sync`.
unsafe impl<T: Send> Send for Handoff<T> {}

impl<T> Default for Handoff<T> {
    /// Returns an empty cell.
    ///
    /// # Returns
    ///
    /// The [`Handoff`], empty.
    fn default() -> Self {
        Self {
            value: UnsafeCell::new(None),
            full: AtomicBool::new(false),
        }
    }
}

impl<T> Handoff<T> {
    /// Puts a value for the thread to take.
    ///
    /// # Arguments
    ///
    /// * `value` - The value.
    ///
    /// # Safety
    ///
    /// The cell must be empty, and nobody else may put into it until its value is taken:
    /// the caller owns the cell until then (a connection slot it just claimed, say).
    pub unsafe fn put(&self, value: T) {
        // SAFETY: the caller owns the empty cell, and no take reads it until `full` is set
        // below.
        self.value.with_mut(|cell| unsafe { *cell = Some(value) });
        // Release: the take that sees `full` set sees the value written above.
        self.full.store(true, Ordering::Release);
    }

    /// Takes the value, if one was put and not taken yet.
    ///
    /// # Returns
    ///
    /// The value, or [`None`]: nothing put, or taken already.
    pub fn take(&self) -> Option<T> {
        // Acquire on success: pairs with `put`'s `Release`. Only the exchange that turns
        // `full` from set to clear reads the value, so two takes never both do; an empty
        // cell is left unwritten (Relaxed on failure: nothing is read then).
        if self
            .full
            .compare_exchange(true, false, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }
        // SAFETY: this exchange cleared `full`, so this call alone owns the value, and the
        // putter wrote it before setting `full`.
        self.value.with_mut(|cell| unsafe { (*cell).take() })
    }
}

/// What a handover did, and whether the thread will still see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a handle the thread won't answer must answer itself"]
pub struct Handed<R> {
    /// What the handover returned.
    pub result: R,
    /// The thread hadn't stopped: its next look sees what was handed over. `false`: it
    /// may never, and the handle answers itself.
    pub thread_running: bool,
}

/// Whether a thread has stopped, for the handles that hand it values.
///
/// # Examples
///
/// ```ignore
/// // A handle:
/// let handed = stop.hand_over(|| {
///     // SAFETY: the connection slot was just claimed.
///     unsafe { cell.put(connect) };
///     driver.ask(connection_slot, Request::Connect);
/// });
/// if !handed.thread_running { return Err(stopped()) }
/// // The thread, on its way out:
/// stop.stop_then(|| answer_everything_handed_over());
/// ```
#[derive(Debug, Default)]
pub struct ThreadStop {
    /// The thread has stopped: it looks at nothing handed over after its last look.
    stopped: AtomicBool,
}

impl ThreadStop {
    /// Hands something over to the thread, then says whether the thread will see it.
    ///
    /// # Arguments
    ///
    /// * `hand` - Hands the value over: puts it into a [`Handoff`], pushes it on a ring
    ///   the thread drains at its last look, and asks the thread to look.
    ///
    /// # Returns
    ///
    /// What `hand` returned, and whether the thread was still running after it.
    pub fn hand_over<R>(&self, hand: impl FnOnce() -> R) -> Handed<R> {
        let result = hand();
        // SeqCst: the handle's side of the handshake (see the module): either the
        // thread's last look sees what `hand` stored, or this load sees its mark.
        fence(Ordering::SeqCst);
        // Relaxed: ordered by the fences.
        let stopped = self.stopped.load(Ordering::Relaxed);
        Handed {
            result,
            thread_running: !stopped,
        }
    }

    /// Marks the thread stopped, then lets it take a last look at everything handed
    /// over: whatever a handle handed over and didn't see the mark for is found there.
    ///
    /// # Arguments
    ///
    /// * `last_look` - Takes and answers everything handed over.
    ///
    /// # Returns
    ///
    /// What `last_look` returned.
    pub fn stop_then<R>(&self, last_look: impl FnOnce() -> R) -> R {
        // Relaxed: ordered by the fence.
        self.stopped.store(true, Ordering::Relaxed);
        // SeqCst: the thread's side of the handshake (see the module).
        fence(Ordering::SeqCst);
        last_look()
    }

    /// Returns whether the thread has stopped, for a handle that hands nothing over and
    /// only wants to fail early.
    ///
    /// # Returns
    ///
    /// `true` once the thread has marked itself stopped, as recent as this load.
    pub fn is_stopped(&self) -> bool {
        // Acquire: a flag; a stale `false` only sends the caller through `hand_over`.
        self.stopped.load(Ordering::Acquire)
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests;
