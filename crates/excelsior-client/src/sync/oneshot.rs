//! One value, sent once from one thread to another, with no lock: a session's end, a
//! connect's answer, a name's addresses.
//!
//! The [`Sender`] gives the value, or is dropped without one, which the [`Receiver`] sees
//! as [`Closed`]. Either wakes a receiving task waiting on it.

use std::{
    mem::MaybeUninit,
    task::{Context, Poll},
};

#[cfg(client_loom)]
use loom::sync::Arc;
#[cfg(not(client_loom))]
use std::sync::Arc;

use super::{
    atomic::{AtomicUsize, Ordering},
    atomic_waker::AtomicWaker,
    cell::UnsafeCell,
};

/// Nothing sent yet.
const EMPTY: usize = 0;
/// The value is there, untaken.
const FULL: usize = 1;
/// The sender went without sending, or the value was taken.
const DONE: usize = 2;

/// The sender went without sending, or the value was taken already.
///
/// # Examples
///
/// ```ignore
/// let (sender, mut receiver) = oneshot::channel::<u8>();
/// drop(sender);
/// assert_eq!(receiver.try_recv(), Err(Closed));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

/// What the two ends share.
///
/// # Examples
///
/// ```ignore
/// // Made by `channel`, behind both ends' `Arc`:
/// let (sender, receiver) = oneshot::channel();
/// sender.send(value); // writes `value`, then stores `FULL`
/// ```
struct Shared<T> {
    /// `EMPTY`, `FULL` or `DONE`.
    state: AtomicUsize,
    /// The value, initialized while `state` is `FULL`.
    value: UnsafeCell<MaybeUninit<T>>,
    /// The receiving task.
    waker: AtomicWaker,
}

// SAFETY: the sender writes the value before its `Release` store of `FULL`; the receiver
// reads it after its `Acquire` load of `FULL`, once; nothing else touches it. `T: Send`
// because the value moves between the two threads.
unsafe impl<T: Send> Sync for Shared<T> {}

// SAFETY: as for `Sync`.
unsafe impl<T: Send> Send for Shared<T> {}

impl<T> Drop for Shared<T> {
    /// Drops a value sent and never taken.
    fn drop(&mut self) {
        // Relaxed: `&mut self`: both ends are gone, ordered by the last `Arc` drop.
        if self.state.load(Ordering::Relaxed) == FULL {
            // SAFETY: `FULL`: the value is initialized and was never taken.
            self.value
                .with_mut(|value| unsafe { (*value).assume_init_drop() });
        }
    }
}

/// Makes a one-shot channel.
///
/// # Returns
///
/// Its two ends.
pub fn channel<T: Send>() -> (Sender<T>, Receiver<T>) {
    let shared = Arc::new(Shared {
        state: AtomicUsize::new(EMPTY),
        value: UnsafeCell::new(MaybeUninit::uninit()),
        waker: AtomicWaker::new(),
    });
    (
        Sender {
            shared: Some(Arc::clone(&shared)),
        },
        Receiver { shared },
    )
}

/// The sending end: sends once, or is dropped without sending.
///
/// # Examples
///
/// ```ignore
/// let (sender, mut receiver) = oneshot::channel();
/// std::thread::spawn(move || sender.send(resolve(name)));
/// let addrs = poll_fn(|cx| receiver.poll_recv(cx)).await?;
/// ```
pub struct Sender<T> {
    /// The shared state, until sent.
    shared: Option<Arc<Shared<T>>>,
}

impl<T: Send> Sender<T> {
    /// Sends the value, and wakes the receiving task.
    ///
    /// # Arguments
    ///
    /// * `value` - The value.
    pub fn send(mut self, value: T) {
        let Some(shared) = self.shared.take() else {
            return;
        };
        // SAFETY: `EMPTY`, and this is the only sender: nobody touches the value yet.
        shared
            .value
            .with_mut(|value_cell| unsafe { (*value_cell).write(value) });
        // Release: publishes the value before the receiver sees `FULL`.
        shared.state.store(FULL, Ordering::Release);
        shared.waker.wake();
    }
}

impl<T> Drop for Sender<T> {
    /// Closes the channel if nothing was sent, and wakes the receiving task.
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            // Release: orders nothing but the state; the receiver acquires it.
            shared.state.store(DONE, Ordering::Release);
            shared.waker.wake();
        }
    }
}

/// The receiving end.
///
/// # Examples
///
/// ```ignore
/// let (sender, mut receiver) = oneshot::channel();
/// sender.send(7);
/// assert_eq!(receiver.try_recv(), Ok(Some(7)));
/// assert_eq!(receiver.try_recv(), Err(Closed));
/// ```
pub struct Receiver<T> {
    /// The shared state.
    shared: Arc<Shared<T>>,
}

impl<T: Send> Receiver<T> {
    /// Takes the value if it has been sent, without waiting.
    ///
    /// # Returns
    ///
    /// The value, or `None` if nothing has been sent yet.
    ///
    /// # Errors
    ///
    /// [`Closed`] if the sender went without sending, or the value was taken already.
    pub fn try_recv(&mut self) -> Result<Option<T>, Closed> {
        // Acquire: pairs with the sender's `Release`, making the value visible.
        match self.shared.state.load(Ordering::Acquire) {
            EMPTY => Ok(None),
            FULL => {
                // SAFETY: `FULL`: the value is initialized; this is the only receiver, and
                // marks it taken below, so it's read once.
                let value = self
                    .shared
                    .value
                    .with(|value_cell| unsafe { (*value_cell).assume_init_read() });
                // Relaxed: only this end reads the state from here on.
                self.shared.state.store(DONE, Ordering::Relaxed);
                Ok(Some(value))
            }
            _ => Err(Closed),
        }
    }

    /// Takes the value, or registers `cx` to be woken once it's sent or the sender is gone.
    ///
    /// # Arguments
    ///
    /// * `cx` - The task to wake.
    ///
    /// # Returns
    ///
    /// The value, or pending.
    ///
    /// # Errors
    ///
    /// [`Closed`], as for [`Receiver::try_recv`].
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<T, Closed>> {
        if let Some(value) = self.try_recv()? {
            return Poll::Ready(Ok(value));
        }
        self.shared.waker.register(cx.waker());
        // Again: a send between the check above and the registration found no waker.
        match self.try_recv()? {
            Some(value) => Poll::Ready(Ok(value)),
            None => Poll::Pending,
        }
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests;
