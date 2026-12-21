//! A bounded, lock-free single-producer single-consumer ring whose producer parks when it
//! is full, and is resumed by the consumer.
//!
//! The ends are [`Producer`] and [`Consumer`]: `Send`, not `Clone`, not `Sync`, and every
//! operation takes `&mut self`, so the single-producer single-consumer contract is the
//! type system's.
//!
//! **Backpressure.** A producer that finds the ring full [`parks`](Producer::park). The
//! consumer's next [`pop`](Consumer::pop) that frees room then reports it, once, in
//! [`Popped::resume`]: the caller tells the producer's owner to push again. The handshake
//! is a store then a load on each side, with a `SeqCst` fence between them. The consumer
//! pays for its fence only when it finds the ring empty: with the ring not empty, a later
//! pop is certain to come, and its load sees the park.

use std::mem::MaybeUninit;

#[cfg(client_loom)]
use loom::sync::Arc;
#[cfg(not(client_loom))]
use std::sync::Arc;

use super::{
    atomic::{AtomicBool, AtomicUsize, Ordering, fence},
    cell::UnsafeCell,
    pad::CachePadded,
};

/// Storage shared by a ring's two ends.
///
/// # Examples
///
/// ```ignore
/// // Made by `channel`, behind both ends' `Arc`:
/// let (mut producer, mut consumer) = ring::channel(1024);
/// producer.push(frame)?; // writes a cell, then publishes `head`
/// ```
struct Shared<T> {
    /// The cells; a value is in `cells[i & mask]` for `tail <= i < head`.
    cells: Box<[UnsafeCell<MaybeUninit<T>>]>,
    /// The capacity, a power of two, less one.
    mask: usize,
    /// Values ever pushed. Written only by the producer.
    head: CachePadded<AtomicUsize>,
    /// Values ever popped. Written only by the consumer.
    tail: CachePadded<AtomicUsize>,
    /// The producer found the ring full and waits to be resumed.
    parked: CachePadded<AtomicBool>,
}

// SAFETY: a cell is written only by the producer while outside the consumer's range
// `tail..head`, and read only by the consumer while inside it; the `Release` stores and
// `Acquire` loads of `head` and `tail` hand each cell between the two threads. `T: Send`
// because values move from the producer's thread to the consumer's.
unsafe impl<T: Send> Sync for Shared<T> {}

// SAFETY: as for `Sync`; the storage itself moves only inside an `Arc`.
unsafe impl<T: Send> Send for Shared<T> {}

impl<T> Drop for Shared<T> {
    /// Drops every value pushed and never popped.
    fn drop(&mut self) {
        // Relaxed: `&mut self` means both ends are gone, and the last `Arc` drop's
        // `Acquire` made every push and pop visible here.
        let head = self.head.load(Ordering::Relaxed);
        let mut tail = self.tail.load(Ordering::Relaxed);
        while tail != head {
            // SAFETY: `tail..head` holds the values pushed and never popped, each
            // initialized, and dropped here exactly once.
            self.cells[tail & self.mask].with_mut(|cell| unsafe { (*cell).assume_init_drop() });
            tail = tail.wrapping_add(1);
        }
    }
}

/// Makes a ring.
///
/// # Arguments
///
/// * `capacity` - The values it holds at most, rounded up to a power of two.
///
/// # Returns
///
/// Its two ends.
///
/// # Panics
///
/// If `capacity` is zero, or rounding it up overflows.
pub fn channel<T: Send>(capacity: usize) -> (Producer<T>, Consumer<T>) {
    assert!(capacity > 0, "ring capacity must be non-zero");
    let capacity = capacity
        .checked_next_power_of_two()
        .expect("ring capacity overflows usize");
    let shared = Arc::new(Shared {
        cells: (0..capacity)
            .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
            .collect(),
        mask: capacity - 1,
        head: CachePadded::new(AtomicUsize::new(0)),
        tail: CachePadded::new(AtomicUsize::new(0)),
        parked: CachePadded::new(AtomicBool::new(false)),
    });
    let producer = Producer {
        shared: Arc::clone(&shared),
        head: 0,
        cached_tail: 0,
    };
    let consumer = Consumer {
        shared,
        tail: 0,
        cached_head: 0,
    };
    (producer, consumer)
}

/// A ring's producing end.
///
/// # Examples
///
/// ```ignore
/// let (mut producer, mut consumer) = ring::channel(1024);
/// if let Err(frame) = producer.push(frame) {
///     if producer.park() {
///         keep(frame); // and push it again once the consumer resumes this end
///     } else {
///         producer.push(frame).ok(); // room appeared while parking
///     }
/// }
/// ```
pub struct Producer<T> {
    /// The storage.
    shared: Arc<Shared<T>>,
    /// Values pushed, as this end counts them.
    head: usize,
    /// The consumer's `tail` when last read: room is at least `capacity - (head - it)`.
    cached_tail: usize,
}

impl<T: Send> Producer<T> {
    /// Pushes a value, unless the ring is full.
    ///
    /// # Arguments
    ///
    /// * `value` - The value.
    ///
    /// # Returns
    ///
    /// `Ok(())` once the consumer can pop it.
    ///
    /// # Errors
    ///
    /// Gives `value` back if the ring is full.
    pub fn push(&mut self, value: T) -> Result<(), T> {
        if !self.has_room() {
            return Err(value);
        }
        let cell = &self.shared.cells[self.head & self.shared.mask];
        // SAFETY: there's room, so this cell is outside the consumer's range, and nothing
        // else touches it until `head` is published below.
        cell.with_mut(|cell| unsafe { (*cell).write(value) });
        self.head = self.head.wrapping_add(1);
        // Release: publishes the write above before the consumer sees the new head.
        self.shared.head.store(self.head, Ordering::Release);
        Ok(())
    }

    /// Returns whether a push would succeed.
    ///
    /// # Returns
    ///
    /// `true` if the ring has room for one more value.
    pub fn has_room(&mut self) -> bool {
        let capacity = self.shared.mask + 1;
        if self.head.wrapping_sub(self.cached_tail) < capacity {
            return true;
        }
        // Acquire: pairs with the consumer's `Release` store of `tail`, so the cells it
        // freed are read before this end writes them.
        self.cached_tail = self.shared.tail.load(Ordering::Acquire);
        self.head.wrapping_sub(self.cached_tail) < capacity
    }

    /// Parks this end after a push found the ring full: the consumer's next pop that
    /// frees room reports it in [`Popped::resume`].
    ///
    /// # Returns
    ///
    /// `true` if parked: push again only once resumed. `false` if room appeared while
    /// parking: push again now; nothing will resume this end.
    pub fn park(&mut self) -> bool {
        // SeqCst, then the fence and the load below: either the consumer's fenced load of
        // `parked` sees this store, or this load of `tail` sees the consumer's pop.
        self.shared.parked.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if self.has_room_fresh() {
            // Unpark, unless the consumer did already: then its resume is spurious, and the
            // caller pushes anyway.
            self.shared.parked.store(false, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Returns whether the ring has room, reading the consumer's `tail` afresh.
    ///
    /// # Returns
    ///
    /// `true` if a push would succeed.
    fn has_room_fresh(&mut self) -> bool {
        // SeqCst: the load of `park`'s handshake.
        self.cached_tail = self.shared.tail.load(Ordering::SeqCst);
        self.head.wrapping_sub(self.cached_tail) <= self.shared.mask
    }
}

/// What [`Consumer::pop`] found.
///
/// # Examples
///
/// ```ignore
/// let popped = consumer.pop();
/// if popped.resume {
///     ask_the_runtime_to_read_again();
/// }
/// if let Some(frame) = popped.value {
///     handle(frame);
/// }
/// ```
#[derive(Debug)]
#[must_use = "a resume must reach the producer, or it stays parked"]
pub struct Popped<T> {
    /// The value, or `None` if the ring was empty.
    pub value: Option<T>,
    /// The producer was parked, and this pop resumed it: tell its owner to push again.
    pub resume: bool,
}

/// A ring's consuming end.
///
/// # Examples
///
/// ```ignore
/// let (mut producer, mut consumer) = ring::channel(1024);
/// loop {
///     let popped = consumer.pop();
///     if popped.resume {
///         wake_the_producer();
///     }
///     let Some(value) = popped.value else { break };
///     handle(value);
/// }
/// ```
pub struct Consumer<T> {
    /// The storage.
    shared: Arc<Shared<T>>,
    /// Values popped, as this end counts them.
    tail: usize,
    /// The producer's `head` when last read: values are at least `it - tail`.
    cached_head: usize,
}

impl<T: Send> Consumer<T> {
    /// Pops the oldest value, and resumes the producer if it parked.
    ///
    /// # Returns
    ///
    /// The value, if any, and whether the producer is to be told to push again.
    pub fn pop(&mut self) -> Popped<T> {
        if self.tail == self.cached_head {
            // Acquire: pairs with the producer's `Release` store of `head`, making the
            // cells it wrote visible here.
            self.cached_head = self.shared.head.load(Ordering::Acquire);
            if self.tail == self.cached_head {
                // Empty: the last pop's resume check could have run before the producer
                // parked. Fenced, this one can't miss it.
                fence(Ordering::SeqCst);
                return Popped {
                    value: None,
                    resume: self.take_park(),
                };
            }
        }
        let cell = &self.shared.cells[self.tail & self.shared.mask];
        // SAFETY: `tail != head`: the producer wrote and published this cell, and won't
        // touch it until `tail` moves past it below.
        let value = cell.with(|cell| unsafe { (*cell).assume_init_read() });
        self.tail = self.tail.wrapping_add(1);
        // SeqCst: the cell is read before the producer sees it as free (Release), and this
        // store is the consumer's side of the park handshake.
        self.shared.tail.store(self.tail, Ordering::SeqCst);
        Popped {
            value: Some(value),
            resume: self.take_park(),
        }
    }

    /// Clears the producer's park, if it parked.
    ///
    /// # Returns
    ///
    /// `true` if it had parked: this end resumed it.
    fn take_park(&self) -> bool {
        // Relaxed load first: the producer parks rarely, and a swap on every pop would
        // write the line it reads.
        self.shared.parked.load(Ordering::Relaxed)
            && self.shared.parked.swap(false, Ordering::AcqRel)
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests;
