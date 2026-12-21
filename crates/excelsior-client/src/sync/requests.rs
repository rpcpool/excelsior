//! What any thread asks of an IO thread about a connection, collected with no lock and
//! no allocation.
//!
//! Each entry slot has a word of request bits and a link. A thread [`requests`]
//! bits with one `fetch_or`; the one that turns the word from zero to non-zero pushes the
//! entry slot onto a lock-free stack, so an entry slot is never on it twice. The IO thread
//! [`drains`] the whole stack with one swap and takes each entry slot's bits, clearing them.
//! Bits asked for while it drains are either taken in this drain or queue the entry slot
//! again for the next.
//!
//! [`requests`]: Requests::request
//! [`drains`]: Requests::drain

use super::atomic::{AtomicU32, Ordering};

/// The end of the stack.
const NIL: u32 = u32::MAX;

/// One entry slot's requests.
#[derive(Debug)]
struct Entry {
    /// The bits asked for and not drained yet.
    request_bits: AtomicU32,
    /// The entry slot below this one on the stack, while it's on it.
    next: AtomicU32,
}

/// The requests of up to `entry_count` connections.
///
/// # Examples
///
/// ```ignore
/// const FLUSH: u32 = 1;
/// let requests = Requests::new(1024);
/// // Any thread:
/// if requests.request(entry_slot, FLUSH) {
///     waker.wake()?; // the entry slot was queued: wake the IO thread
/// }
/// // The IO thread, once woken:
/// requests.drain(|entry_slot, request_bits| handle(entry_slot, request_bits));
/// ```
#[derive(Debug)]
pub struct Requests {
    /// The top of the stack of entry slots with requests, or `NIL`.
    head: AtomicU32,
    /// Each entry slot's bits and link.
    entries: Box<[Entry]>,
}

/// Returns whether `entry_count` entry slots all have an id that isn't `NIL`.
///
/// # Arguments
///
/// * `entry_count` - How many entry slots; their ids are `0..entry_count`.
///
/// # Returns
///
/// `true` if every id fits a `u32` and none is `NIL`: up to `NIL` entry slots, whose
/// largest id is `NIL - 1`.
fn fits(entry_count: usize) -> bool {
    entry_count <= NIL as usize
}

impl Requests {
    /// Makes the requests of `entry_count` entry slots, none asked for.
    ///
    /// # Arguments
    ///
    /// * `entry_count` - How many entry slots; their ids are `0..entry_count`.
    ///
    /// # Returns
    ///
    /// The requests.
    ///
    /// # Panics
    ///
    /// If `entry_count` doesn't fit an entry slot id, which leaves room for `NIL`.
    pub fn new(entry_count: usize) -> Self {
        assert!(fits(entry_count), "too many entry slots for a u32 id");
        Self {
            head: AtomicU32::new(NIL),
            entries: (0..entry_count)
                .map(|_| Entry {
                    request_bits: AtomicU32::new(0),
                    next: AtomicU32::new(NIL),
                })
                .collect(),
        }
    }

    /// Asks for `request_bits` on an entry slot.
    ///
    /// # Arguments
    ///
    /// * `entry_slot` - The entry slot's id.
    /// * `request_bits` - The requests, non-zero.
    ///
    /// # Returns
    ///
    /// `true` if this call queued the entry slot: the caller wakes the IO thread. `false` if it
    /// was queued already, and the drain to come takes these bits too.
    ///
    /// # Panics
    ///
    /// If `entry_slot` is out of range, or `request_bits` is zero.
    pub fn request(&self, entry_slot: u32, request_bits: u32) -> bool {
        assert_ne!(request_bits, 0, "a request needs a bit");
        let entry = &self.entries[entry_slot as usize];
        // AcqRel: releases what the caller wrote before asking (what's queued, say) to the
        // drain that swaps the bits; acquires the drain's swap that emptied the word.
        if entry.request_bits.fetch_or(request_bits, Ordering::AcqRel) != 0 {
            return false;
        }
        let mut head = self.head.load(Ordering::Relaxed);
        loop {
            // Relaxed: published by the `Release` on `head` below.
            entry.next.store(head, Ordering::Relaxed);
            // Release: the drain that takes the stack sees `next` and the bits.
            match self.head.compare_exchange_weak(
                head,
                entry_slot,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => head = actual,
            }
        }
    }

    /// Takes every entry slot with requests, and its bits: on the one thread that serves them.
    ///
    /// # Arguments
    ///
    /// * `serve` - Called once per entry slot with requests, with its id and its bits.
    ///
    /// # Returns
    ///
    /// How many entry slots were served.
    pub fn drain(&self, mut serve: impl FnMut(u32, u32)) -> usize {
        // Acquire: pairs with the pushes' `Release`, making their links and bits visible.
        let mut entry_slot = self.head.swap(NIL, Ordering::Acquire);
        let mut served = 0;
        while entry_slot != NIL {
            let entry = &self.entries[entry_slot as usize];
            // Read the link first: once the bits are cleared, a request may push the entry slot
            // again, overwriting it.
            let next = entry.next.load(Ordering::Relaxed);
            // AcqRel: acquires what the requesters released with their bits; releases the
            // cleared word to the next requester's `fetch_or`.
            let request_bits = entry.request_bits.swap(0, Ordering::AcqRel);
            serve(entry_slot, request_bits);
            served += 1;
            entry_slot = next;
        }
        served
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests;
