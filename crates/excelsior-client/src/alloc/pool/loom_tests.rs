//! Loom models of the pool's protocol: a buffer freed on one thread and claimed again on
//! another, references dropped on two threads at once, and two claimers. A `loom` cell
//! per buffer stands for its bytes, so a reuse the atomics don't order is reported as a
//! data race.

use loom::{cell::UnsafeCell, sync::Arc as LoomArc, thread};

use super::*;

/// One loom cell per buffer of a one-class pool: written by whoever claimed the buffer,
/// read by whoever holds it.
struct Bytes(Vec<UnsafeCell<u64>>);

// SAFETY: the cells are accessed only as the pool's protocol allows; loom checks it.
unsafe impl Sync for Bytes {}

impl Bytes {
    /// A cell per buffer.
    ///
    /// # Arguments
    ///
    /// * `buffer_count` - The buffers.
    ///
    /// # Returns
    ///
    /// The cells.
    fn new(buffer_count: usize) -> LoomArc<Self> {
        LoomArc::new(Self(
            (0..buffer_count).map(|_| UnsafeCell::new(0)).collect(),
        ))
    }

    /// Writes a buffer, as the IO thread fills it.
    ///
    /// # Arguments
    ///
    /// * `buffer_index` - The buffer.
    /// * `value` - What it holds.
    fn fill(&self, buffer_index: usize, value: u64) {
        // SAFETY: loom checks that no other access races this one.
        self.0[buffer_index].with_mut(|cell| unsafe { *cell = value });
    }

    /// Reads a buffer, as a receiver does.
    ///
    /// # Arguments
    ///
    /// * `buffer_index` - The buffer.
    ///
    /// # Returns
    ///
    /// What it holds.
    fn read(&self, buffer_index: usize) -> u64 {
        // SAFETY: loom checks that no other access races this one.
        self.0[buffer_index].with(|cell| unsafe { *cell })
    }
}

/// A one-class pool of `buffer_count` buffers of 8 bytes.
///
/// # Arguments
///
/// * `buffer_count` - The buffers.
///
/// # Returns
///
/// The pool.
fn pool(buffer_count: usize) -> PoolAllocator {
    PoolAllocator::new(PoolConfig::new([SizeClass::new(
        ByteSize::b(8),
        buffer_count,
    )]))
    .expect("a pool")
}

/// A pool buffer's index, or `None` on the heap.
///
/// # Arguments
///
/// * `pool` - The pool.
/// * `ptr` - The buffer.
///
/// # Returns
///
/// Its index in the class.
fn index_of(pool: &PoolAllocator, ptr: &BufPtr) -> Option<usize> {
    pool.shared
        .locate(NonNull::from(ptr.as_ref()).cast())
        .map(|(_, buffer_index)| buffer_index)
}

/// A buffer read and freed on another thread is claimed again only after the read: the
/// next fill never races it.
#[test]
fn a_freed_buffer_is_reused_after_its_last_read() {
    loom::model(|| {
        let mut pool = pool(1);
        let bytes = Bytes::new(1);
        let ptr = pool.alloc(8).expect("a buffer");
        let buffer_index = index_of(&pool, &ptr).expect("in the pool");
        bytes.fill(buffer_index, 1);
        let buf = PoolAllocator::into_buf(ptr, 0..8);
        let reader = {
            let bytes = LoomArc::clone(&bytes);
            thread::spawn(move || {
                assert_eq!(bytes.read(buffer_index), 1);
                drop(buf);
            })
        };
        let again = pool.alloc(8).expect("a buffer");
        if let Some(reused) = index_of(&pool, &again) {
            // Claimed again: the reader's read is over.
            bytes.fill(reused, 2);
        }
        reader.join().expect("the reader");
    });
}

/// Two references dropped on two threads free the buffer exactly once, after both reads.
#[test]
fn two_references_free_the_buffer_once() {
    loom::model(|| {
        let mut pool = pool(1);
        let bytes = Bytes::new(1);
        let ptr = pool.alloc(8).expect("a buffer");
        let buffer_index = index_of(&pool, &ptr).expect("in the pool");
        bytes.fill(buffer_index, 1);
        let buf = PoolAllocator::into_buf(ptr, 0..8);
        let part = buf.subslice(0..4);
        let threads: Vec<_> = [buf, part]
            .into_iter()
            .map(|held| {
                let bytes = LoomArc::clone(&bytes);
                thread::spawn(move || {
                    assert_eq!(bytes.read(buffer_index), 1);
                    drop(held);
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("a holder");
        }
        // Freed once: one claim succeeds, the next falls back to the heap.
        let first = pool.alloc(8).expect("a buffer");
        assert_eq!(index_of(&pool, &first), Some(buffer_index));
        let second = pool.alloc(8).expect("a buffer");
        assert_eq!(index_of(&pool, &second), None);
    });
}

/// Two handles claiming on two threads never get one buffer.
#[test]
fn two_claimers_never_share_a_buffer() {
    loom::model(|| {
        let pool = pool(2);
        let claim = |mut handle: PoolAllocator| {
            thread::spawn(move || {
                let ptr = handle.alloc(8).expect("a buffer");
                // The buffer goes back with its index: dropped here, the other claimer
                // could take it again, rightly.
                (index_of(&handle, &ptr), ptr)
            })
        };
        let a = claim(pool.clone());
        let b = claim(pool.clone());
        let (a, _a_held) = a.join().expect("a claimer");
        let (b, _b_held) = b.join().expect("a claimer");
        assert!(a.is_some() && b.is_some(), "two buffers for two claims");
        assert_ne!(a, b);
    });
}

/// With two holders on two threads, a claim racing their drops reuses the buffer only
/// after both reads: the last drop's fence orders the other holder's read before the free.
#[test]
fn a_claim_racing_two_holders_follows_both_reads() {
    loom::model(|| {
        let mut pool = pool(1);
        let bytes = Bytes::new(1);
        let ptr = pool.alloc(8).expect("a buffer");
        let buffer_index = index_of(&pool, &ptr).expect("in the pool");
        bytes.fill(buffer_index, 1);
        let buf = PoolAllocator::into_buf(ptr, 0..8);
        let part = buf.subslice(0..4);
        let holders: Vec<_> = [buf, part]
            .into_iter()
            .map(|held| {
                let bytes = LoomArc::clone(&bytes);
                thread::spawn(move || {
                    assert_eq!(bytes.read(buffer_index), 1);
                    drop(held);
                })
            })
            .collect();
        // Not joined first: the claim races the drops.
        let again = pool.alloc(8).expect("a buffer");
        if let Some(reused) = index_of(&pool, &again) {
            bytes.fill(reused, 2);
        }
        for holder in holders {
            holder.join().expect("a holder");
        }
    });
}
