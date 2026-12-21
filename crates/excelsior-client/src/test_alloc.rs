//! The library tests' global allocator: it counts the allocations of each thread that
//! asks, so tests running in parallel don't count each other's.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

/// Counts the allocations of threads that opted in, and forwards every call to
/// [`System`].
struct Counting;

thread_local! {
    /// This thread's allocations since it started counting; [`None`] while it doesn't.
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Counts one allocation on this thread, if it is counting.
fn count() {
    // `try_with`: the allocator may run while the thread's locals are torn down.
    let _ = COUNT.try_with(|count| {
        if let Some(n) = count.get() {
            count.set(Some(n + 1));
        }
    });
}

// SAFETY: every method forwards to `System` with the same arguments; counting touches
// only a const-initialized thread-local without a destructor, which never allocates.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: the caller's contract, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

// The library's unit tests have no other global allocator.
#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Runs `f`, and returns what it returned and how many allocations it made on this
/// thread.
///
/// # Arguments
///
/// * `f` - What to measure.
///
/// # Returns
///
/// `f`'s result, and its allocations.
pub(crate) fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    COUNT.with(|count| count.set(Some(0)));
    let result = f();
    (result, COUNT.with(|count| count.replace(None)).unwrap())
}
