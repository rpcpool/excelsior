//! Cache-line padding, to keep values written by different cores on separate lines.

use std::ops::Deref;

/// A value alone on its pair of cache lines: x86-64 prefetches lines in adjacent pairs, so
/// 128 bytes keeps two cores' writes from sharing one.
///
/// # Examples
///
/// ```ignore
/// let head = CachePadded::new(AtomicUsize::new(0));
/// head.store(1, Ordering::Release);
/// ```
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    /// Pads `value`.
    ///
    /// # Arguments
    ///
    /// * `value` - The value.
    ///
    /// # Returns
    ///
    /// The padded value.
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;

    /// Borrows the value.
    ///
    /// # Returns
    ///
    /// The value.
    fn deref(&self) -> &T {
        &self.0
    }
}
