//! The `UnsafeCell` the [`sync`](super) primitives use, so their loom models check it.
//!
//! A normal build wraps [`std::cell::UnsafeCell`] behind loom's closure-based API; a build
//! with `--cfg client_loom` uses loom's cell, which reports any two accesses the atomics around
//! it fail to order as a data race.

#[cfg(client_loom)]
pub use loom::cell::UnsafeCell;

/// [`std::cell::UnsafeCell`] behind loom's closure-based API.
///
/// # Examples
///
/// ```ignore
/// let cell = UnsafeCell::new(0);
/// // SAFETY: nothing else accesses the cell.
/// cell.with_mut(|value| unsafe { *value = 1 });
/// ```
#[cfg(not(client_loom))]
#[derive(Debug, Default)]
pub struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

#[cfg(not(client_loom))]
impl<T> UnsafeCell<T> {
    /// Wraps `value`.
    ///
    /// # Arguments
    ///
    /// * `value` - The initial value.
    ///
    /// # Returns
    ///
    /// The cell.
    pub const fn new(value: T) -> Self {
        Self(std::cell::UnsafeCell::new(value))
    }

    /// Lends a pointer to read the value through.
    ///
    /// # Arguments
    ///
    /// * `f` - Reads through the pointer.
    ///
    /// # Returns
    ///
    /// What `f` returns.
    pub fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.0.get())
    }

    /// Lends a pointer to write the value through.
    ///
    /// # Arguments
    ///
    /// * `f` - Writes through the pointer.
    ///
    /// # Returns
    ///
    /// What `f` returns.
    pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}
