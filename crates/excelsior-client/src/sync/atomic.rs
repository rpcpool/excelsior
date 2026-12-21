//! The atomics the [`sync`](super) primitives use, so their loom models check them.
//!
//! A normal build re-exports [`std::sync::atomic`]; a build with `--cfg client_loom` re-exports
//! loom's instrumented atomics, so a model explores every interleaving and every
//! memory-ordering outcome.

#[cfg(client_loom)]
pub use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering, fence};
#[cfg(not(client_loom))]
pub use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering, fence};
