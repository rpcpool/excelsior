//! The lock-free primitives the client's threads share data through: no `Mutex`
//! anywhere.
//!
//! * [`ring`]: a bounded single-producer single-consumer ring, whose producer parks when
//!   it is full and is resumed by the consumer: a runtime's frames to a receiver, and a
//!   sender's updates to its runtime.
//! * [`atomic_waker`]: one task's waker, registered and woken from different threads.
//! * [`oneshot`]: one value, sent once from one thread to another.
//! * [`requests`]: what any thread asks of an IO thread about a connection, collected
//!   without allocating.
//!
//! Each has unit tests and loom models of its protocol: run the models with
//! `RUSTFLAGS="--cfg client_loom" cargo test -p excelsior-client --release --lib loom_tests`.
//! The flag isn't `loom`, as the server's is: tokio reads `--cfg loom` too, and builds
//! without its networking under it.

pub mod atomic;
pub mod atomic_waker;
pub mod cell;
pub mod handoff;
pub mod oneshot;
pub mod pad;
pub mod requests;
pub mod ring;
