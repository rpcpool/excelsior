//! A [`MioRuntime`](super::MioRuntime)'s IO thread: it owns every connection of its
//! client, reads and frames what arrives, writes what the senders queue, and hands each
//! receiver its frames through a ring.
//!
//! Nothing here takes a lock. A handle (a [`Connection`](crate::Connection), a
//! [`Sender`](crate::Sender), a [`Receiver`](crate::Receiver)) reaches the thread only
//! through:
//!
//! * the [`Requests`] list: a word of request bits per connection slot;
//! * its connection's rings: the sender's commands in, the receiver's frames out;
//! * one-shots: the connect's answer, the join's, and the session's end.
//!
//! **The thread may stop before its handles do:** its poll fails, or it panics. Whatever
//! way it leaves, it answers everyone waiting on it ([`IoThread`]'s `Drop`): every connect
//! and `Join` handed to it, and every session, whose receiver gets its end. A handle that
//! hands something over afterwards learns it at once ([`ThreadStop::hand_over`]) and
//! answers itself, so nothing waits for a thread that is gone.
//!
//! A connection's slot is freed once its socket is closed and every handle on it is gone:
//! each handle drops its share, then asks for a release, and the thread frees the
//! connection slot when its own share is the last. A connection slot is never reused while
//! a handle could still ask something of it.

use std::{
    collections::VecDeque,
    io::{self, Write},
    mem::{self, ManuallyDrop},
    ops::Range,
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    task::Poll,
    thread,
    time::{Duration, Instant},
};

use excelsior_proto::{
    ClientMessage, ClientMessageEncoder, FilterChangeRequest, RequestId, Subscription,
    delta::DeltaEntries, entries::Entries, key_table::KeyTable,
};
use excelsior_wire::{
    AccountDelta, AccountEntry, DeltaRelease, DeltaTail, EntryBody, KeyTableFrame,
};
use mio::{Events, Interest, Poll as MioPoll, Token, Waker as MioWaker};

use super::{Connector, TransportIO};
use crate::rt::OwnedTarget;
use crate::{
    alloc::{
        AllocError, BufPtr, PayloadAllocator,
        delta::{DeltaPool, SessionBlocks},
        key_tables::{KeyTableMemory, SessionKeys},
    },
    connection::Joined,
    error::{ConnectError, ProtocolError},
    metrics::RuntimeCounters,
    session::{
        End, append_frame,
        decode::{Envelope, envelope},
        frame::{Frame, FramePayload, FrameReader},
    },
    sync::{
        atomic_waker::AtomicWaker,
        handoff::{Handed, Handoff, ThreadStop},
        oneshot,
        requests::Requests,
        ring,
    },
};
use zeroize::{Zeroize, Zeroizing};

/// The most connections one client holds at once, unless its runtime is built with
/// another limit ([`MioRuntimeBuilder::max_connections`](super::MioRuntimeBuilder::max_connections)).
pub const DEFAULT_MAX_CONNECTIONS: usize = 8;

/// How long a connect may take by default, from the TCP connect to the opening written
/// (the TLS handshake included): see
/// [`MioRuntimeBuilder::connect_timeout`](super::MioRuntimeBuilder::connect_timeout).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the server may take by default to answer a `Join`: see
/// [`MioRuntimeBuilder::join_timeout`](super::MioRuntimeBuilder::join_timeout).
pub const DEFAULT_JOIN_TIMEOUT: Duration = Duration::from_secs(10);

/// How long each step of opening a session may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Deadlines {
    /// From the TCP connect to the opening written, the TLS handshake included.
    pub(crate) connect: Duration,
    /// From the `Join` taken to `Joined`.
    pub(crate) join: Duration,
}

/// The largest limit a runtime takes: connection slots are `u32`s, and the request list
/// has one more entry, the thread's own.
pub const MAX_CONNECTIONS_LIMIT: usize = u32::MAX as usize - 1;

/// The most filter changes a sender queues before the IO thread takes them.
pub const UPDATE_QUEUE: usize = 16;

/// The most frames one connection's read takes before the thread turns to the rest: a
/// stream of tiny events, read as fast as they came, once kept the thread in one read,
/// its own session's changes and every other connection waiting (found by the stress
/// harness).
const READ_BUDGET: usize = 1024;

/// The largest outgoing buffer a connection keeps once drained: a few changes' worth.
const MAX_KEPT_OUT: usize = 256 << 10;

/// What every connection of a client writes first: the preamble and the hello frame,
/// which carries the auth token. Wiped when the client and its last connect drop it.
pub(crate) type Opening = Zeroizing<Vec<u8>>;

/// What a handle asks of the IO thread. The request list merges a connection slot's requests into
/// one word, a bit each ([`Request::to_bitflag`]), until the thread serves them.
///
/// # Examples
///
/// ```ignore
/// driver.ask(connection_slot, Request::Connect);
/// // The IO thread, serving the connection slot's merged requests:
/// if request_bits & Request::Connect.to_bitflag() != 0 {
///     connect(connection_slot);
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    /// A connection slot's connect waits in the connection slot's cell.
    Connect,
    /// A connection slot's sender's ring holds commands.
    Outbound,
    /// A connection slot's sender is gone: end the sending side once everything is written.
    Finish,
    /// Close a connection slot's connection: its receiver is gone, or ended the session.
    Close,
    /// A connection slot's receiver freed room in its full ring.
    Resume,
    /// A handle dropped its share of a connection slot.
    Release,
    /// The thread's own: every handle is gone.
    Stop,
}

impl Request {
    /// Returns the request's bit in a connection slot's word of requests.
    ///
    /// # Returns
    ///
    /// One bit, distinct for each request.
    const fn to_bitflag(self) -> u32 {
        // The variant's position in the enum is its bit: `Connect` is bit 0, `Stop` bit 6.
        1 << self as u32
    }
}

/// The token of the thread's waker. A connection's token is its connection slot, below
/// the runtime's limit, so no socket ever has this one.
const WAKER: Token = Token(usize::MAX);

/// What the IO thread and every handle on it share.
///
/// # Examples
///
/// ```ignore
/// // A connecting thread:
/// let connection_slot = driver.claim().ok_or(TooManyConnections)?;
/// driver.ask(connection_slot, Request::Connect);
/// // The IO thread, once the connection slot's connection is gone:
/// driver.free(connection_slot);
/// ```
pub struct Driver {
    /// The most connections at once: the connection slots are `0..max_connections`.
    max_connections: usize,
    /// The runtime's index among the process's, for its metrics.
    runtime_idx: usize,
    /// What the runtime counts, for its metrics.
    counters: RuntimeCounters,
    /// Wakes the thread from its poll.
    waker: MioWaker,
    /// What the handles ask of the thread.
    requests: Requests,
    /// One bit per connection slot, set from a connect's claim until the thread frees the
    /// connection slot.
    claimed: Box<[AtomicU64]>,
    /// Each connection slot's connect, handed from the connecting thread to the IO thread:
    /// put by the thread that claimed the connection slot, taken by the IO thread when it
    /// serves the connection slot's [`Request::Connect`], or at its last look.
    cells: Box<[Handoff<Connect>]>,
    /// Whether the IO thread has stopped, for the handles that hand it a connect or a
    /// `Join`.
    stop: ThreadStop,
}

impl Driver {
    /// Makes the shared state of an IO thread holding at most `max_connections`
    /// connections, its waker registered with `registry`.
    ///
    /// # Arguments
    ///
    /// * `registry` - The thread's poll's registry.
    /// * `max_connections` - The most connections at once.
    ///
    /// # Returns
    ///
    /// The [`Driver`], every connection slot free.
    ///
    /// # Errors
    ///
    /// The error creating the waker, or [`io::ErrorKind::InvalidInput`] for a limit of
    /// zero or past [`MAX_CONNECTIONS_LIMIT`].
    fn new(registry: &mio::Registry, max_connections: usize) -> io::Result<Self> {
        if max_connections == 0 || max_connections > MAX_CONNECTIONS_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a runtime holds 1 to {MAX_CONNECTIONS_LIMIT} connections, not {max_connections}"
                ),
            ));
        }
        let claimed = (0..max_connections.div_ceil(64))
            .map(|word_index| {
                // The last word's bits past the last connection slot are set, so never
                // claimed: a limit of 8 leaves bits 8 to 63 of the only word set.
                let slots_in_word = (max_connections - word_index * 64).min(64);
                let past_the_end = if slots_in_word == 64 {
                    0
                } else {
                    u64::MAX << slots_in_word
                };
                AtomicU64::new(past_the_end)
            })
            .collect();
        // The runtimes' indexes, in the order they start, for their metrics.
        static NEXT_RUNTIME_IDX: AtomicUsize = AtomicUsize::new(0);
        Ok(Self {
            max_connections,
            // Relaxed: a unique number, ordered with nothing else.
            runtime_idx: NEXT_RUNTIME_IDX.fetch_add(1, Ordering::Relaxed),
            counters: RuntimeCounters::default(),
            waker: MioWaker::new(registry, WAKER)?,
            // One entry per connection slot, plus the thread's own (`driver_slot`) for
            // its `Stop`.
            requests: Requests::new(max_connections + 1),
            claimed,
            cells: (0..max_connections).map(|_| Handoff::default()).collect(),
            stop: ThreadStop::default(),
        })
    }

    /// Returns what the runtime counts.
    ///
    /// # Returns
    ///
    /// The counters.
    pub(crate) fn counters(&self) -> &RuntimeCounters {
        &self.counters
    }

    /// Returns the runtime's index among the process's.
    ///
    /// # Returns
    ///
    /// The index, from 0, in the order the runtimes started.
    pub(crate) fn runtime_idx(&self) -> usize {
        self.runtime_idx
    }

    /// Returns the most connections the runtime holds at once.
    ///
    /// # Returns
    ///
    /// The limit.
    pub(crate) fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns how many connection slots are claimed: connections open, or closed with a
    /// handle still on them.
    ///
    /// # Returns
    ///
    /// The count, as recent as each word's load.
    pub(crate) fn connection_count(&self) -> usize {
        let claimed_bits: usize = self
            .claimed
            .iter()
            // Relaxed: a level for metrics, ordered with nothing else.
            .map(|word| word.load(Ordering::Relaxed).count_ones() as usize)
            .sum();
        // The last word's bits past the last connection slot are set for good (see `new`).
        claimed_bits - (self.claimed.len() * 64 - self.max_connections)
    }

    /// Returns the request list's entry for the thread itself: the one just past the last
    /// connection slot.
    ///
    /// # Returns
    ///
    /// `max_connections`, as a request list entry.
    fn driver_slot(&self) -> u32 {
        // `new` caps the limit at `MAX_CONNECTIONS_LIMIT`, under `u32::MAX`.
        self.max_connections as u32
    }

    /// Claims a free connection slot for a new connection.
    ///
    /// # Returns
    ///
    /// The connection slot, or `None` if every one is taken.
    fn claim(&self) -> Option<u32> {
        // Each word holds 64 connection slots' bits: word `w`, bit `b` is connection slot
        // `w * 64 + b`. A set bit is a claimed connection slot.
        for (word_index, word) in self.claimed.iter().enumerate() {
            // Relaxed: a stale view only makes the CAS below fail and retry.
            let mut claimed_bits = word.load(Ordering::Relaxed);
            // All 64 bits set: every connection slot of this word is taken, try the next.
            while claimed_bits != u64::MAX {
                // The lowest clear bit: the first free connection slot of this word.
                let bit = (!claimed_bits).trailing_zeros();
                // Acquire: pairs with `free`'s Release, so the connection slot's last use is over.
                match word.compare_exchange_weak(
                    claimed_bits,
                    claimed_bits | 1 << bit,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return Some(word_index as u32 * 64 + bit),
                    Err(actual) => claimed_bits = actual,
                }
            }
        }
        None
    }

    /// Frees a connection slot: the IO thread, once the connection slot's connection is gone.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn free(&self, connection_slot: u32) {
        // Clears the connection slot's bit: bit `connection_slot % 64` of word
        // `connection_slot / 64`, as `claim` numbers them.
        // Release: everything done with the connection slot happens before its next claim.
        self.claimed[connection_slot as usize / 64]
            .fetch_and(!(1 << (connection_slot % 64)), Ordering::Release);
    }

    /// Asks the thread for something about a connection slot, and wakes it if needed.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot, or the thread's own entry
    ///   ([`Driver::driver_slot`]).
    /// * `request` - What's asked.
    fn ask(&self, connection_slot: u32, request: Request) {
        // `request` returns true only when the connection slot had no request waiting: one
        // already waiting means the thread was already woken for it, and will see this bit
        // in the same drain.
        if self.requests.request(connection_slot, request.to_bitflag()) {
            // A failed wake leaves the request for the next one; nothing better to do.
            let _ = self.waker.wake();
        }
    }
}

/// A handle on the IO thread: the last one dropped stops it. The client holds one, and
/// so does every connection handle, so the thread outlives them all.
///
/// # Examples
///
/// ```ignore
/// let handle = start(TcpConnector::new(), None, ProstEncoder)?;   // Arc<DriverHandle>
/// let (conn, outbound) = connect(&handle, target, opening).await?;
/// drop(handle); // the thread runs on while `conn` holds a share of it
/// ```
pub struct DriverHandle {
    /// The shared state.
    driver: Arc<Driver>,
}

impl DriverHandle {
    /// Returns the runtime's shared state, for its metrics.
    ///
    /// # Returns
    ///
    /// The shared state.
    pub(crate) fn driver(&self) -> &Arc<Driver> {
        &self.driver
    }
}

impl Drop for DriverHandle {
    /// Stops the thread: nothing uses it any more.
    fn drop(&mut self) {
        self.driver.ask(self.driver.driver_slot(), Request::Stop);
    }
}

impl std::fmt::Debug for DriverHandle {
    /// Prints nothing of the thread's state.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriverHandle").finish_non_exhaustive()
    }
}

/// What a connection's handles and the IO thread share.
///
/// # Examples
///
/// ```ignore
/// // The receiver, before it checks its ring again:
/// conn.shared().receiver.register(cx.waker());
/// // The sender, before it queues a change:
/// if conn.shared().is_closed() { return Err(UpdateError::Closed) }
/// ```
#[derive(Debug, Default)]
pub struct ConnShared {
    /// The receiving task, woken when frames or the end arrive.
    pub receiver: AtomicWaker,
    /// The session has ended, or its receiver is gone: the sender refuses changes.
    closed: AtomicBool,
}

impl ConnShared {
    /// Marks the session ended.
    pub fn close(&self) {
        // Release: pairs with `is_closed`'s Acquire; a flag, ordering nothing else.
        self.closed.store(true, Ordering::Release);
    }

    /// Returns whether the session has ended.
    ///
    /// # Returns
    ///
    /// `true` once it has.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// A handle's share of a connection's slot. Dropped, it gives the share back and asks
/// the IO thread to release the connection slot, which it frees once its own share is the last.
///
/// # Examples
///
/// ```ignore
/// let sender_side = conn.clone();
/// sender_side.ask_outbound(); // the sender queued a change
/// drop(conn);                 // the connection slot stays: `sender_side` holds a share
/// ```
pub struct ConnRef {
    /// The IO thread, kept running.
    driver: Arc<DriverHandle>,
    /// The connection's slot.
    connection_slot: u32,
    /// The share; dropped before the release is asked for, so the thread sees it gone.
    shared: ManuallyDrop<Arc<ConnShared>>,
}

impl ConnRef {
    /// Returns what the connection's handles and the IO thread share.
    ///
    /// # Returns
    ///
    /// The shared state.
    pub fn shared(&self) -> &ConnShared {
        &self.shared
    }

    /// Returns what the connection's runtime counts.
    ///
    /// # Returns
    ///
    /// The counters.
    pub(crate) fn counters(&self) -> &RuntimeCounters {
        self.driver.driver.counters()
    }

    /// Tells the IO thread the sender's ring holds commands.
    pub fn ask_outbound(&self) {
        self.ask(Request::Outbound);
    }

    /// Tells the IO thread the sender is gone: shut the sending side down once written.
    pub fn ask_finish(&self) {
        self.ask(Request::Finish);
    }

    /// Asks the IO thread to close the connection.
    pub fn ask_close(&self) {
        self.ask(Request::Close);
    }

    /// Tells the IO thread the receiver freed room in its full ring.
    pub fn ask_resume(&self) {
        self.ask(Request::Resume);
    }

    /// Asks the IO thread for `request` about this connection slot.
    ///
    /// # Arguments
    ///
    /// * `request` - What's asked.
    fn ask(&self, request: Request) {
        self.driver.driver.ask(self.connection_slot, request);
    }

    /// Hands something over to the IO thread through this connection (a `Join` pushed
    /// on the sender's ring, and the ask for it), then says whether the thread will
    /// still see it.
    ///
    /// # Arguments
    ///
    /// * `hand` - Pushes the value and asks the thread to take it.
    ///
    /// # Returns
    ///
    /// What `hand` returned, and whether the thread was still running after it: if not,
    /// nothing answers what was handed over, and the caller answers itself.
    pub fn hand_over<R>(&self, hand: impl FnOnce(&Self) -> R) -> Handed<R> {
        self.driver.driver.stop.hand_over(|| hand(self))
    }
}

impl Clone for ConnRef {
    /// Takes another share of the connection slot.
    ///
    /// # Returns
    ///
    /// The new [`ConnRef`].
    fn clone(&self) -> Self {
        Self {
            driver: Arc::clone(&self.driver),
            connection_slot: self.connection_slot,
            shared: ManuallyDrop::new(Arc::clone(&self.shared)),
        }
    }
}

impl Drop for ConnRef {
    /// Gives the share back, then asks for the connection slot's release.
    fn drop(&mut self) {
        // The order matters: the IO thread frees the connection slot only once its own
        // share of `shared` is the last, so this share must be gone before it's asked.
        // SAFETY: dropped once, here, and never touched again.
        unsafe { ManuallyDrop::drop(&mut self.shared) };
        self.ask(Request::Release);
    }
}

impl std::fmt::Debug for ConnRef {
    /// Prints the connection slot.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnRef")
            .field("connection_slot", &self.connection_slot)
            .finish_non_exhaustive()
    }
}

/// What a [`Sender`](crate::Sender) asks of the IO thread, through its ring.
pub enum Outgoing {
    /// Join: encode the `Join`, and deliver the session's frames through `session`.
    Join {
        /// The rules, lists and kinds joined with.
        subscription: Subscription,
        /// Where the session's frames, its `Joined` and its end go.
        session: Session,
    },
    /// Change the rules and lists: the change, its request id assigned.
    Update(FilterChangeRequest),
}

/// What the IO thread needs to deliver a session: the connection's allocator, the
/// receiver's ring, and the one-shots for `Joined` and the end.
///
/// # Examples
///
/// ```ignore
/// let (inbound, frames) = ring::channel(receive_queue);
/// let (joined, joining) = oneshot::channel();
/// let (end, ended) = oneshot::channel();
/// let session = Session { alloc: ErasedAlloc::new(allocator), inbound, joined, end };
/// ```
pub struct Session {
    /// The connection's allocator, erased.
    pub alloc: ErasedAlloc,
    /// The receiver's frames.
    pub inbound: ring::Producer<Delivery>,
    /// `Joined`, or why the join failed.
    pub joined: oneshot::Sender<Result<Joined, End>>,
    /// Why the session ended, after its last frame.
    pub end: oneshot::Sender<End>,
}

/// One item of a receiver's ring.
#[derive(Debug)]
pub enum Delivery {
    /// An event: the frame's payload, and the event's bytes within it, not checked yet.
    Event {
        /// The payload.
        ptr: BufPtr,
        /// The event's bytes.
        range: Range<usize>,
        /// The bytes the frame that carried the event took on the wire.
        wire_len: u32,
    },
    /// An update took effect.
    FilterUpdated(RequestId),
}

/// A connection's allocator with its type erased: a pointer to it and the `alloc` and
/// `drop` of its type, so the IO thread holds any connection's allocator alike.
///
/// # Examples
///
/// ```ignore
/// let mut alloc = ErasedAlloc::new(HeapAllocator);
/// let ptr = alloc.alloc(1024)?; // one call through the vtable per frame
/// ```
pub struct ErasedAlloc {
    /// The boxed allocator; a type of no size needs no allocation.
    state: NonNull<()>,
    /// Its type's functions.
    vtable: &'static AllocVTable,
}

/// The functions of one allocator type.
struct AllocVTable {
    /// Calls `alloc` on the allocator `state` points at.
    alloc: unsafe fn(state: NonNull<()>, len: usize) -> Result<BufPtr, AllocError>,
    /// Drops the boxed allocator.
    drop: unsafe fn(state: NonNull<()>),
}

/// The [`AllocVTable`] of each allocator type: a constant, so a reference to it is
/// `'static` with no allocation.
trait HasVTable {
    /// The vtable.
    const VTABLE: AllocVTable;
}

impl<A: PayloadAllocator> HasVTable for A {
    const VTABLE: AllocVTable = AllocVTable {
        alloc: erased_alloc::<A>,
        drop: erased_drop::<A>,
    };
}

/// Calls `alloc` on an erased allocator.
///
/// # Arguments
///
/// * `state` - The boxed `A`.
/// * `len` - The payload's length.
///
/// # Returns
///
/// The buffer.
///
/// # Errors
///
/// The allocator's.
///
/// # Safety
///
/// `state` is a live `Box<A>`'s pointer, used by this thread alone.
unsafe fn erased_alloc<A: PayloadAllocator>(
    state: NonNull<()>,
    len: usize,
) -> Result<BufPtr, AllocError> {
    // SAFETY: the caller's contract.
    unsafe { state.cast::<A>().as_mut() }.alloc(len)
}

/// Drops an erased allocator.
///
/// # Arguments
///
/// * `state` - The boxed `A`.
///
/// # Safety
///
/// `state` is a live `Box<A>`'s pointer, dropped once.
unsafe fn erased_drop<A: PayloadAllocator>(state: NonNull<()>) {
    // SAFETY: the caller's contract.
    drop(unsafe { Box::from_raw(state.cast::<A>().as_ptr()) });
}

impl ErasedAlloc {
    /// Erases an allocator's type.
    ///
    /// # Arguments
    ///
    /// * `allocator` - The allocator.
    ///
    /// # Returns
    ///
    /// The erased allocator.
    pub fn new<A: PayloadAllocator>(allocator: A) -> Self {
        // Boxing a type of no size (`HeapAllocator`) allocates nothing: the box is a
        // dangling, well-aligned pointer, and dropping it frees nothing.
        Self {
            state: NonNull::from(Box::leak(Box::new(allocator))).cast(),
            vtable: &<A as HasVTable>::VTABLE,
        }
    }

    /// Allocates a payload's buffer.
    ///
    /// # Arguments
    ///
    /// * `len` - The payload's length.
    ///
    /// # Returns
    ///
    /// The buffer.
    ///
    /// # Errors
    ///
    /// The allocator's.
    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        // SAFETY: `state` is the box `new` leaked, used by its one owner, `&mut self`.
        unsafe { (self.vtable.alloc)(self.state, len) }
    }
}

// SAFETY: the allocator is `Send` (`PayloadAllocator: Send`), and only its owner uses it.
unsafe impl Send for ErasedAlloc {}

impl Drop for ErasedAlloc {
    /// Drops the allocator.
    fn drop(&mut self) {
        // SAFETY: `state` is the box `new` leaked, dropped once, here.
        unsafe { (self.vtable.drop)(self.state) }
    }
}

/// A connect, handed to the IO thread in its connection slot's cell.
struct Connect {
    /// Where to connect.
    target: OwnedTarget,
    /// What to send first: the preamble and the hello.
    opening: Arc<Opening>,
    /// The thread's share of the connection.
    shared: Arc<ConnShared>,
    /// The sender's commands.
    outbound: ring::Consumer<Outgoing>,
    /// Answered once the opening is written, or the connect failed.
    reply: oneshot::Sender<io::Result<()>>,
}

/// Spawns the IO thread.
///
/// # Arguments
///
/// * `connector` - Opens the streams, on the thread.
/// * `thread_name` - The thread's name.
/// * `core` - The core to pin the thread to, if any.
/// * `max_connections` - The most connections the thread holds at once.
/// * `encoder` - Encodes what the connections send, on the thread.
/// * `deadlines` - How long a connect and a join may take.
///
/// # Returns
///
/// The client's handle on the thread.
///
/// # Errors
///
/// The error creating the poll or its waker, spawning the thread, or pinning it;
/// [`io::ErrorKind::InvalidInput`] for a limit of zero or past [`MAX_CONNECTIONS_LIMIT`],
/// or a name holding a NUL byte.
pub fn start<C, E>(
    connector: C,
    thread_name: String,
    core: Option<usize>,
    max_connections: usize,
    encoder: E,
    deadlines: Deadlines,
    delta_pool_size: usize,
) -> io::Result<Arc<DriverHandle>>
where
    C: Connector + Send + 'static,
    E: ClientMessageEncoder + Send + 'static,
{
    // Checked here: `thread::Builder::spawn` panics on a name the OS can't take.
    if thread_name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a thread name can't hold a NUL byte: {thread_name:?}"),
        ));
    }
    let poll = MioPoll::new()?;
    let driver = Arc::new(Driver::new(poll.registry(), max_connections)?);
    let (ready, started) = mpsc::channel();
    let thread_driver = Arc::clone(&driver);
    thread::Builder::new().name(thread_name).spawn(move || {
        if let Some(cpu) = core
            && let Err(e) = pin_current_thread(cpu)
        {
            let _ = ready.send(Err(e));
            return;
        }
        // On the thread, so its pages are touched there: an entry's block then faults
        // nothing in. `start` fails with the error, as with pinning.
        let deltas =
            match DeltaPool::new(delta_pool_size, Arc::clone(&thread_driver.counters().delta)) {
                Ok(pool) => pool.shared(),
                Err(e) => {
                    let _ = ready.send(Err(e));
                    return;
                }
            };
        // Mapped, not touched: a page is backed when a session sets a key on it.
        let key_tables = match KeyTableMemory::new(max_connections) {
            Ok(memory) => memory,
            Err(e) => {
                let _ = ready.send(Err(e));
                return;
            }
        };
        // `start` waits for this, so it returns only once the thread is pinned.
        let _ = ready.send(Ok(()));
        IoThread {
            poll,
            connector,
            encoder,
            driver: thread_driver,
            conns: (0..max_connections).map(|_| None).collect(),
            deadlines,
            connect_deadlines: VecDeque::new(),
            join_deadlines: VecDeque::new(),
            reads_left: Vec::new(),
            deltas,
            key_tables,
        }
        .run();
    })?;
    started
        .recv()
        .map_err(|_| io::Error::other("the IO thread ended while starting"))??;
    Ok(Arc::new(DriverHandle { driver }))
}

/// Opens a connection to `target`, and waits until its opening is written.
///
/// # Arguments
///
/// * `handle` - The IO thread.
/// * `target` - Where to connect.
/// * `opening` - The preamble and the hello.
///
/// # Returns
///
/// The connection's share of its connection slot, and its sender's ring.
///
/// # Errors
///
/// [`ConnectError::TooManyConnections`] if every connection slot is taken, or
/// [`ConnectError::Io`] with the connect's error, or [`thread_stopped`] if the IO thread
/// has stopped.
pub async fn connect(
    handle: &Arc<DriverHandle>,
    target: OwnedTarget,
    opening: Arc<Opening>,
) -> Result<(ConnRef, ring::Producer<Outgoing>), ConnectError> {
    let driver = &handle.driver;
    // Early, for a thread long gone: the handover below catches one stopping meanwhile.
    if driver.stop.is_stopped() {
        return Err(ConnectError::Io(thread_stopped()));
    }
    let connection_slot = driver.claim().ok_or(ConnectError::TooManyConnections {
        max: driver.max_connections,
    })?;
    let shared = Arc::new(ConnShared::default());
    // The `Join` goes first, and the thread takes it before the sender exists: the
    // changes have the whole ring.
    let (outbound_tx, outbound_rx) = ring::channel(UPDATE_QUEUE);
    let (reply, mut replied) = oneshot::channel();
    let connect = Connect {
        target,
        opening,
        shared: Arc::clone(&shared),
        outbound: outbound_rx,
        reply,
    };
    let conn = ConnRef {
        driver: Arc::clone(handle),
        connection_slot,
        shared: ManuallyDrop::new(shared),
    };
    let handed = driver.stop.hand_over(|| {
        // SAFETY: the connection slot was just claimed: its cell is empty (the thread took
        // the last connect before freeing the slot) and this thread's until it is taken.
        unsafe { driver.cells[connection_slot as usize].put(connect) };
        driver.ask(connection_slot, Request::Connect);
    });
    // Nothing would answer: the connect stays in the cell, dropped with the driver.
    if !handed.thread_running {
        return Err(ConnectError::Io(thread_stopped()));
    }
    // Dropped on an error, `conn` releases the connection slot.
    match std::future::poll_fn(|cx| replied.poll_recv(cx)).await {
        Ok(Ok(())) => Ok((conn, outbound_tx)),
        Ok(Err(e)) => Err(ConnectError::Io(e)),
        Err(oneshot::Closed) => Err(ConnectError::Io(thread_stopped())),
    }
}

/// The error of an operation the IO thread can't answer: it has stopped.
///
/// # Returns
///
/// An [`io::Error`] saying so.
pub(crate) fn thread_stopped() -> io::Error {
    io::Error::other("the client's IO thread stopped")
}

/// The IO thread's state: everything it owns.
///
/// # Examples
///
/// ```ignore
/// // Built and run by `start`, on the thread it spawns:
/// IoThread { poll, connector, encoder, driver, conns }.run();
/// ```
struct IoThread<C: Connector, E> {
    /// The poll.
    poll: MioPoll,
    /// Opens the streams.
    connector: C,
    /// Encodes what the connections send.
    encoder: E,
    /// Shared with the handles.
    driver: Arc<Driver>,
    /// Each connection slot's connection.
    conns: Box<[Option<Conn<C::IO>>]>,
    /// How long a connect and a join may take.
    deadlines: Deadlines,
    /// Each connect's deadline, with its connection slot, in the order they fall: every
    /// connect has the same timeout. An entry whose connection has moved on, or whose
    /// slot holds another connection now, is skipped when it falls.
    connect_deadlines: VecDeque<(Instant, usize)>,
    /// Each join's deadline, likewise.
    join_deadlines: VecDeque<(Instant, usize)>,
    /// Connections whose read stopped at [`READ_BUDGET`] with bytes maybe left: read
    /// again on the loop's next pass, since no new readiness event will say so.
    reads_left: Vec<usize>,
    /// The delta pool its sessions keep their account entries' blocks in.
    deltas: std::rc::Rc<std::cell::RefCell<DeltaPool>>,
    /// The memory its sessions keep their key tables in, one per connection slot.
    key_tables: KeyTableMemory,
}

/// One connection, as its IO thread holds it.
struct Conn<S> {
    /// The stream, until the connection closes.
    socket: Option<S>,
    /// The thread's share of the connection.
    shared: Arc<ConnShared>,
    /// The sender's commands.
    outbound: ring::Consumer<Outgoing>,
    /// Answered once the opening is written.
    connect_reply: Option<oneshot::Sender<io::Result<()>>>,
    /// The bytes to write, `written` of them done. Wiped whenever it is emptied or
    /// dropped: the opening it starts with carries the auth token.
    out: Zeroizing<Vec<u8>>,
    /// How many of `out` are written.
    written: usize,
    /// The sender is gone: shut the sending side down once `out` is written.
    finish: bool,
    /// The sending side is shut down.
    finished: bool,
    /// Cuts what arrives into frames.
    frames: FrameReader,
    /// The session, once joined.
    session: Option<SessionIo>,
    /// Why the connection ended before a join could be told.
    cause: Option<End>,
    /// When the step it waits for (the connect, then `Joined`) times out.
    deadline: Option<Instant>,
}

/// A session's delivery state, on its IO thread.
struct SessionIo {
    /// The allocator, its type erased.
    alloc: ErasedAlloc,
    /// The receiver's frames.
    inbound: ring::Producer<Delivery>,
    /// Until `Joined` arrives.
    joined: Option<oneshot::Sender<Result<Joined, End>>>,
    /// The end, once.
    end: Option<oneshot::Sender<End>>,
    /// A frame a full ring refused: delivered first once the receiver resumes.
    parked: Option<Delivery>,
    /// An end that came while a frame was parked: delivered after it.
    deferred_end: Option<End>,
    /// The last change's id the sender sent.
    sent: u64,
    /// The last change's id the server answered.
    answered: u64,
    /// The account data each delta entry holds, which the next patch rebuilds from; its
    /// blocks go back to the IO thread's delta pool when it drops, at the session's end.
    delta_entries: DeltaEntries<SessionBlocks>,
    /// The last payload of each account entry, which the next patch rebuilds from.
    entries: SessionEntries,
    /// The keys a KEYS frame's table references name, set by key table frames.
    key_table: KeyTable<SessionKeys>,
}

/// A session's account entries, their blocks given back to the IO thread's delta pool
/// when the session ends.
///
/// # Examples
///
/// ```ignore
/// let entries = SessionEntries(Entries::new(SessionBlocks::new(&pool)));
/// entries.0.prepare(&frame)?.write(&mut out)?;
/// drop(entries); // every block back in the pool
/// ```
struct SessionEntries(Entries<SessionBlocks>);

impl SessionEntries {
    /// A session's entries, all empty; their headers are allocated here, at the join.
    fn new(pool: &std::rc::Rc<std::cell::RefCell<DeltaPool>>) -> Self {
        Self(Entries::new(SessionBlocks::new(pool)))
    }
}

impl Drop for SessionEntries {
    /// Gives every block back to the IO thread's pool, at the session's end.
    fn drop(&mut self) {
        self.0.release();
    }
}

impl<C: Connector, E: ClientMessageEncoder> IoThread<C, E> {
    /// Serves events and requests until every handle is gone.
    fn run(mut self) {
        // Its own handle on the driver, so `serve` can borrow `self` while the requests drain.
        let driver = Arc::clone(&self.driver);
        let mut events = Events::with_capacity(256);
        loop {
            // Woken for the next deadline, if any connect or join waits; at once if a
            // read stopped at its budget.
            let timeout = if self.reads_left.is_empty() {
                self.next_deadline()
                    .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            } else {
                Some(Duration::ZERO)
            };
            if let Err(e) = self.poll.poll(&mut events, timeout) {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                log::error!("excelsior client IO thread stops: its poll failed: {e}");
                // `Drop` answers everyone waiting on the thread.
                return;
            }
            for event in events.iter() {
                // The waker's event only ends the poll: what it woke the thread for is in
                // the request list, drained below on every pass.
                if event.token() == WAKER {
                    continue;
                }
                // A socket's token is its connection slot (see `connect`).
                let connection_slot = event.token().0;
                // A closed or broken socket is read too: the read returns its end of stream
                // or its error, which ends the session.
                if event.is_readable() || event.is_read_closed() || event.is_error() {
                    self.read(connection_slot);
                }
                // Likewise written: the write returns the error. Then the changes waiting
                // for room go out (`outbound` flushes first, and takes none until done).
                if event.is_writable() || event.is_write_closed() || event.is_error() {
                    self.outbound(connection_slot);
                }
            }
            // Drained whether the waker fired or not: an empty drain is one swap, and a
            // request whose wake failed is still served, on the next socket event.
            let mut stop = false;
            let driver_slot = driver.driver_slot();
            driver.requests.drain(|connection_slot, request_bits| {
                // The thread's own entry, past the connection slots: its only request is
                // `Stop`, from the last `DriverHandle` dropped.
                if connection_slot == driver_slot {
                    stop |= request_bits & Request::Stop.to_bitflag() != 0;
                } else {
                    self.serve(connection_slot as usize, request_bits);
                }
            });
            if stop {
                return;
            }
            // Each read left at its budget gets another turn; one that stops at it again
            // is queued again.
            for connection_slot in mem::take(&mut self.reads_left) {
                self.read(connection_slot);
            }
            self.expire(Instant::now());
        }
    }

    /// Returns the earliest deadline waiting.
    ///
    /// # Returns
    ///
    /// The deadline, or [`None`] if no connect or join waits.
    fn next_deadline(&self) -> Option<Instant> {
        let connect = self
            .connect_deadlines
            .front()
            .map(|&(deadline, _)| deadline);
        let join = self.join_deadlines.front().map(|&(deadline, _)| deadline);
        connect.into_iter().chain(join).min()
    }

    /// Ends every connect and join whose deadline has passed, with
    /// [`io::ErrorKind::TimedOut`]: a server that never answers, or a path that lost the
    /// connection, never leaves a connect or a join waiting for good.
    ///
    /// # Arguments
    ///
    /// * `now` - The time.
    fn expire(&mut self, now: Instant) {
        let Self {
            poll,
            driver,
            conns,
            deadlines,
            connect_deadlines,
            join_deadlines,
            ..
        } = self;
        let queues = [
            (
                connect_deadlines,
                "complete the connection",
                deadlines.connect,
            ),
            (join_deadlines, "answer the Join", deadlines.join),
        ];
        for (queue, step, timeout) in queues {
            while let Some(&(deadline, connection_slot)) = queue.front() {
                if deadline > now {
                    break;
                }
                queue.pop_front();
                let Some(conn) = conns[connection_slot].as_mut() else {
                    continue;
                };
                // Moved on (connected, or joined), or a later connection in the slot.
                let waiting = conn.connect_reply.is_some()
                    || conn
                        .session
                        .as_ref()
                        .is_some_and(|session| session.joined.is_some());
                if conn.deadline != Some(deadline) || !waiting {
                    continue;
                }
                let error = io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("the server didn't {step} within {timeout:?}"),
                );
                end(poll, conn, End::Io(error), driver.counters());
            }
        }
    }

    /// Serves a connection slot's requests, in the order they depend on each other.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    /// * `request_bits` - Its requests.
    fn serve(&mut self, connection_slot: usize, request_bits: u32) {
        // The order, when several requests merged into one word:
        // - Connect first: the others need the connection it opens;
        // - Outbound before Finish: the last changes are written before the sending side
        //   shuts down;
        // - Close before Release: a release frees the connection slot, after which nothing
        //   else may touch it.
        if request_bits & Request::Connect.to_bitflag() != 0 {
            self.connect(connection_slot);
        }
        if request_bits & Request::Outbound.to_bitflag() != 0 {
            self.outbound(connection_slot);
        }
        if request_bits & Request::Resume.to_bitflag() != 0 {
            self.resume(connection_slot);
        }
        // A close before a finish asked in the same pass: with both handles gone, the
        // application left, and the connection is reset, not half-closed first.
        if request_bits & Request::Close.to_bitflag() != 0
            && let Some(conn) = self.conns[connection_slot].as_mut()
        {
            // The receiver is gone, or ended the session: what it never took goes back
            // to the allocator, before the socket closes.
            conn.session = None;
            leave(&self.poll, conn);
        }
        if request_bits & Request::Finish.to_bitflag() != 0
            && let Some(conn) = self.conns[connection_slot].as_mut()
        {
            conn.finish = true;
            // Through `outbound`: the changes still in the ring go out before the end.
            self.outbound(connection_slot);
        }
        if request_bits & Request::Release.to_bitflag() != 0 {
            self.release(connection_slot);
        }
    }

    /// Opens the connection waiting in a connection slot's cell, and starts writing its opening.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn connect(&mut self, connection_slot: usize) {
        // The claiming thread put it before asking for `Request::Connect`; taken at most
        // once, here or at the thread's last look.
        let Some(connect) = self.driver.cells[connection_slot].take() else {
            return;
        };
        let opened = self
            .connector
            .connect(connect.target.as_target())
            .and_then(|mut socket| {
                // The token is the connection slot, so `run` finds the connection from an
                // event without a lookup.
                self.poll.registry().register(
                    &mut socket,
                    Token(connection_slot),
                    Interest::READABLE | Interest::WRITABLE,
                )?;
                Ok(socket)
            });
        let mut conn = Conn {
            socket: None,
            shared: connect.shared,
            outbound: connect.outbound,
            connect_reply: None,
            out: Zeroizing::new(Vec::new()),
            written: 0,
            finish: false,
            finished: false,
            frames: FrameReader::new(),
            session: None,
            cause: None,
            deadline: None,
        };
        match opened {
            Ok(socket) => {
                // A timeout past what an `Instant` holds, such as `Duration::MAX`, is none.
                conn.deadline = Instant::now().checked_add(self.deadlines.connect);
                if let Some(deadline) = conn.deadline {
                    self.connect_deadlines
                        .push_back((deadline, connection_slot));
                }
                conn.socket = Some(socket);
                conn.connect_reply = Some(connect.reply);
                conn.out = Zeroizing::new(connect.opening.to_vec());
                self.conns[connection_slot] = Some(conn);
                // Not flushed here: the connect may still be in progress, and macOS
                // answers a write then with `NotConnected`, which would end the
                // connection. The socket is registered for writable readiness, so its
                // first writable event, once connected (or at once, if it already is),
                // sends the opening through `outbound`, as mio's `TcpStream::connect`
                // prescribes.
            }
            Err(e) => {
                connect.reply.send(Err(e));
                // Kept, with no socket, until the connecting handle, gone already or about
                // to be, releases the connection slot: `release` is what frees it.
                conn.shared.close();
                self.conns[connection_slot] = Some(conn);
            }
        }
    }

    /// Takes the sender's commands, encodes them, and writes what the socket takes.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn outbound(&mut self, connection_slot: usize) {
        // Backpressure: while the last batch isn't all out, the changes stay in the
        // sender's ring, whose bound then refuses more (`UpdateError::Full`). Taking them
        // regardless let a server that never reads grow the buffer by gigabytes; a
        // writable event comes back here once the socket drains.
        if self.holds_unsent(connection_slot) {
            self.flush(connection_slot);
            if self.holds_unsent(connection_slot) {
                return;
            }
        }
        // At most a ring's worth per call: a sender refilling the ring as fast as this
        // drains it kept the thread here, starving every other connection, and the
        // buffer grew without bound (found by the stress harness). More waits for the
        // sender's next request, or the next writable event.
        for _ in 0..UPDATE_QUEUE {
            // Looked up again on every command: `join` and `send` borrow all of `self`,
            // so `conn` can't be held across them.
            let Some(conn) = self.conns[connection_slot].as_mut() else {
                return;
            };
            // The sender's ring never parks its producer: a full one refuses the change.
            let Some(command) = conn.outbound.pop().value else {
                break;
            };
            match command {
                Outgoing::Join {
                    subscription,
                    session,
                } => self.join(connection_slot, &subscription, session),
                Outgoing::Update(change) => {
                    let request_id = change.request_id;
                    self.send(connection_slot, &ClientMessage::UpdateFilter(&change));
                    if let Some(session) = self.conns[connection_slot]
                        .as_mut()
                        .and_then(|c| c.session.as_mut())
                    {
                        // The sender numbers its changes 1, 2, 3…, so the last one sent is
                        // the highest id the server may answer (see `check`).
                        session.sent = request_id.get();
                    }
                }
            }
        }
        self.flush(connection_slot);
        self.finish_if_done(connection_slot);
    }

    /// Ends the sending side once the sender is gone and everything it queued is out:
    /// its ring drained by [`IoThread::outbound`], the only caller, and every byte
    /// flushed. Ending it before, with changes still in the ring, lost them, and failed
    /// the session when they were written after the end (found by the stress harness).
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn finish_if_done(&mut self, connection_slot: usize) {
        if self.holds_unsent(connection_slot) {
            return;
        }
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        if conn.finish
            && !conn.finished
            && let Some(socket) = conn.socket.as_mut()
        {
            match socket.shutdown_write() {
                // A `close_notify` that didn't fit: tried again once writable.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // Done, or broken: if the socket is broken, the next read says so.
                _ => conn.finished = true,
            }
        }
    }

    /// Returns whether a connection still has bytes to send: its own, or records its
    /// stream holds back, as TLS does.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    ///
    /// # Returns
    ///
    /// `true` while a flush has more to do.
    fn holds_unsent(&self, connection_slot: usize) -> bool {
        self.conns[connection_slot].as_ref().is_some_and(|conn| {
            conn.written < conn.out.len()
                || conn
                    .socket
                    .as_ref()
                    .is_some_and(|socket| socket.wants_flush())
        })
    }

    /// Starts a session: keeps where its frames go, and sends its `Join`, unless the
    /// connection ended first, which the join is then told.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    /// * `subscription` - The rules, lists and kinds joined with.
    /// * `session` - Where the session's frames go.
    fn join(&mut self, connection_slot: usize, subscription: &Subscription, session: Session) {
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        if conn.socket.is_none() {
            let cause = conn
                .cause
                .take()
                .unwrap_or_else(|| End::Io(io::ErrorKind::NotConnected.into()));
            self.driver.counters().count_session_end(&cause);
            session.joined.send(Err(cause));
            return;
        }
        // A timeout past what an `Instant` holds, such as `Duration::MAX`, is none.
        conn.deadline = Instant::now().checked_add(self.deadlines.join);
        if let Some(deadline) = conn.deadline {
            self.join_deadlines.push_back((deadline, connection_slot));
        }
        // A session before this one, if any, lends its keys back first.
        conn.session = None;
        conn.session = Some(SessionIo {
            alloc: session.alloc,
            inbound: session.inbound,
            joined: Some(session.joined),
            end: Some(session.end),
            parked: None,
            deferred_end: None,
            sent: 0,
            answered: 0,
            delta_entries: DeltaEntries::new(SessionBlocks::new(&self.deltas)),
            entries: SessionEntries::new(&self.deltas),
            key_table: KeyTable::new(self.key_tables.take(connection_slot)),
        });
        self.send(connection_slot, &ClientMessage::Join(subscription));
    }

    /// Encodes a message into a connection's outgoing bytes, unless it's closed.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    /// * `message` - The message.
    fn send(&mut self, connection_slot: usize, message: &ClientMessage<'_>) {
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        if conn.socket.is_none() {
            return;
        }
        if let Err(len) = append_frame(&mut self.encoder, message, &mut conn.out) {
            end(
                &self.poll,
                conn,
                End::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("the encoder wrote a message of {len} bytes, past the frame limit"),
                )),
                self.driver.counters(),
            );
        }
    }

    /// Writes what the socket takes and flushes it, and answers the connect once the
    /// opening is out. The sending side is ended by [`IoThread::finish_if_done`], once
    /// the sender's ring is drained too.
    ///
    /// Each step that would block is tried again on the socket's next writable event.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn flush(&mut self, connection_slot: usize) {
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        while conn.written < conn.out.len() {
            let Some(socket) = conn.socket.as_mut() else {
                return;
            };
            match socket.write(&conn.out[conn.written..]) {
                // A write of nothing, with bytes left to write, means the socket can take
                // no more, ever.
                Ok(0) => {
                    end(
                        &self.poll,
                        conn,
                        End::Io(io::ErrorKind::WriteZero.into()),
                        self.driver.counters(),
                    );
                    return;
                }
                Ok(n) => {
                    conn.written += n;
                    self.driver.counters().sent.add(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    end(&self.poll, conn, End::Io(e), self.driver.counters());
                    return;
                }
            }
        }
        // Wiped, not only cleared: the opening it held carries the auth token.
        conn.out.zeroize();
        conn.written = 0;
        // A stream may hold what it took back, as TLS records: it's out once flushed.
        loop {
            let Some(socket) = conn.socket.as_mut() else {
                return;
            };
            match socket.flush() {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    end(&self.poll, conn, End::Io(e), self.driver.counters());
                    return;
                }
            }
        }
        // Only the opening was ever written before the connect is answered (the `Join`
        // comes after it), so everything flushed means the opening is out.
        if let Some(reply) = conn.connect_reply.take() {
            reply.send(Ok(()));
        }
        // A buffer a burst grew is given back once drained: kept, it held the burst's
        // size for the connection's life. Wiped above, so nothing is left in it.
        if conn.out.capacity() > MAX_KEPT_OUT {
            conn.out = Zeroizing::new(Vec::new());
        }
    }

    /// Reads and frames what has arrived, until the socket would block, the receiver's
    /// ring is full, or the connection ends; then wakes the receiver.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn read(&mut self, connection_slot: usize) {
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        // Woken once at the end, not per frame.
        let mut delivered = false;
        let mut frames = 0;
        loop {
            if frames == READ_BUDGET {
                // Edge-triggered: no event will come for what is left. Read again on the
                // loop's next pass, after the other connections and the requests.
                if !self.reads_left.contains(&connection_slot) {
                    self.reads_left.push(connection_slot);
                }
                break;
            }
            frames += 1;
            // A parked frame means the receiver's ring is full: stop reading, which leaves
            // what arrives in the socket and so pushes back on the server. `resume` reads
            // on once the receiver makes room.
            if conn
                .session
                .as_ref()
                .is_some_and(|session| session.parked.is_some())
            {
                break;
            }
            // In its own block: the socket's borrow ends before `data` and `end` take
            // all of `conn`.
            let frame = {
                let Some(socket) = conn.socket.as_mut() else {
                    break;
                };
                let counters = self.driver.counters();
                let read = |buf: &mut [u8]| {
                    let read = read_socket(socket, buf);
                    if let Poll::Ready(Ok(n)) = read {
                        counters.received.add(n as u64);
                    }
                    read
                };
                match conn.session.as_mut() {
                    Some(session) => conn.frames.poll_frame(
                        |len| session.alloc.alloc(len),
                        &session.key_table,
                        read,
                    ),
                    // Before the join, a data frame is an error whatever it holds: refused
                    // at its header, without a buffer of its announced length.
                    None => conn.frames.poll_frame_before_join(read),
                }
            };
            match frame {
                Poll::Pending => break,
                Poll::Ready(Ok(Frame::Data(payload))) => {
                    delivered |= data(&self.poll, conn, payload, self.driver.counters());
                }
                Poll::Ready(Ok(Frame::AccountDelta(delta))) => {
                    // Expanded into a data frame's payload, then delivered as one: a
                    // receiver never sees a delta, only the delta frame's length.
                    match expand_delta(conn.session.as_mut(), &delta.buf, self.driver.counters()) {
                        Ok(expanded) => {
                            let payload = FramePayload {
                                buf: expanded,
                                wire_len: delta.wire_len,
                            };
                            delivered |= data(&self.poll, conn, payload, self.driver.counters());
                        }
                        Err(cause) => end(&self.poll, conn, cause, self.driver.counters()),
                    }
                }
                Poll::Ready(Ok(Frame::DeltaRelease(ptr))) => {
                    match release_deltas(conn.session.as_mut(), &ptr) {
                        Ok(()) => self.driver.counters().delta_releases.add(1),
                        Err(cause) => end(&self.poll, conn, cause, self.driver.counters()),
                    }
                }
                Poll::Ready(Ok(Frame::AccountEntry(entry))) => {
                    // Rebuilt into a data frame's payload, then delivered as one: a
                    // receiver never sees an entry, only the entry frame's length.
                    match rebuild_entry(conn.session.as_mut(), &entry.buf, self.driver.counters()) {
                        Ok(rebuilt) => {
                            let payload = FramePayload {
                                buf: rebuilt,
                                wire_len: entry.wire_len,
                            };
                            delivered |= data(&self.poll, conn, payload, self.driver.counters());
                        }
                        Err(cause) => end(&self.poll, conn, cause, self.driver.counters()),
                    }
                }
                Poll::Ready(Ok(Frame::KeyTable(ptr))) => {
                    match apply_key_table(conn.session.as_mut(), &ptr) {
                        Ok(()) => self.driver.counters().key_table_frames.add(1),
                        Err(cause) => end(&self.poll, conn, cause, self.driver.counters()),
                    }
                }
                Poll::Ready(Ok(Frame::Terminal { code, message })) => {
                    // The session is over: end the sending side as TLS asks, with a
                    // `close_notify` (RFC 8446, section 6.1), before the close. Without
                    // waiting: an alert the socket has no room for is dropped.
                    if let Some(socket) = conn.socket.as_mut() {
                        let _ = socket.shutdown_write();
                    }
                    end(
                        &self.poll,
                        conn,
                        End::Terminated { code, message },
                        self.driver.counters(),
                    );
                }
                Poll::Ready(Err(failure)) => {
                    // A TLS failure queues an alert telling the server why (a certificate
                    // refused, say): written now, without waiting, before the close
                    // drops it.
                    if let Some(socket) = conn.socket.as_mut()
                        && socket.wants_flush()
                    {
                        let _ = socket.flush();
                    }
                    end(&self.poll, conn, failure.into(), self.driver.counters());
                }
            }
        }
        if delivered {
            conn.shared.receiver.wake();
        }
        // A TLS read may have left records to send: the handshake's next flight, which
        // no writable event would announce, since the socket never filled.
        if conn
            .socket
            .as_ref()
            .is_some_and(|socket| socket.wants_flush())
        {
            self.flush(connection_slot);
        }
    }

    /// Delivers the frame a full ring refused, then the end that waited behind it, then
    /// reads on: the receiver freed room.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn resume(&mut self, connection_slot: usize) {
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        let Some(session) = conn.session.as_mut() else {
            return;
        };
        if let Some(parked) = session.parked.take() {
            deliver(session, parked, self.driver.counters());
        }
        // `deliver` parks the frame again if the ring is still full: the end waits on.
        if session.parked.is_none()
            && let Some(cause) = session.deferred_end.take()
            && let Some(end) = session.end.take()
        {
            end.send(cause);
        }
        conn.shared.receiver.wake();
        // Edge-triggered: what arrived while parked raised no new event.
        self.read(connection_slot);
    }

    /// Frees a connection slot once every handle on it is gone, closing its socket if it isn't.
    ///
    /// # Arguments
    ///
    /// * `connection_slot` - The connection slot.
    fn release(&mut self, connection_slot: usize) {
        let Some(conn) = self.conns[connection_slot].as_mut() else {
            return;
        };
        // `conn.shared` is the thread's own share, so a count of 1 means no handle is left.
        // The handles drop their shares before asking for the release, and the request
        // list orders that before this load.
        if Arc::strong_count(&conn.shared) > 1 {
            return;
        }
        leave(&self.poll, conn);
        self.conns[connection_slot] = None;
        self.driver.free(connection_slot as u32);
    }
}

/// Checks a data frame's envelope in `payload` and delivers it: `Joined` to the join, the
/// rest to the receiver's ring; an error ends `conn`, through `poll`, counted in
/// `counters` with the events delivered. Returns whether the receiver has something new:
/// a frame in its ring, or parked.
fn data<S: TransportIO>(
    poll: &MioPoll,
    conn: &mut Conn<S>,
    payload: FramePayload,
    counters: &RuntimeCounters,
) -> bool {
    match check(conn.session.as_mut(), payload) {
        Ok(Some(delivery)) => match conn.session.as_mut() {
            Some(session) => {
                if matches!(delivery, Delivery::Event { .. }) {
                    // Counted once, here, even if it's parked and delivered on a resume.
                    counters.events_received.add(1);
                }
                deliver(session, delivery, counters)
            }
            None => false,
        },
        Ok(None) => false,
        Err(cause) => {
            end(poll, conn, cause, counters);
            false
        }
    }
}

/// Checks a data frame's `payload` against the session, if joined: its envelope, `Joined`
/// first and once, and each `FilterUpdated` answering the oldest change unanswered.
/// Returns what to deliver to the receiver, or nothing: `Joined` went to the join.
///
/// # Errors
///
/// The [`End`] the frame causes: a malformed envelope, or a message out of place.
fn check(session: Option<&mut SessionIo>, payload: FramePayload) -> Result<Option<Delivery>, End> {
    let FramePayload { buf: ptr, wire_len } = payload;
    let envelope = envelope(ptr.as_ref())?;
    // A kind a newer server sends, or an empty message: ignored, as PROTOCOL.md asks,
    // wherever it comes.
    if matches!(envelope, Envelope::Unknown) {
        return Ok(None);
    }
    let Some(session) = session else {
        return Err(ProtocolError::BeforeJoined.into());
    };
    match envelope {
        Envelope::Joined(joined) => match session.joined.take() {
            Some(reply) => {
                reply.send(Ok(joined));
                Ok(None)
            }
            None => Err(ProtocolError::JoinedTwice.into()),
        },
        // The join's one-shot is still there: `Joined` hasn't arrived, and nothing else
        // may come before it.
        _ if session.joined.is_some() => Err(ProtocolError::BeforeJoined.into()),
        Envelope::Event(range) => Ok(Some(Delivery::Event {
            ptr,
            range,
            wire_len,
        })),
        Envelope::FilterUpdated(id) => {
            // The server answers changes in the order sent, so the next answer is the one
            // after the last answered, and never one not sent yet.
            if id.get() != session.answered + 1 || id.get() > session.sent {
                return Err(ProtocolError::UnknownRequest(id).into());
            }
            session.answered = id.get();
            Ok(Some(Delivery::FilterUpdated(id)))
        }
        Envelope::Unknown => Ok(None),
    }
}

/// Applies a key table frame to the session's key table.
///
/// # Errors
///
/// [`ProtocolError::BeforeJoined`] before `Joined`, [`ProtocolError::KeyTableFrame`] if
/// the frame is malformed, or [`ProtocolError::KeyTable`] if its version doesn't follow.
fn apply_key_table(session: Option<&mut SessionIo>, payload: &BufPtr) -> Result<(), End> {
    let Some(session) = session.filter(|session| session.joined.is_none()) else {
        return Err(ProtocolError::BeforeJoined.into());
    };
    let frame = KeyTableFrame::parse(payload.as_ref()).map_err(ProtocolError::from)?;
    session
        .key_table
        .apply(&frame)
        .map_err(ProtocolError::from)?;
    Ok(())
}

/// Frees the delta entries a delta release frame names, skipping those that hold
/// nothing.
///
/// # Errors
///
/// [`ProtocolError::BeforeJoined`] before `Joined`, or [`ProtocolError::DeltaRelease`] if
/// the frame is malformed; nothing is freed.
fn release_deltas(session: Option<&mut SessionIo>, payload: &BufPtr) -> Result<(), End> {
    let Some(session) = session.filter(|session| session.joined.is_none()) else {
        return Err(ProtocolError::BeforeJoined.into());
    };
    let release = DeltaRelease::parse(payload.as_ref()).map_err(ProtocolError::from)?;
    session.delta_entries.release(&release);
    Ok(())
}

/// Expands an account delta frame into the data frame's payload it stands for, in a
/// buffer of the session's allocator, and keeps the account's data in its delta entry;
/// `counters` counts it by form.
///
/// # Errors
///
/// [`ProtocolError::BeforeJoined`] before `Joined`, [`ProtocolError::AccountDelta`] if
/// the frame is malformed or doesn't expand to its data, or [`End::Alloc`] if the
/// allocator has no room; the delta entry is unchanged.
fn expand_delta(
    session: Option<&mut SessionIo>,
    payload: &BufPtr,
    counters: &RuntimeCounters,
) -> Result<BufPtr, End> {
    let Some(session) = session.filter(|session| session.joined.is_none()) else {
        return Err(ProtocolError::BeforeJoined.into());
    };
    let frame = AccountDelta::parse(payload.as_ref())
        .map_err(|error| ProtocolError::AccountDelta(error.into()))?;
    let rebuilt = session
        .delta_entries
        .prepare(&frame)
        .map_err(ProtocolError::from)?;
    let mut out = session
        .alloc
        .alloc(rebuilt.payload_len())
        .map_err(End::Alloc)?;
    rebuilt.write(out.as_mut()).map_err(ProtocolError::from)?;
    match frame.tail() {
        DeltaTail::Patch(_) => counters.delta_patches.add(1),
        DeltaTail::Data(_) => counters.delta_full_copies.add(1),
    }
    Ok(out)
}

/// Rebuilds an account entry frame into the data frame's payload it stands for, in a
/// buffer of the session's allocator, and keeps it in the entry; `counters` counts it by
/// form.
///
/// # Errors
///
/// [`ProtocolError::BeforeJoined`] before `Joined`, [`ProtocolError::AccountEntry`] if
/// the frame is malformed or doesn't rebuild its payload, or [`End::Alloc`] if the
/// allocator has no room; the entry is unchanged.
fn rebuild_entry(
    session: Option<&mut SessionIo>,
    payload: &BufPtr,
    counters: &RuntimeCounters,
) -> Result<BufPtr, End> {
    let Some(session) = session.filter(|session| session.joined.is_none()) else {
        return Err(ProtocolError::BeforeJoined.into());
    };
    let frame = AccountEntry::parse(payload.as_ref())
        .map_err(|error| ProtocolError::AccountEntry(error.into()))?;
    let rebuilt = session
        .entries
        .0
        .prepare(&frame)
        .map_err(ProtocolError::from)?;
    let mut out = session
        .alloc
        .alloc(rebuilt.payload_len())
        .map_err(End::Alloc)?;
    rebuilt.write(out.as_mut()).map_err(ProtocolError::from)?;
    match frame.body() {
        EntryBody::Patch(_) => counters.entry_patches.add(1),
        EntryBody::Full(_) => counters.entry_full_copies.add(1),
    }
    Ok(out)
}

/// Pushes a frame into the receiver's ring, or parks it if the ring is full.
///
/// # Arguments
///
/// * `session` - The session.
/// * `delivery` - The frame.
/// * `counters` - The runtime's counters: a park.
///
/// # Returns
///
/// `true`: the frame is in the ring, or parked, which a pop the receiver makes resumes.
fn deliver(session: &mut SessionIo, delivery: Delivery, counters: &RuntimeCounters) -> bool {
    let mut delivery = delivery;
    loop {
        match session.inbound.push(delivery) {
            Ok(()) => return true,
            Err(refused) => {
                if session.inbound.park() {
                    session.parked = Some(refused);
                    counters.parks.add(1);
                    return true;
                }
                // Room appeared while parking: push again.
                delivery = refused;
            }
        }
    }
}

impl<C: Connector, E> Drop for IoThread<C, E> {
    /// Answers everyone waiting on the thread, however it leaves: its poll failed, it
    /// panicked, or every handle is gone (then nobody waits, and this finds nothing).
    ///
    /// It marks itself stopped first, then takes its last look: every connect still in a
    /// cell, every `Join` still in a sender's ring, every session. A handle that hands
    /// something over after the mark sees it, and answers itself
    /// ([`ThreadStop::hand_over`]).
    fn drop(&mut self) {
        let Self {
            poll,
            driver,
            conns,
            ..
        } = self;
        driver.stop.stop_then(|| {
            for cell in &driver.cells {
                if let Some(connect) = cell.take() {
                    connect.reply.send(Err(thread_stopped()));
                }
            }
            for conn in conns.iter_mut().flatten() {
                abandon(poll, conn, driver.counters());
            }
        });
    }
}

/// Answers everything waiting on one connection when its IO thread stops: a `Join` still
/// in the sender's ring, the connect, the join, or the receiver, whose end is delivered
/// now, even behind a frame its full ring refused, which is dropped: no thread is left to
/// deliver it once the receiver makes room.
///
/// # Arguments
///
/// * `poll` - The poll, to deregister the socket.
/// * `conn` - The connection.
/// * `counters` - The runtime's counters: each session's end.
fn abandon<S: TransportIO>(poll: &MioPoll, conn: &mut Conn<S>, counters: &RuntimeCounters) {
    // A `Join` the thread never took: its join waits on the answer inside it.
    while let Some(command) = conn.outbound.pop().value {
        if let Outgoing::Join { session, .. } = command {
            let cause = End::Io(thread_stopped());
            counters.count_session_end(&cause);
            session.joined.send(Err(cause));
        }
    }
    end(poll, conn, End::Io(thread_stopped()), counters);
    // An end, this one or an earlier one, waiting behind a parked frame goes now.
    if let Some(session) = conn.session.as_mut()
        && let Some(cause) = session.deferred_end.take()
    {
        session.parked = None;
        if let Some(end) = session.end.take() {
            end.send(cause);
        }
        conn.shared.receiver.wake();
    }
}

/// Ends the session: closes the connection and records why, for whoever can be told:
/// the connect, the join, or the receiver, after its last frame.
///
/// # Arguments
///
/// * `poll` - The poll, to deregister the socket.
/// * `conn` - The connection.
/// * `cause` - Why.
/// * `counters` - The runtime's counters: a session's end.
fn end<S: TransportIO>(poll: &MioPoll, conn: &mut Conn<S>, cause: End, counters: &RuntimeCounters) {
    if conn.socket.is_none() {
        return;
    }
    close(poll, conn);
    // The connect not answered yet means the opening wasn't out, so no `Join` was sent
    // and there's no session: the connect is the only one to tell.
    if let Some(reply) = conn.connect_reply.take() {
        reply.send(Err(match cause {
            End::Io(e) => e,
            other => io::Error::other(format!("{other:?}")),
        }));
        return;
    }
    // No session yet: the thread hasn't taken the `Join` from the sender's ring. `join`
    // tells it this cause when it does.
    let Some(session) = conn.session.as_mut() else {
        conn.cause = Some(cause);
        return;
    };
    // Counted once: an end closes the socket, and a closed connection's next end returns
    // above.
    counters.count_session_end(&cause);
    // Whoever is waiting: the join if `Joined` never came; otherwise the receiver, after
    // the frame it hasn't had room for yet.
    if let Some(joined) = session.joined.take() {
        joined.send(Err(cause));
    } else if session.parked.is_some() {
        session.deferred_end = Some(cause);
    } else if let Some(end) = session.end.take() {
        end.send(cause);
    }
    conn.shared.receiver.wake();
}

/// Closes the socket as the application leaves it: by a reset, so the server frees the
/// session's place at once ([`TransportIO::reset_on_close`]). A socket the session's end
/// closed already stays closed: its close was the end's own, graceful.
///
/// # Arguments
///
/// * `poll` - The poll, to deregister the socket.
/// * `conn` - The connection.
fn leave<S: TransportIO>(poll: &MioPoll, conn: &mut Conn<S>) {
    if let Some(socket) = conn.socket.as_mut() {
        socket.reset_on_close();
    }
    close(poll, conn);
}

/// Closes the socket: nothing more is read or written, and the sender refuses changes.
///
/// # Arguments
///
/// * `poll` - The poll, to deregister the socket.
/// * `conn` - The connection.
fn close<S: TransportIO>(poll: &MioPoll, conn: &mut Conn<S>) {
    if let Some(mut socket) = conn.socket.take() {
        // Closing the socket removes it from the poll anyway; deregistering first is
        // what mio asks.
        let _ = poll.registry().deregister(&mut socket);
    }
    conn.shared.close();
    // A new `Vec`, not `clear`: gives the buffer's memory back, since nothing is written
    // again. The old one is wiped as it drops: it may still hold the opening's token.
    conn.out = Zeroizing::new(Vec::new());
    conn.written = 0;
}

/// Reads a socket for the frame reader: what it holds, or pending if nothing.
///
/// # Arguments
///
/// * `socket` - The socket.
/// * `buf` - Where to read.
///
/// # Returns
///
/// The read's result, or pending if it would block.
fn read_socket(socket: &mut impl TransportIO, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    match socket.read(buf) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        result => Poll::Ready(result),
    }
}

/// Pins the calling thread to one core.
///
/// # Arguments
///
/// * `core` - The core's id.
///
/// # Returns
///
/// `Ok(())` once pinned.
///
/// # Errors
///
/// The error from `sched_setaffinity(2)`, as for a core that doesn't exist; on a
/// platform other than Linux, [`io::ErrorKind::Unsupported`]: macOS has no core
/// affinity, only hints.
#[cfg(not(target_os = "linux"))]
fn pin_current_thread(core: usize) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("pinning a thread to core {core} is supported on Linux only"),
    ))
}

/// Pins the calling thread to one core.
///
/// # Arguments
///
/// * `core` - The core's id.
///
/// # Returns
///
/// `Ok(())` once pinned.
///
/// # Errors
///
/// The error from `sched_setaffinity(2)`, as for a core that doesn't exist.
#[cfg(target_os = "linux")]
fn pin_current_thread(core: usize) -> io::Result<()> {
    if core >= libc::CPU_SETSIZE as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("core {core} is past the CPU set's size"),
        ));
    }
    // SAFETY: `cpu_set_t` is plain bits, valid when zeroed.
    let mut set: libc::cpu_set_t = unsafe { mem::zeroed() };
    // SAFETY: `core` is within the set's size, checked above.
    unsafe { libc::CPU_SET(core, &mut set) };
    // SAFETY: `set` is a valid, initialized `cpu_set_t` of the size passed; pid 0 is the
    // calling thread.
    let ret = unsafe { libc::sched_setaffinity(0, mem::size_of::<libc::cpu_set_t>(), &set) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests;
