//! One connection to the server: a [`Connection`] joins, and becomes a session's two
//! halves, a [`Sender`] that changes its filter and a [`Receiver`] of its messages.
//!
//! The halves never touch the socket: the runtime's IO thread owns it. The sender queues
//! changes on a ring the thread takes them from; the receiver takes its frames from a
//! ring the thread fills.

use std::{
    cell::Cell,
    fmt,
    future::{Future, poll_fn},
    io,
    marker::PhantomData,
    mem::{self, MaybeUninit},
    task::{Context, Poll},
};

use excelsior_proto::{
    FilterChange, FilterChangeRequest, RequestId, Subscription,
    rules::{ChangeSender, SessionIds},
};
use uuid::Uuid;

use crate::{
    alloc::{BoxBuf, HeapAllocator, PayloadAllocator},
    error::{JoinError, RecvError, UpdateError},
    rt::mio::io_thread::{
        ConnRef, Delivery, ErasedAlloc, Outgoing, Session, UPDATE_QUEUE, thread_stopped,
    },
    session::{End, decode},
    sync::{oneshot, ring},
};

/// The most addresses a `Join` or a change carries, those written in rules and those of
/// lists counted alike: what fits one frame, at 34 bytes an address in the schema's
/// encoding, with room to spare. The server takes far fewer, 4,000 by default.
pub const MAX_KEYS: usize = 7_800_000;

/// One event, as a protoview view over its own bytes, read in place in a buffer the
/// session's [`PayloadAllocator`] handed out: a [`BoxBuf`] by default.
///
/// [`Event::payload`](excelsior_protoview::Event::payload) gives the kind: [`None`] for a
/// kind a newer server sends and this client predates, which an application should
/// ignore (PROTOCOL.md, Compatibility); it still counts in `events.received`. Whether the
/// `*_owned` getters can keep parts of it depends on the buffer type (see
/// [`alloc`](crate::alloc)).
pub type Event<B = BoxBuf> = excelsior_protoview::Event<B>;

/// The server accepted the join.
///
/// # Examples
///
/// ```ignore
/// let (_sender, receiver) = connection.join(Subscription::every([Kind::Account])).await?;
/// let joined = receiver.joined();
/// log::info!(
///     "joined as {} on {} (instance {:x})",
///     joined.session_id,
///     joined.server_version,
///     joined.instance_id,
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Joined {
    /// This session's id, a UUIDv7: quote it when asking your RPC provider about the
    /// session.
    pub session_id: Uuid,
    /// The server instance; a new one means the server restarted.
    pub instance_id: u64,
    /// The server's software and version, as `excelsior-geyser-plugin/0.1.0
    /// (agave/4.3.2)`; for logs.
    pub server_version: String,
    /// How many large accounts the server keeps for account deltas, at most 4,096; 0
    /// when deltas are off. A session holds at most this many delta entries.
    pub delta_max_accounts: u32,
    /// An account's write can come as an account delta only with more data than this many
    /// bytes. Vote accounts never do.
    pub delta_min_data_len: u32,
}

/// What a session receives, in the order the server sent it.
///
/// `B` is the session's buffer type: [`BoxBuf`] unless it joined with another
/// allocator.
pub enum Message<B: AsRef<[u8]> = BoxBuf> {
    /// An event the filter matched.
    Event(Event<B>),
    /// An update took effect: every event after this message is matched with its lists.
    FilterUpdated(RequestId),
}

impl<B: AsRef<[u8]>> fmt::Debug for Message<B> {
    /// Prints the message as a derived `Debug` would, without asking the buffer type for
    /// one: the event prints its fields.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Event(event) => f.debug_tuple("Event").field(event).finish(),
            Self::FilterUpdated(request) => f.debug_tuple("FilterUpdated").field(request).finish(),
        }
    }
}

/// A connection that has sent its preamble and hello, and has yet to join.
///
/// Dropping it closes the connection.
///
/// # Examples
///
/// ```ignore
/// let connection = client.connect(addr).await?;
/// let mut subscription = Subscription::new();
/// subscription.account_rule(account().owner_is_one_of([TOKEN_PROGRAM]));
/// subscription.block_meta();
/// let (sender, receiver) = connection.join(subscription).await?;
/// ```
pub struct Connection {
    /// The connection's share of its slot on the IO thread.
    conn: ConnRef,
    /// The sender's ring of commands, which the join uses first.
    outbound: ring::Producer<Outgoing>,
    /// The frames the IO thread holds for the receiver at most.
    receive_queue: usize,
}

impl fmt::Debug for Connection {
    /// Prints the connection's slot.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Wraps a connection that has sent its preamble and hello.
    ///
    /// # Arguments
    ///
    /// * `conn` - Its share of its slot.
    /// * `outbound` - Its sender's ring of commands.
    /// * `receive_queue` - The frames held for the receiver at most.
    ///
    /// # Returns
    ///
    /// The [`Connection`].
    pub(crate) fn new(
        conn: ConnRef,
        outbound: ring::Producer<Outgoing>,
        receive_queue: usize,
    ) -> Self {
        Self {
            conn,
            outbound,
            receive_queue,
        }
    }

    /// Joins: subscribes with `subscription`'s rules and lists, and waits for the server to
    /// accept.
    /// Payloads are read into the heap, one box each, with [`HeapAllocator`]: the
    /// session's events cross threads, and are read through the borrowing getters.
    ///
    /// The `Join` is sent once the future is first polled.
    ///
    /// # Arguments
    ///
    /// * `subscription` - The rules and address lists. The kinds it subscribes to, those
    ///   given rules and the unfiltered kinds named, are fixed for the session's life; at
    ///   least one.
    ///
    /// # Returns
    ///
    /// A future of the session's two halves, resolved once `Joined` arrives.
    ///
    /// # Errors
    ///
    /// The future returns [`JoinError::NoKinds`] or [`JoinError::TooLarge`] before sending
    /// anything; [`JoinError::Terminated`] if the server refuses the join;
    /// [`JoinError::Io`] or [`JoinError::Protocol`] if the connection fails first. The
    /// connection is closed then.
    pub fn join(
        self,
        subscription: Subscription,
    ) -> impl Future<Output = Result<(Sender, Receiver), JoinError>> + Send {
        self.join_with(HeapAllocator, subscription)
    }

    /// Joins, as [`Connection::join`], reading every payload of the session, `Joined`'s
    /// included, into buffers from `allocator`.
    ///
    /// The allocator lives with the runtime, which calls it for each payload; its buffers
    /// reach the [`Receiver`]. Whether the `*_owned` getters work depends on their type:
    /// see [`alloc`](crate::alloc).
    ///
    /// # Arguments
    ///
    /// * `allocator` - Hands out one buffer per payload.
    /// * `subscription` - As [`Connection::join`].
    ///
    /// # Returns
    ///
    /// A future of the session's two halves, resolved once `Joined` arrives.
    ///
    /// # Errors
    ///
    /// As [`Connection::join`], and [`JoinError::Alloc`] if `allocator` has no room for
    /// `Joined`.
    pub fn join_with<A: PayloadAllocator>(
        self,
        allocator: A,
        subscription: Subscription,
    ) -> impl Future<Output = Result<(Sender, Receiver<A>), JoinError>> + Send {
        let Self {
            conn,
            mut outbound,
            receive_queue,
        } = self;
        async move {
            // On an error, `conn` drops here, and the connection closes.
            if subscription.kinds().is_empty() {
                return Err(JoinError::NoKinds);
            }
            let keys = subscription.address_count();
            if keys > MAX_KEYS {
                return Err(JoinError::TooLarge {
                    keys,
                    max: MAX_KEYS,
                });
            }
            let (inbound, frames) = ring::channel(receive_queue);
            let (joined, mut joining) = oneshot::channel();
            let (end, ended) = oneshot::channel();
            let ids = subscription.session_ids();
            let join = Outgoing::Join {
                subscription,
                session: Session {
                    alloc: ErasedAlloc::new(allocator),
                    inbound,
                    joined,
                    end,
                },
            };
            let handed = conn.hand_over(|conn| {
                if outbound.push(join).is_err() {
                    unreachable!("the join is the first command on an empty ring");
                }
                conn.ask_outbound();
            });
            // The IO thread stopped: nothing will answer the `Join` left in the ring.
            if !handed.thread_running {
                return Err(JoinError::Io(thread_stopped()));
            }
            let joined = match poll_fn(|cx| joining.poll_recv(cx)).await {
                Ok(Ok(joined)) => joined,
                Ok(Err(cause)) => return Err(cause.into()),
                Err(oneshot::Closed) => {
                    return Err(JoinError::Io(io::ErrorKind::NotConnected.into()));
                }
            };
            let sender = Sender {
                conn: conn.clone(),
                outbound,
                joined: joined.clone(),
                ids,
            };
            let receiver = Receiver {
                conn,
                frames,
                ended,
                ending: Ending::Running,
                joined,
                stats: ReceiverStats::default(),
                allocator: PhantomData,
                unsync: PhantomData,
            };
            Ok((sender, receiver))
        }
    }
}

/// The half of a session that changes its rules and address lists.
///
/// Its updates take `&mut self`: one owner sends them, in order. To update from another
/// thread or task, move the sender there.
///
/// Dropping it shuts down the connection's sending side: the server keeps streaming to
/// the [`Receiver`].
///
/// # Examples
///
/// ```ignore
/// let mut subscription = Subscription::new();
/// let wallets = subscription.address_list([W1, W2]);
/// let usdc_rule = subscription.account_rule(
///     token_account().mint_is_one_of([USDC]).token_owner_is_one_of(&wallets),
/// );
/// let (mut sender, _receiver) = connection.join(subscription).await?;
///
/// let mut change = sender.change_filter();
/// change.add_addresses(&wallets, [W3]);
/// change.remove_rule(usdc_rule);
/// let request = change.send()?;
/// // Every event after the receiver's `Message::FilterUpdated(request)` uses the new rules.
/// ```
pub struct Sender {
    /// The connection's share of its slot.
    conn: ConnRef,
    /// The ring of changes the IO thread takes.
    outbound: ring::Producer<Outgoing>,
    /// The join's answer.
    joined: Joined,
    /// The session's id counters, continued from the subscription's.
    ids: SessionIds,
}

impl fmt::Debug for Sender {
    /// Prints the session's [`Joined`] and the last request id sent.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("joined", &self.joined)
            .field("ids", &self.ids)
            .finish_non_exhaustive()
    }
}

impl Sender {
    /// Returns what the server said when it accepted the join.
    ///
    /// # Returns
    ///
    /// The session's [`Joined`].
    pub fn joined(&self) -> &Joined {
        &self.joined
    }

    /// Starts a change to the session's rules and address lists, applied as a whole once
    /// sent. It assigns the ids of the rules and lists it adds, and its
    /// [`send`](FilterChange::send) returns at once: the runtime encodes and sends the
    /// change.
    ///
    /// # Returns
    ///
    /// An empty change. Its `send` returns the change's [`RequestId`]: the
    /// [`Message::FilterUpdated`] carrying it marks where the change takes effect in the
    /// stream. It fails with [`UpdateError::TooLarge`] past [`MAX_KEYS`],
    /// [`UpdateError::Full`] if too many changes wait to be sent already, and
    /// [`UpdateError::Closed`] once the session has ended. A refused change takes no
    /// request id.
    pub fn change_filter(&mut self) -> FilterChange<'_, Self> {
        FilterChange::new(self)
    }
}

impl ChangeSender for Sender {
    type Error = UpdateError;

    /// Returns the session's id counters.
    ///
    /// # Returns
    ///
    /// The counters a change assigns its ids from.
    fn ids(&mut self) -> &mut SessionIds {
        &mut self.ids
    }

    /// Queues a change for the runtime to encode and send.
    ///
    /// # Arguments
    ///
    /// * `request` - The change, its request id assigned.
    ///
    /// # Returns
    ///
    /// `Ok(())` once queued.
    ///
    /// # Errors
    ///
    /// As [`Sender::change_filter`] says.
    fn send_change(&mut self, request: FilterChangeRequest) -> Result<(), UpdateError> {
        if self.conn.shared().is_closed() {
            return Err(UpdateError::Closed);
        }
        let keys = request.address_count();
        if keys > MAX_KEYS {
            return Err(UpdateError::TooLarge {
                keys,
                max: MAX_KEYS,
            });
        }
        if self.outbound.push(Outgoing::Update(request)).is_err() {
            return Err(UpdateError::Full {
                capacity: UPDATE_QUEUE,
            });
        }
        self.conn.ask_outbound();
        Ok(())
    }
}

impl Drop for Sender {
    /// Shuts down the connection's sending side, once what is queued is written: the
    /// receiver keeps receiving.
    fn drop(&mut self) {
        self.conn.ask_finish();
    }
}

/// The half of a session that receives its messages.
///
/// The runtime reads the connection and holds its frames for this half;
/// [`Receiver::recv_into_extend`] appends every ready one, up to a limit, to a container the
/// caller owns, [`Receiver::recv_into_slice`] moves them into a slice of [`MaybeUninit`], and
/// [`Receiver::try_recv`] takes the next, each made an event in the buffer its allocator
/// `A` handed out. It is [`Send`] and `'static`, not [`Sync`]: one task receives. A receiver
/// that falls behind by the client's receive queue stops the runtime reading its
/// connection until it catches up.
///
/// Dropping it ends the session and closes the connection.
///
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<excelsior_client::Receiver>();
/// ```
///
/// # Examples
///
/// ```ignore
/// let mut subscription = Subscription::new();
/// subscription.block_meta();
/// let (_sender, mut receiver) = connection.join(subscription).await?;
/// let mut messages = Vec::with_capacity(64);
/// loop {
///     receiver.recv_into_extend(&mut messages, 64).await?;
///     for message in messages.drain(..) {
///         match message {
///             Message::Event(event) => handle(event),
///             Message::FilterUpdated(request) => log::info!("{request:?} applies from here"),
///         }
///     }
/// }
///
/// // Or into storage of the caller's own, never dropped for it:
/// let mut messages = [const { MaybeUninit::<Message>::uninit() }; 64];
/// let taken = receiver.recv_into_slice(&mut messages).await?;
/// for message in &mut messages[..taken] {
///     // SAFETY: `recv_into_slice` initialized the first `taken` elements; each is read once.
///     handle_message(unsafe { message.assume_init_read() });
/// }
///
/// // Or busy-polling, one message at a time, never waiting:
/// while let Some(message) = receiver.try_recv()? {
///     handle_message(message);
/// }
/// ```
pub struct Receiver<A: PayloadAllocator = HeapAllocator> {
    /// The connection's share of its slot.
    conn: ConnRef,
    /// The frames the IO thread delivers.
    frames: ring::Consumer<Delivery>,
    /// Why the session ended, set after its last frame.
    ended: oneshot::Receiver<End>,
    /// Where the receiver stands with the session's end.
    ending: Ending,
    /// The join's answer.
    joined: Joined,
    /// What this receiver has returned so far.
    stats: ReceiverStats,
    /// The allocator's type, whose `into_buf` makes the events.
    allocator: PhantomData<fn() -> A>,
    /// Not `Sync`: one task receives.
    unsync: PhantomData<Cell<()>>,
}

/// What a [`Receiver`] has returned so far, counted as each message is returned:
/// [`Receiver::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiverStats {
    /// Events returned.
    pub events: u64,
    /// The bytes those events' frames took on the wire: each frame's 8-byte header and
    /// its payload as the server sent it, compressed if it came compressed, after TLS
    /// opened it. A frame that carries no event (the session's bookkeeping,
    /// [`Message::FilterUpdated`], the end) counts in none.
    pub event_wire_bytes: u64,
    /// [`Message::FilterUpdated`] messages returned.
    pub filter_updates: u64,
}

/// Where a [`Receiver`] stands with its session's end.
enum Ending {
    /// The end hasn't arrived.
    Running,
    /// The end, taken out of `ended`, while frames delivered before it remain.
    Arrived(End),
    /// The session ended while a batch already held messages: the batch returned them,
    /// and the next receive returns this.
    Held(RecvError),
    /// The end was returned.
    Returned,
}

impl<A: PayloadAllocator> fmt::Debug for Receiver<A> {
    /// Prints the session's [`Joined`], and whether the session has ended.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receiver")
            .field("joined", &self.joined)
            .field(
                "ended",
                &matches!(self.ending, Ending::Held(_) | Ending::Returned),
            )
            .finish_non_exhaustive()
    }
}

impl<A: PayloadAllocator> Receiver<A> {
    /// Returns what the server said when it accepted the join.
    ///
    /// # Returns
    ///
    /// The session's [`Joined`].
    pub fn joined(&self) -> &Joined {
        &self.joined
    }

    /// This session's id, [`Joined::session_id`]: log it with every error and panic
    /// about the session, and quote it when asking your RPC provider for support. Copy it
    /// before moving the receiver into a task, so a panic handler can still name it.
    pub fn session_id(&self) -> Uuid {
        self.joined.session_id
    }

    /// Returns what this receiver has returned so far. A receive changes it by exactly
    /// the messages it returns, so the difference around [`Receiver::try_recv`] is one
    /// message's share.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let before = receiver.stats().event_wire_bytes;
    /// if let Some(Message::Event(event)) = receiver.try_recv()? {
    ///     let wire_bytes = receiver.stats().event_wire_bytes - before;
    ///     charge(&event, wire_bytes);
    /// }
    /// ```
    pub fn stats(&self) -> ReceiverStats {
        self.stats
    }

    /// Waits until at least one message is ready, then moves every ready message, up to
    /// `messages.len()`, into the front of `messages` without waiting again; the future
    /// returns how many it moved, `n`, at least 1.
    ///
    /// For callers that manage their own [`MaybeUninit`] storage; [`Receiver::recv_into_extend`]
    /// is the safe default. Elements `0..n` are initialized and the caller owns them: read
    /// each exactly once, with [`MaybeUninit::assume_init_read`]. [`MaybeUninit`] never drops what it holds,
    /// so a message left unread keeps its buffer from the allocator for good. Elements
    /// past `n` are untouched. An empty `messages` returns `Ok(0)` at once, and takes
    /// nothing. A slice at least as long as the receive queue
    /// ([`ClientBuilder::receive_queue`](crate::ClientBuilder::receive_queue), rounded up
    /// to a power of two) takes every frame queued for this receiver in one call; a frame
    /// the runtime read while that queue was full arrives on the next receive.
    ///
    /// # Errors
    ///
    /// The future returns why the session ended, once, after every message before the
    /// end: [`RecvError::Terminated`], [`RecvError::Io`], [`RecvError::Protocol`], or
    /// [`RecvError::Alloc`] if the allocator had no room for a payload. An end found
    /// after this call moved messages waits for the next receive: this one returns
    /// `Ok(n)` for them. What a receive after the end returns is unspecified: today it's
    /// [`RecvError::Closed`].
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let mut messages = [const { MaybeUninit::<Message>::uninit() }; 64];
    /// loop {
    ///     let taken = receiver.recv_into_slice(&mut messages).await?;
    ///     for message in &mut messages[..taken] {
    ///         // SAFETY: `recv_into_slice` initialized the first `taken` elements; each is read once.
    ///         handle(unsafe { message.assume_init_read() });
    ///     }
    /// }
    /// ```
    pub fn recv_into_slice<'b>(
        &'b mut self,
        messages: &'b mut [MaybeUninit<Message<A::Buf>>],
    ) -> impl Future<Output = Result<usize, RecvError>> + 'b {
        poll_fn(move |cx| {
            let limit = messages.len();
            self.poll_batch(cx, limit, |ready| {
                // `ready` yields at most `limit` messages, one per element.
                for (element, message) in messages.iter_mut().zip(ready) {
                    element.write(message);
                }
            })
        })
    }

    /// Waits until at least one message is ready, then appends every ready message, up
    /// to `limit`, to `messages` in one [`Extend::extend`], without waiting again; the
    /// future returns how many it appended, at least 1.
    ///
    /// The safe default for receiving in batches: `messages` owns what it takes, so an
    /// early return or a panic drops the messages, and the allocator gets their buffers
    /// back. [`Receiver::recv_into_slice`] is for callers that manage their own [`MaybeUninit`]
    /// storage. What `messages` held already stays, before the new messages. This call
    /// allocates nothing itself: a [`Vec`] reused with room for `limit` never grows. A
    /// container that can't grow (an `ArrayVec` panics past its capacity) needs `limit`
    /// no larger than its remaining room. `limit == 0` returns `Ok(0)` at once, and
    /// takes nothing.
    ///
    /// # Errors
    ///
    /// As [`Receiver::recv_into_slice`]: an end found after this call appended messages waits for
    /// the next receive.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let mut messages = Vec::with_capacity(64);
    /// loop {
    ///     receiver.recv_into_extend(&mut messages, 64).await?;
    ///     for message in messages.drain(..) {
    ///         handle(message);
    ///     }
    /// }
    /// ```
    pub fn recv_into_extend<'b, E: Extend<Message<A::Buf>>>(
        &'b mut self,
        messages: &'b mut E,
        limit: usize,
    ) -> impl Future<Output = Result<usize, RecvError>> + 'b {
        poll_fn(move |cx| self.poll_batch(cx, limit, |ready| messages.extend(ready)))
    }

    /// Returns the next message if one is ready, without waiting: the busy-polling path,
    /// which registers no wake-up. `Ok(None)` if none has arrived.
    ///
    /// # Errors
    ///
    /// As [`Receiver::recv_into_slice`].
    pub fn try_recv(&mut self) -> Result<Option<Message<A::Buf>>, RecvError> {
        self.next_ready()
    }

    /// Hands `sink` the ready messages, up to `limit`, or registers `cx` to be woken and
    /// returns pending when none is.
    fn poll_batch(
        &mut self,
        cx: &mut Context<'_>,
        limit: usize,
        mut sink: impl FnMut(&mut ReadyMessages<'_, A>),
    ) -> Poll<Result<usize, RecvError>> {
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut registered = false;
        loop {
            match self.take_ready(limit, &mut sink) {
                Ok(0) if !registered => {
                    // Then look again: a frame pushed before the registration found no
                    // waker to wake.
                    self.conn.shared().receiver.register(cx.waker());
                    registered = true;
                }
                Ok(0) => return Poll::Pending,
                ready => return Poll::Ready(ready),
            }
        }
    }

    /// Hands `sink` the ready messages, up to `limit`, and returns how many it took; 0
    /// when none is ready.
    ///
    /// # Errors
    ///
    /// As [`Receiver::recv_into_slice`], only when `sink` took no message: otherwise the error is
    /// held in `ending` for the next receive.
    fn take_ready(
        &mut self,
        limit: usize,
        sink: impl FnOnce(&mut ReadyMessages<'_, A>),
    ) -> Result<usize, RecvError> {
        let mut ready = ReadyMessages {
            receiver: self,
            left: limit,
            taken: 0,
            error: None,
        };
        sink(&mut ready);
        match ready.error {
            Some(error) => Err(error),
            None => Ok(ready.taken),
        }
    }

    /// Takes the next message: a frame from the ring, or the end once the ring is empty.
    /// `Ok(None)` when neither is there.
    ///
    /// # Errors
    ///
    /// As [`Receiver::recv_into_slice`].
    fn next_ready(&mut self) -> Result<Option<Message<A::Buf>>, RecvError> {
        match mem::replace(&mut self.ending, Ending::Returned) {
            Ending::Returned => return Err(RecvError::Closed),
            Ending::Held(error) => return Err(error),
            running_or_arrived => self.ending = running_or_arrived,
        }
        loop {
            let popped = self.frames.pop();
            if popped.resume {
                self.conn.ask_resume();
            }
            if let Some(delivery) = popped.value {
                return self.message(delivery).map(Some);
            }
            // The ring is empty: the end comes once everything before it was taken.
            match mem::replace(&mut self.ending, Ending::Returned) {
                Ending::Running => match self.ended.try_recv() {
                    Ok(Some(end)) => {
                        // Frames pushed before the end are visible now: take them first.
                        self.ending = Ending::Arrived(end);
                    }
                    Ok(None) => {
                        self.ending = Ending::Running;
                        return Ok(None);
                    }
                    Err(oneshot::Closed) => {
                        let stopped = io::Error::other("the connection's runtime stopped");
                        return Err(self.finish(End::Io(stopped)));
                    }
                },
                Ending::Arrived(end) => return Err(self.finish(end)),
                // This call returned at its start in either.
                Ending::Held(_) | Ending::Returned => {
                    unreachable!("a receive past the end goes no further than its start")
                }
            }
        }
    }

    /// Makes a frame the IO thread delivered a message.
    ///
    /// # Errors
    ///
    /// [`RecvError::Protocol`] for an event that doesn't parse: the session ends.
    fn message(&mut self, delivery: Delivery) -> Result<Message<A::Buf>, RecvError> {
        match delivery {
            Delivery::Event {
                ptr,
                range,
                wire_len,
            } => match decode::event::<A>(ptr, range) {
                Ok(event) => {
                    self.stats.events += 1;
                    self.stats.event_wire_bytes += u64::from(wire_len);
                    Ok(Message::Event(event))
                }
                Err(e) => {
                    self.conn.ask_close();
                    let end = End::Protocol(e);
                    self.conn.counters().count_session_end(&end);
                    Err(self.finish(end))
                }
            },
            Delivery::FilterUpdated(id) => {
                self.stats.filter_updates += 1;
                Ok(Message::FilterUpdated(id))
            }
        }
    }

    /// Ends the session, as this receiver reports it, and returns the error the receive
    /// returns.
    fn finish(&mut self, end: End) -> RecvError {
        self.ending = Ending::Returned;
        self.conn.shared().close();
        end.into()
    }
}

/// The ready messages of one receive, at most `left` more: it ends at the first message
/// not ready yet, or at the session's end, which it keeps instead of yielding.
struct ReadyMessages<'r, A: PayloadAllocator> {
    receiver: &'r mut Receiver<A>,
    /// The messages it may yield still.
    left: usize,
    /// The messages it yielded.
    taken: usize,
    /// The session's end, found before any message: the receive's error.
    error: Option<RecvError>,
}

impl<A: PayloadAllocator> Iterator for ReadyMessages<'_, A> {
    type Item = Message<A::Buf>;

    fn next(&mut self) -> Option<Message<A::Buf>> {
        if self.left == 0 {
            return None;
        }
        match self.receiver.next_ready() {
            Ok(Some(message)) => {
                self.left -= 1;
                self.taken += 1;
                return Some(message);
            }
            Ok(None) => {}
            Err(error) if self.taken == 0 => self.error = Some(error),
            Err(error) => {
                // `next_ready` left `Returned`: the session is closed already, and the
                // messages before its end go out first.
                self.receiver.ending = Ending::Held(error);
            }
        }
        // Nothing more this receive: a later `next` must not wait for, nor take, more.
        self.left = 0;
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.left))
    }
}

impl<A: PayloadAllocator> Drop for Receiver<A> {
    /// Ends the session: the sender refuses changes, and the connection closes.
    fn drop(&mut self) {
        self.conn.shared().close();
        self.conn.ask_close();
    }
}
