//! A client for excelsior's event stream.
//!
//! ```no_run
//! use excelsior_client::{
//!     Client, Message, MioRuntime,
//!     filter::{Subscription, account},
//! };
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! const TOKEN_PROGRAM: [u8; 32] = [6; 32];
//!
//! let client = Client::builder().start(MioRuntime::default())?;
//!
//! let mut subscription = Subscription::new();
//! subscription.account_rule(account().owner_is_one_of([TOKEN_PROGRAM]));
//! subscription.block_meta();
//!
//! let connection = client.connect("127.0.0.1:7700").await?;
//! let (sender, mut receiver) = connection.join(subscription).await?;
//! println!("joined as {}", receiver.joined().session_id);
//!
//! let mut messages = Vec::with_capacity(64);
//! loop {
//!     receiver.recv_into_extend(&mut messages, 64).await?;
//!     for message in messages.drain(..) {
//!         match message {
//!             Message::Event(event) => println!("{event:?}"),
//!             Message::FilterUpdated(request) => println!("{request:?} applies from here"),
//!         }
//!     }
//! }
//! # }
//! ```
//!
//! [`Receiver::recv_into_extend`] waits for a message, then appends every ready one, up to its
//! limit, and returns how many: reuse the container, with room for the limit, and the
//! receive allocates nothing. [`Receiver::recv_into_slice`] does the same into a slice of
//! [`MaybeUninit`](std::mem::MaybeUninit), for a caller that manages that storage and
//! reads each message it returns exactly once. [`Receiver::try_recv`] takes one message
//! without waiting.
//!
//! A [`Subscription`] holds the rules a session joins with, from [`filter`]: an event
//! matches a kind's filter if any of its rules matches, and a rule if all its conditions
//! hold. [`Sender::change_filter`] changes them, rule by rule, and an [`AddressList`]
//! address by address.
//!
//! [`AddressList`]: filter::AddressList
//!
//! # Connecting over TLS, with a token
//!
//! A server that authenticates takes a token in the hello; one that listens for TLS needs
//! a `TlsConnector` (the `tls` feature, on by default). Connect by the name on the
//! server's certificate: the connector checks it against that name.
//!
//! ```no_run
//! use excelsior_client::{
//!     Client, MioRuntime, TlsConnector,
//!     filter::{Subscription, account},
//! };
//!
//! # #[cfg(feature = "tls")]
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! # const TOKEN_PROGRAM: [u8; 32] = [6; 32];
//! // Trust the system's certificate store; `TlsConnector::builder().ca_file(..)` adds a
//! // private CA instead, or as well.
//! let runtime = MioRuntime::new(TlsConnector::new()?);
//! let client = Client::builder()
//!     .token(std::env::var("EXCELSIOR_TOKEN").ok())
//!     .start(runtime)?;
//!
//! let mut subscription = Subscription::new();
//! subscription.account_rule(account().owner_is_one_of([TOKEN_PROGRAM]));
//! let connection = client.connect("stream.example.com:7700").await?;
//! let (sender, receiver) = connection.join(subscription).await?;
//! # Ok(())
//! # }
//! ```
//!
//! A wrong or missing token ends the join with [`JoinError::Terminated`] and
//! [`ErrorCode::Unauthenticated`]; a certificate that doesn't match the name fails the
//! connect.
//!
//! # Changing the rules
//!
//! Keep the ids [`Subscription`] hands out: a change replaces or removes a rule by its id,
//! and adds or removes a list's addresses by the list. A change applies as a whole, and
//! [`Message::FilterUpdated`] with its [`RequestId`] marks where it takes effect: every
//! event after it is matched with the new rules.
//!
//! ```no_run
//! use excelsior_client::{
//!     Client, Message, MioRuntime,
//!     filter::{Subscription, token_account},
//! };
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! # const USDC: [u8; 32] = [1; 32];
//! # const WALLET_A: [u8; 32] = [2; 32];
//! # const WALLET_B: [u8; 32] = [3; 32];
//! # let client = Client::builder().start(MioRuntime::default())?;
//! // The USDC accounts of a list of wallets.
//! let mut subscription = Subscription::new();
//! let wallets = subscription.address_list([WALLET_A]);
//! let usdc = subscription
//!     .account_rule(token_account().mint_is_one_of([USDC]).token_owner_is_one_of(&wallets));
//! let connection = client.connect("127.0.0.1:7700").await?;
//! let (mut sender, mut receiver) = connection.join(subscription).await?;
//!
//! // One more wallet, and every mint those wallets hold instead of USDC alone.
//! let mut change = sender.change_filter();
//! change.add_addresses(&wallets, [WALLET_B]);
//! change.replace_rule(usdc, token_account().token_owner_is_one_of(&wallets));
//! let request_id = change.send()?;
//!
//! let mut messages = Vec::with_capacity(64);
//! loop {
//!     receiver.recv_into_extend(&mut messages, 64).await?;
//!     for message in messages.drain(..) {
//!         match message {
//!             Message::FilterUpdated(id) if id == request_id => println!("new rules from here"),
//!             message => println!("{message:?}"),
//!         }
//!     }
//! }
//! # }
//! ```
//!
//! [`FilterChange::remove_rule`](filter::FilterChange::remove_rule) drops a rule, and
//! [`remove_addresses`](filter::FilterChange::remove_addresses) a list's addresses. A
//! list goes with the last rule that refers to it.
//!
//! # Transaction logs
//!
//! A transaction arrives without its log messages unless the session asks for them with
//! [`Subscription::fetch_log`]: the logs are about 40% of a transaction's bytes, so they
//! are off by default. The choice is fixed at the join, like the kinds: a
//! [`FilterChange`] can't turn it on or off, so join a new session to change it. It
//! applies to transaction events only, and does nothing without a transaction rule.
//!
//! ```no_run
//! use excelsior_client::{
//!     Client, Message, MioRuntime,
//!     filter::{Subscription, transaction},
//!     views::event::Payload,
//! };
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! # const JUPITER: [u8; 32] = [4; 32];
//! # let client = Client::builder().start(MioRuntime::default())?;
//! let mut subscription = Subscription::new();
//! subscription.transaction_rule(transaction().touches_one_of([JUPITER]));
//! subscription.fetch_log();
//!
//! let connection = client.connect("127.0.0.1:7700").await?;
//! let (_sender, mut receiver) = connection.join(subscription).await?;
//!
//! let mut messages = Vec::with_capacity(64);
//! loop {
//!     receiver.recv_into_extend(&mut messages, 64).await?;
//!     for message in messages.drain(..) {
//!         let Message::Event(event) = message else { continue };
//!         let Some(Payload::Transaction(transaction)) = event.payload() else { continue };
//!         let Some(meta) = transaction.meta() else { continue };
//!         // Still `None` with `fetch_log` when the validator recorded no logs.
//!         let Some(logs) = meta.log_messages() else { continue };
//!         for line in logs.items_bytes() {
//!             println!("{}", String::from_utf8_lossy(line));
//!         }
//!     }
//! }
//! # }
//! ```
//!
//! [`items`](views::LogMessages::items) gives each line as a `&str` instead, or the
//! [`Utf8Error`](core::str::Utf8Error) of one that isn't valid UTF-8.
//!
//! # Buffering a block from start to end
//!
//! The server sends a block's events as the validator processes them, then says where the
//! block ends. Each block, a bank, is one `bank_id`: key everything on it, since one slot
//! can have several banks (forks, and a block replayed again). For every bank you
//! receive:
//!
//! 1. `BankStarted` comes first. A session starts at a bank boundary: the first event it
//!    receives with a `bank_id` is a `BankStarted`.
//! 2. Then the bank's events that your filter matches, account writes, closed token
//!    accounts, transactions, entries, its `BlockMeta` and `BlockFooter`, in any order
//!    between kinds.
//! 3. Then the slot status `PROCESSED`: every event of the bank was sent, so the block is
//!    complete.
//! 4. Then `FINALIZED` once the block is final, or `BankDiscarded` if it never will be.
//!    `BankDiscarded` can also come before `PROCESSED`, and nothing of the bank follows
//!    it.
//!
//! Banks overlap: the next one can start before the last one's `PROCESSED`. A
//! `DeshredTransaction` has no `bank_id` and belongs to no bank.
//!
//! ```no_run
//! use std::collections::HashMap;
//!
//! use excelsior_client::{
//!     Event, Kind, Message, Subscription,
//!     views::{SlotStatusKind, event::Payload},
//! };
//!
//! /// Where an event puts its bank.
//! enum Step {
//!     Started(u64),
//!     Event(u64),
//!     Processed(u64),
//!     Finalized(u64),
//!     Discarded(u64),
//!     NoBank,
//! }
//!
//! fn step(event: &Event) -> Step {
//!     match event.payload() {
//!         Some(Payload::BankStarted(started)) => Step::Started(started.bank_id()),
//!         Some(Payload::SlotStatus(status)) => match status.status() {
//!             SlotStatusKind::Processed => Step::Processed(status.bank_id()),
//!             SlotStatusKind::Finalized => Step::Finalized(status.bank_id()),
//!             _ => Step::NoBank,
//!         },
//!         Some(Payload::BankDiscarded(discarded)) => Step::Discarded(discarded.bank_id()),
//!         Some(Payload::Account(account) | Payload::Program(account)) => {
//!             Step::Event(account.bank_id())
//!         }
//!         Some(Payload::Transaction(transaction)) => Step::Event(transaction.bank_id()),
//!         Some(Payload::Entry(entry)) => Step::Event(entry.bank_id()),
//!         Some(Payload::BlockMeta(meta)) => Step::Event(meta.bank_id()),
//!         Some(Payload::BlockFooter(footer)) => Step::Event(footer.bank_id()),
//!         Some(Payload::ProgramBuffer(buffer)) => Step::Event(buffer.bank_id()),
//!         Some(Payload::ClosedTokenAccount(close)) => Step::Event(close.bank_id()),
//!         // No bank, or a kind this client predates.
//!         Some(Payload::DeshredTransaction(_)) | None => Step::NoBank,
//!     }
//! }
//!
//! # async fn run(client: excelsior_client::Client) -> Result<(), Box<dyn std::error::Error>> {
//! let subscription = Subscription::every([Kind::Transaction, Kind::BlockMeta]);
//! let connection = client.connect("127.0.0.1:7700").await?;
//! let (_sender, mut receiver) = connection.join(subscription).await?;
//!
//! // Banks still receiving events, and complete banks waiting to be final.
//! let mut open: HashMap<u64, Vec<Event>> = HashMap::new();
//! let mut complete: HashMap<u64, Vec<Event>> = HashMap::new();
//! let mut messages = Vec::with_capacity(64);
//! loop {
//!     receiver.recv_into_extend(&mut messages, 64).await?;
//!     for message in messages.drain(..) {
//!         let Message::Event(event) = message else { continue };
//!         match step(&event) {
//!             Step::Started(bank_id) => {
//!                 open.insert(bank_id, Vec::new());
//!             }
//!             Step::Event(bank_id) => {
//!                 if let Some(events) = open.get_mut(&bank_id) {
//!                     events.push(event);
//!                 }
//!             }
//!             Step::Processed(bank_id) => {
//!                 if let Some(events) = open.remove(&bank_id) {
//!                     // The whole block: act on it now, or wait for it to be final.
//!                     complete.insert(bank_id, events);
//!                 }
//!             }
//!             Step::Finalized(bank_id) => {
//!                 if let Some(events) = complete.remove(&bank_id) {
//!                     println!("block of bank {bank_id} is final: {} events", events.len());
//!                 }
//!             }
//!             Step::Discarded(bank_id) => {
//!                 open.remove(&bank_id);
//!                 complete.remove(&bank_id);
//!             }
//!             Step::NoBank => {}
//!         }
//!     }
//! }
//! # }
//! ```
//!
//! `step` reads the event's kind and bank before the event moves into a buffer: the
//! [`Payload`](views::event::Payload) borrows from the event. A buffered event keeps its
//! receive buffer until it is dropped. With a [`PoolAllocator`](alloc::PoolAllocator),
//! size the pool for every bank you hold: a session whose allocator runs out of room
//! ends.
//!
//! # The session id, for support
//!
//! Every session has an id of its own, a UUIDv7. It is what your RPC provider needs to
//! find out what happened to your session: log it with every error and every panic about
//! a session, and quote it when you ask for support.
//!
//! - **Once joined,** [`Receiver::session_id`] returns it ([`Joined::session_id`], which
//!   [`Sender::joined`] also gives). Log it at the join, with the server's version.
//! - **On a [`RecvError`] or an [`UpdateError`],** log it with the error: the error
//!   itself doesn't name the session.
//! - **On a panic,** whatever panics may no longer reach the receiver. Copy the id (a
//!   [`Uuid`](uuid::Uuid) is `Copy`) before you move the receiver into a thread or a
//!   task, and name it where you catch the panic or in your panic hook.
//! - **A refused join** ([`JoinError::Terminated`]) never got a `Joined`: its message
//!   starts with the session's id, as `0190e7a4-…: <reason>`. Log the whole error.
//! - **A join that failed before the server answered** ([`JoinError::Io`], or a failed
//!   [`Client::connect`]) has no id: log the server's address and the time.
//!
//! ```no_run
//! use excelsior_client::{Client, Kind, MioRuntime, Subscription};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! # let client = Client::builder().start(MioRuntime::default())?;
//! let connection = client.connect("127.0.0.1:7700").await?;
//! let (_sender, mut receiver) = match connection.join(Subscription::every([Kind::BlockMeta])).await {
//!     Ok(halves) => halves,
//!     Err(err) => {
//!         // A refusal's message starts with the session id.
//!         eprintln!("join failed: {err}");
//!         return Err(err.into());
//!     }
//! };
//! let session_id = receiver.session_id();
//! eprintln!("joined as session {session_id} ({})", receiver.joined().server_version);
//!
//! // The id is copied in: the thread can name it, and so can whoever sees it panic.
//! let consumer = std::thread::spawn(move || {
//!     futures_lite::future::block_on(async {
//!         let mut messages = Vec::with_capacity(64);
//!         loop {
//!             if let Err(err) = receiver.recv_into_extend(&mut messages, 64).await {
//!                 eprintln!("session {session_id}: {err}");
//!                 return;
//!             }
//!             messages.clear();
//!         }
//!     })
//! });
//! if consumer.join().is_err() {
//!     eprintln!("session {session_id}: the consumer panicked");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Performance: the receive queue and the IO thread on one core
//!
//! How Linux receives a TCP stream:
//!
//! - **The network card spreads packets over receive (rx) queues,** picking one by a hash
//!   of each flow's addresses and ports, so one connection always lands on one queue.
//! - **Each rx queue raises its own interrupt (IRQ),** handled on the core the IRQ's
//!   affinity names. That core then runs the driver and TCP on the packets (in a
//!   softirq), copies the data into the socket's buffer, and wakes the reader.
//! - **A reader on another core** is woken across cores, and reads data that sits in the
//!   other core's cache.
//!
//! At the bandwidth excelsior sends today, one rx queue and one core dedicated to it are
//! enough. Steer the server's connection to one rx queue, pin that queue's IRQ to a
//! core, and pin the client's IO thread, which does every socket's reads, to the same
//! core. The interrupt, TCP and the reads then share one core's cache, and the wakeup
//! never leaves it. Keep other work off that core.
//!
//! On the host, as root, for a server at `203.0.113.10:7700` received on `eth0`, its rx
//! queue 3 and core 3:
//!
//! ```sh
//! # Each rx queue's IRQ number; the names depend on the driver (eth0-TxRx-3, mlx5_comp3...).
//! grep eth0 /proc/interrupts
//! # Steer the server's packets to rx queue 3, on a card with ntuple filters.
//! ethtool -K eth0 ntuple on
//! ethtool -N eth0 flow-type tcp4 src-ip 203.0.113.10 src-port 7700 action 3
//! # Handle rx queue 3's IRQ (here 145) on core 3. irqbalance moves IRQs: stop it, or
//! # exclude this one.
//! echo 3 > /proc/irq/145/smp_affinity_list
//! # Leave TCP on that core: no packet steering (RPS) to other cores.
//! echo 0 > /sys/class/net/eth0/queues/rx-3/rps_cpus
//! ```
//!
//! Then pin the IO thread to core 3 with [`MioRuntimeBuilder::core`](rt::mio::MioRuntimeBuilder::core):
//!
//! ```no_run
//! use excelsior_client::{Client, MioRuntime, TcpConnector};
//!
//! # fn run() -> Result<(), Box<dyn std::error::Error>> {
//! // Core 3 handles the interrupt of the rx queue the server's packets arrive on.
//! let runtime = MioRuntime::builder(TcpConnector::new()).core(3).build();
//! let client = Client::builder().start(runtime)?;
//! # Ok(())
//! # }
//! ```
//!
//! Over TLS, build the runtime the same way on a `TlsConnector`:
//! `MioRuntime::builder(TlsConnector::new()?).core(3).build()`. Pinning works on Linux
//! only: on another platform, or for a core that doesn't exist,
//! [`start`](ClientBuilder::start) fails with [`StartError::Spawn`].
//!
//! ## A receive buffer of 16 MiB or more
//!
//! excelsior highly suggests a socket receive buffer (`SO_RCVBUF`) of at least 16 MiB.
//! The buffer holds what arrives while the application is busy, and TCP never has more
//! in flight than it has room for, so a connection's throughput is at most the buffer's
//! size divided by the round trip.
//!
//! The client asks for 32 MiB ([`DEFAULT_RECV_BUFFER`]), but Linux caps `SO_RCVBUF` at
//! `net.core.rmem_max`, 208 KiB by default. Past the cap, the client leaves the buffer to
//! the kernel's autotuning, which stops at 6 MiB by default, and logs a warning naming the
//! sysctl. Raise the cap to at least the size asked for:
//!
//! ```sh
//! # 32 MiB, the client's default; add it to /etc/sysctl.d/ to keep it after a reboot.
//! sysctl -w net.core.rmem_max=33554432
//! ```
//!
//! [`TcpConnector::recv_buffer`] asks for another size, here with the IO thread pinned
//! as above:
//!
//! ```no_run
//! use excelsior_client::{Client, MioRuntime, TcpConnector, alloc::ByteSize};
//!
//! # fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let net = TcpConnector::new().recv_buffer(Some(ByteSize::mib(16)));
//! let runtime = MioRuntime::builder(net).core(3).build();
//! let client = Client::builder().start(runtime)?;
//! # Ok(())
//! # }
//! ```
//!
//! Over TLS, pass the same `TcpConnector` to `TlsConnector::builder().net(..)`.
//!
//! # Quotas
//!
//! The server limits what one session may ask for. A join past a limit ends with
//! [`JoinError::Terminated`], a change past one ends the session with
//! [`RecvError::Terminated`]; each carries the [`ErrorCode`] that names the limit. The
//! defaults below are the server's; its operator may set others.
//!
//! | What | Default | Code |
//! |---|---|---|
//! | Addresses, counted once per condition that lists them: a list's addresses once per condition that refers to it | 4,000 | [`TooManyKeys`](ErrorCode::TooManyKeys) |
//! | Rules of one kind | 16 | [`TooManyRules`](ErrorCode::TooManyRules) |
//! | Conditions of one rule: a discriminated rule's anchor and discriminator take two, a token rule's program one | 8 | [`TooManyConditions`](ErrorCode::TooManyConditions) |
//! | Discriminators: once per owner a discriminated rule names, once per rule anchored by addresses | 16 | [`TooManyDiscriminators`](ErrorCode::TooManyDiscriminators) |
//! | Field offsets read in one discriminator's layout | 7 | [`TooManyOffsets`](ErrorCode::TooManyOffsets) |
//! | Filter changes in any one second | 10 | [`TooManyUpdates`](ErrorCode::TooManyUpdates) |
//!
//! A list shared by two rules counts twice, so put an address in one rule's condition
//! rather than repeating it. The library refuses only what can't fit one frame:
//! [`MAX_KEYS`] addresses in a join or a change ([`JoinError::TooLarge`],
//! [`UpdateError::TooLarge`]); the other limits are the server's to check.
//!
//! A [`Client`]'s runtime does every socket's work: [`MioRuntime`] reads each connection
//! on one IO thread of its own, into buffers the session's allocator hands out, hands
//! each [`Receiver`] its events through a queue, and writes what the senders queue. It
//! needs no async runtime, so the client's futures run on any executor, tokio's, smol's,
//! or a `block_on`. [`Receiver::try_recv`] receives without waiting, for a consumer that
//! busy-polls.
//!
//! **TLS.** A server's TLS listener takes a `TlsConnector` (the `tls` feature, on by
//! default): `MioRuntime::new(TlsConnector::new()?)`. It checks the server's certificate
//! against the name connected to, and trusts the system's certificate store unless told
//! otherwise. TLS runs in user space, on any kernel: rustls's handshake, then aws-lc's
//! AES-GCM, with VAES and AVX-512 where the CPU has them.
//!
//! [`Client::metrics`] reports what the runtime counts, as OpenTelemetry instruments of the
//! application's meter ([`metrics`]); a [`PoolAllocator`](alloc::PoolAllocator) reports
//! its buffers the same way. The `prost` feature, off by default, adds `ToProst`, which
//! decodes an event again into prost's owned types.

mod addr;
pub mod alloc;
mod client;
mod connection;
pub mod encode;
mod error;
pub mod metrics;
pub mod rt;
mod session;
mod sync;
#[cfg(test)]
mod test_alloc;
#[cfg(feature = "tls")]
mod tls;
#[cfg(feature = "prost")]
mod to_prost;

/// The rules, conditions and address lists a session subscribes with.
pub use excelsior_proto::rules as filter;
pub use excelsior_proto::{
    FilterChange, Key, Kind, Kinds, RequestId, Subscription, UPGRADEABLE_LOADER, program_addresses,
    program_data_address,
};
/// The schema's messages as protoview views: what an [`Event`]'s getters return.
pub use excelsior_protoview as views;
pub use excelsior_wire::{ErrorCode, PROTOCOL_VERSION};

#[cfg(feature = "tls")]
pub use self::rt::mio::{TlsConnector, TlsConnectorBuilder, TlsError};
#[cfg(feature = "prost")]
pub use self::to_prost::ToProst;
pub use self::{
    addr::{InvalidAddress, ServerAddr, ToServerAddr},
    client::{CLIENT_NAME, Client, ClientBuilder, DEFAULT_RECEIVE_QUEUE, IntoToken},
    connection::{Connection, Event, Joined, MAX_KEYS, Message, Receiver, ReceiverStats, Sender},
    error::{
        AllocError, ConnectError, JoinError, ProtocolError, RecvError, StartError, UpdateError,
    },
    rt::mio::{
        DEFAULT_KEEPALIVE_IDLE, DEFAULT_RECV_BUFFER, DEFAULT_THREAD_NAME, MioRuntime, TcpConnector,
        io_thread::{
            DEFAULT_CONNECT_TIMEOUT, DEFAULT_JOIN_TIMEOUT, DEFAULT_MAX_CONNECTIONS,
            MAX_CONNECTIONS_LIMIT,
        },
    },
};
