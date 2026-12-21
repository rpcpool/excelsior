//! `Client`: how its connections identify themselves, what it refuses before starting,
//! the connections it opens, and the allocator and encoder it can be given.

mod support;
use support::subscription_of;

use std::{
    io,
    ops::Range,
    ptr::NonNull,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use excelsior_client::{
    Client, ConnectError, Connection, ErrorCode, JoinError, Kind, Message, Receiver, RecvError,
    Sender, StartError, UpdateError,
    alloc::{AllocError, BoxBuf, BufPtr, BufVTable, HeapAllocator, PayloadAllocator},
    encode::{ClientMessage, ClientMessageEncoder, ProstEncoder},
};
use protoview::SharedBytes;
use support::{
    FakeServer, HelloSeen, TestRuntime, connect, end_of, next, next_slot, script, session,
    session_on, session_with, within,
};

/// Starting a client connects nothing.
fn start_connects_nothing<R: TestRuntime>() {
    let server = FakeServer::bind();
    let _client = server.client::<R>();
    assert!(!server.has_connection());
}

/// A connection opens with the preamble and a hello carrying the library's name and the
/// token.
fn connect_sends_the_preamble_and_the_hello<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder().token("secret")).expect("start");

    let _connection = connect(&client, &server);
    let mut end = server.accept();
    assert_eq!(&end.read_preamble(), b"EXC1");
    assert_eq!(
        end.read_hello(),
        HelloSeen {
            protocol_version: 1,
            token: "secret".into(),
            client_name: excelsior_client::CLIENT_NAME.into(),
        }
    );
}

/// The hello names the library, its version and its language, and without a token
/// carries an empty one.
fn defaults_name_the_library_with_no_token<R: TestRuntime>() {
    let server = FakeServer::bind();
    let _connection = connect(&server.client::<R>(), &server);

    assert_eq!(
        server.accept().read_opening(),
        HelloSeen {
            protocol_version: 1,
            token: String::new(),
            client_name: concat!("excelsior-client/", env!("CARGO_PKG_VERSION"), " (rust)").into(),
        }
    );
}

/// Opens a connection on a client built by `build`, and reads its hello.
///
/// # Arguments
///
/// * `server` - The server.
/// * `build` - Sets the builder up.
///
/// # Returns
///
/// What the hello said.
fn hello_of<R: TestRuntime>(
    server: &FakeServer,
    build: impl FnOnce(excelsior_client::ClientBuilder) -> excelsior_client::ClientBuilder,
) -> HelloSeen {
    let client = R::start(build(Client::builder())).expect("start");
    let _connection = connect(&client, server);
    server.accept().read_opening()
}

/// `token(None)` sends no token, and clears one set before.
fn token_none_sends_no_token<R: TestRuntime>() {
    let server = FakeServer::bind();
    assert_eq!(
        hello_of::<R>(&server, |b| b.token("secret").token(None)).token,
        ""
    );
}

/// A token that may or may not be configured passes through as an `Option<String>`.
fn token_takes_an_optional_string<R: TestRuntime>() {
    for (configured, sent) in [(Some("secret".to_owned()), "secret"), (None, "")] {
        let server = FakeServer::bind();
        assert_eq!(hello_of::<R>(&server, |b| b.token(configured)).token, sent);
    }
}

/// A token of 128 bytes is accepted; 129 is refused before anything connects.
fn token_limit_is_inclusive<R: TestRuntime>() {
    let server = FakeServer::bind();
    // The hello's limit, 128 bytes (PROTOCOL.md, "The hello frame").
    let token = "t".repeat(128);
    assert_eq!(
        hello_of::<R>(&server, |b| b.token(token.clone())).token,
        token
    );

    let result = R::start(Client::builder().token("t".repeat(129)));
    assert!(
        matches!(result, Err(StartError::TokenTooLong { len: 129, max: 128 })),
        "{result:?}"
    );
    assert!(!server.has_connection());
}

/// `connect` takes anything `std`'s `ToSocketAddrs` takes: an address as text, or a host
/// and a port.
fn connect_takes_an_address_as_text_or_a_host_and_port<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let port = server.addr().port();

    let _first = within(client.connect(format!("127.0.0.1:{port}"))).expect("connect");
    assert_eq!(&server.accept().read_preamble(), b"EXC1");
    let _second = within(client.connect(("127.0.0.1", port))).expect("connect");
    assert_eq!(&server.accept().read_preamble(), b"EXC1");
}

/// A name is resolved, and its addresses tried in turn until one connects: `localhost`
/// reaches a server listening on IPv4 only, even where it resolves to `::1` first.
fn a_name_connects_through_whichever_address_listens<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();

    let _connection = within(client.connect(("localhost", server.addr().port()))).expect("connect");
    assert_eq!(&server.accept().read_preamble(), b"EXC1");
}

/// A name that doesn't resolve fails `connect` as a resolution failure, not a refused
/// connection. `.invalid` never resolves (RFC 6761).
fn a_name_that_does_not_resolve_fails_to_resolve<R: TestRuntime>() {
    let client = FakeServer::bind().client::<R>();
    let result = within(client.connect("excelsior.invalid:7700"));
    assert!(
        matches!(result, Err(ConnectError::Resolve(_))),
        "{result:?}"
    );
}

/// A string that names no address fails `connect` before anything connects, saying why.
fn an_invalid_address_fails_before_connecting<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    match within(client.connect("127.0.0.1")) {
        Err(ConnectError::InvalidAddress(e)) => assert_eq!(e.reason(), "no port"),
        other => panic!("expected an invalid address, got {other:?}"),
    }
    assert!(!server.has_connection());
}

/// `connect` reaches a server on a Unix socket, named as `unix:<path>` or by its path.
fn connect_takes_a_unix_socket<R: TestRuntime>() {
    let server = FakeServer::bind_unix();
    let client = server.client::<R>();

    let named = format!("unix:{}", server.path().display());
    let _first = within(client.connect(named)).expect("connect");
    assert_eq!(&server.accept().read_preamble(), b"EXC1");
    let _second = within(client.connect(server.path())).expect("connect");
    assert_eq!(&server.accept().read_preamble(), b"EXC1");
}

/// A Unix socket that doesn't exist fails `connect` as a connection failure.
fn a_missing_unix_socket_fails_to_connect<R: TestRuntime>() {
    let client = FakeServer::bind().client::<R>();
    let missing = std::env::temp_dir().join("excelsior-client-test-missing.sock");
    match within(client.connect(missing.as_path())) {
        Err(ConnectError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        other => panic!("expected a connection failure, got {other:?}"),
    }
}

/// A whole session runs over a Unix socket: join, events, filter updates.
fn a_session_runs_over_a_unix_socket<R: TestRuntime>() {
    let server = FakeServer::bind_unix();
    let client = server.client::<R>();
    let (mut sender, mut receiver, mut end) = session(&server, &client);

    end.send_slot(1);
    assert_eq!(next_slot(&mut receiver), 1);
    let request = sender.change_filter().send().expect("update");
    assert_eq!(end.read_update().request_id, request.get());
}

/// A connection that can't be opened fails `connect` as a connection failure, not a
/// resolution one: the address resolved.
fn a_refused_connection_fails_connect<R: TestRuntime>() {
    let closed = FakeServer::bind().addr(); // dropped: nothing listens there any more
    let client = R::start(Client::builder()).expect("start");

    match within(client.connect(closed)) {
        Err(ConnectError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused),
        Err(other) => panic!("a refused connection, not {other:?}"),
        Ok(_) => panic!("connected to a closed port"),
    }
}

/// One client connects to two servers at once: the address is each connection's, not the
/// client's.
fn one_client_connects_to_two_servers<R: TestRuntime>() {
    let (first, second) = (FakeServer::bind(), FakeServer::bind());
    let client = first.client::<R>();
    let (_s1, mut r1, mut e1) = session(&first, &client);
    let (_s2, mut r2, mut e2) = session(&second, &client);

    e1.send_slot(1);
    e2.send_slot(2);
    assert_eq!(next_slot(&mut r2), 2);
    assert_eq!(next_slot(&mut r1), 1);
}

/// One client holds two sessions at once, each with its own kinds and its own stream.
fn one_client_holds_two_sessions_at_once<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_sa, mut ra, mut ea, join_a) =
        session_with(&server, &client, subscription_of([Kind::BlockMeta]));
    let (_sb, mut rb, mut eb, join_b) = session_with(
        &server,
        &client,
        subscription_of([Kind::Entry, Kind::BlockMeta]),
    );
    assert!(join_a.subscription.expect("a subscription").block_meta);
    assert!(join_b.subscription.expect("a subscription").entry);

    ea.send_slot(1);
    eb.send_slot(2);
    ea.send_slot(3);
    assert_eq!(next_slot(&mut rb), 2);
    assert_eq!(next_slot(&mut ra), 1);
    assert_eq!(next_slot(&mut ra), 3);
}

/// A session that ended is replaced by connecting again on the same client.
fn a_session_that_ended_is_replaced_by_connecting_again<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session(&server, &client);
    e.send_terminal(ErrorCode::Shutdown, "restarting");
    assert!(matches!(end_of(&mut r), RecvError::Terminated { .. }));

    let (_s, mut r, mut e) = session(&server, &client);
    e.send_slot(9);
    assert_eq!(next_slot(&mut r), 9);
}

/// A session whose receiver isn't read doesn't hold up another session of the client.
fn an_unread_session_doesnt_hold_up_another<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_sa, unread, ea, _) = session_with(&server, &client, subscription_of([Kind::BlockMeta]));
    let (_sb, mut rb, mut eb) = session(&server, &client);

    let flood = script(ea, |ea| {
        let mut slot = 0;
        while slot < 100_000 && ea.try_send_slot(slot) {
            slot += 1;
        }
    });
    for slot in 0..10 {
        eb.send_slot(slot);
        assert_eq!(next_slot(&mut rb), slot);
    }

    drop(unread);
    flood
        .join()
        .expect("the flood ends once the session closes");
}

/// The client and its handles can be shared across threads and tasks, and its futures
/// can be spawned on a multi-threaded executor.
fn handles_and_futures_are_send<R: TestRuntime>() {
    fn send_sync<T: Send + Sync>() {}
    fn send<T: Send>() {}
    fn send_value<T: Send>(_: &T) {}
    send_sync::<Client>();
    send_sync::<Sender>();
    send::<Connection>();
    send::<Receiver>();

    let server = FakeServer::bind();
    let client = server.client::<R>();
    send_value(&client.connect(server.addr()));
}

/// A payload allocator that records each request and counts the buffers still alive.
#[derive(Clone, Default)]
struct CountingAllocator {
    /// The length of every buffer asked for, in order.
    requests: Arc<Mutex<Vec<usize>>>,
    /// Buffers handed out and not given back yet.
    live: Arc<AtomicUsize>,
}

/// What a [`CountingAllocator`] buffer's handle points at: the counter to decrement once
/// the bytes come back.
#[derive(Debug)]
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Gives back a [`CountingAllocator`] buffer the runtime dropped unconverted.
static COUNTED: BufVTable = BufVTable {
    release: |ptr, len, id| {
        // SAFETY: `ptr` and `len` are the box `alloc` leaked, `id` the `Live` it leaked,
        // each given back once.
        unsafe {
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                ptr.as_ptr(),
                len,
            )));
            drop(Box::from_raw(id as *mut Live));
        }
    },
};

/// A [`CountingAllocator`]'s buffer, filled: a box, the part of it shown, and the count it
/// leaves on drop.
#[derive(Debug)]
struct CountedBuf {
    /// The memory.
    bytes: Box<[u8]>,
    /// The part shown.
    range: Range<usize>,
    /// Decrements the count on drop.
    _live: Live,
}

impl AsRef<[u8]> for CountedBuf {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[self.range.clone()]
    }
}

impl PayloadAllocator for CountingAllocator {
    type Buf = CountedBuf;

    fn name(&self) -> String {
        "counting".to_owned()
    }

    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        self.requests.lock().unwrap().push(len);
        self.live.fetch_add(1, Ordering::Relaxed);
        let bytes = Box::leak(vec![0u8; len].into_boxed_slice());
        let live = Box::into_raw(Box::new(Live(Arc::clone(&self.live))));
        // SAFETY: the bytes are leaked, this buffer's alone; `COUNTED` frees them and the
        // `Live` once, from any thread.
        Ok(unsafe {
            BufPtr::from_raw_parts(NonNull::from(bytes).cast(), len, live as usize, &COUNTED)
        })
    }

    fn into_buf(ptr: BufPtr, range: Range<usize>) -> CountedBuf {
        let (ptr, len, id) = ptr.into_raw_parts();
        // SAFETY: the parts `alloc` made, taken back once: the box and the `Live` it leaked.
        let (bytes, live) = unsafe {
            (
                Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr.as_ptr(), len)),
                Box::from_raw(id as *mut Live),
            )
        };
        assert!(range.end <= bytes.len(), "into_buf past the end");
        CountedBuf {
            bytes,
            range,
            _live: *live,
        }
    }
}

/// A slot of a [`SlotPool`]: its references, how often it came back, and its bytes.
#[derive(Debug)]
struct Slot {
    /// References alive.
    count: AtomicUsize,
    /// Times its last reference was given back: 1 once back, never more.
    returned: AtomicUsize,
    /// The bytes' first, leaked: written through the `BufPtr`, then only read.
    bytes: NonNull<u8>,
    /// How many.
    len: usize,
}

// SAFETY: `bytes` is written only through the one `BufPtr` over it, before any `SlotRef`
// reads it; the counts are atomics.
unsafe impl Send for Slot {}

// SAFETY: as for `Send`.
unsafe impl Sync for Slot {}

impl Slot {
    /// Gives back one reference to the slot.
    fn release(&self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.returned.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Gives back a [`SlotPool`] slot the runtime dropped unconverted.
static SLOT: BufVTable = BufVTable {
    // SAFETY: `id` is a leaked `Slot`'s address.
    release: |_, _, id| unsafe { (*(id as *const Slot)).release() },
};

/// One reference to a [`SlotPool`] slot, over part of its bytes: the count lives in the
/// slot, as a real pool's would.
#[derive(Debug)]
struct SlotRef {
    /// The slot.
    slot: &'static Slot,
    /// The part shown.
    range: Range<usize>,
}

impl AsRef<[u8]> for SlotRef {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: the slot's bytes are leaked, written before this reference existed, and
        // only read since.
        let bytes = unsafe { std::slice::from_raw_parts(self.slot.bytes.as_ptr(), self.slot.len) };
        &bytes[self.range.clone()]
    }
}

impl SharedBytes for SlotRef {
    fn subslice(&self, range: Range<usize>) -> Self {
        let _ = &self.as_ref()[range.clone()];
        self.slot.count.fetch_add(1, Ordering::Relaxed);
        let start = self.range.start;
        Self {
            slot: self.slot,
            range: start + range.start..start + range.end,
        }
    }
}

impl Drop for SlotRef {
    fn drop(&mut self) {
        self.slot.release();
    }
}

/// A pool handing out counted slots with its own buffer types. Its slots are leaked, so a
/// test can check each came back exactly once.
#[derive(Clone, Default)]
struct SlotPool {
    /// Every slot handed out, in order.
    slots: Arc<Mutex<Vec<&'static Slot>>>,
}

impl PayloadAllocator for SlotPool {
    type Buf = SlotRef;

    fn name(&self) -> String {
        "slot_pool".to_owned()
    }

    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        let bytes = NonNull::from(Box::leak(vec![0u8; len].into_boxed_slice())).cast();
        let slot: &'static Slot = Box::leak(Box::new(Slot {
            count: AtomicUsize::new(1),
            returned: AtomicUsize::new(0),
            bytes,
            len,
        }));
        self.slots.lock().unwrap().push(slot);
        // SAFETY: the bytes are leaked, written only through this buffer; `SLOT` gives the
        // slot's reference back once, from any thread.
        Ok(unsafe { BufPtr::from_raw_parts(bytes, len, slot as *const Slot as usize, &SLOT) })
    }

    fn into_buf(ptr: BufPtr, range: Range<usize>) -> SlotRef {
        let (_, len, id) = ptr.into_raw_parts();
        assert!(range.end <= len, "into_buf past the end");
        // SAFETY: `id` is a leaked `Slot`'s address; the reference moves to the `SlotRef`.
        SlotRef {
            slot: unsafe { &*(id as *const Slot) },
            range,
        }
    }
}

/// A pool's slots come back through its own buffer type, each exactly once, even when a
/// part of an event outlives the event: the part holds the slot.
fn a_pool_gets_every_slot_back_once<R: TestRuntime>() {
    use excelsior_client::views::event::PayloadOwned;
    let pool = SlotPool::default();
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session_on(&server, &client, pool.clone());
    e.send(account_event(b"kept"));

    let Message::Event(event) = next(&mut r) else {
        panic!("expected an event");
    };
    let Some(PayloadOwned::Account(account)) = event.payload_owned() else {
        panic!("expected an account");
    };
    drop(event);
    let slots = pool.slots.lock().unwrap().clone();
    assert_eq!(slots.len(), 2, "Joined's, then the event's");
    assert_eq!(
        slots[1].returned.load(Ordering::Relaxed),
        0,
        "the part holds it"
    );
    assert_eq!(account.data(), b"kept");

    drop(account);
    drop((r, _s));
    assert!(e.client_closed());
    for slot in slots {
        assert_eq!(slot.returned.load(Ordering::Relaxed), 1);
        assert_eq!(slot.count.load(Ordering::Relaxed), 0);
    }
}

/// An account event carrying `data`.
///
/// # Arguments
///
/// * `data` - The account's data.
///
/// # Returns
///
/// The message's kind, to send.
fn account_event(data: &[u8]) -> excelsior_prost::v1::server_message::Kind {
    excelsior_prost::v1::server_message::Kind::Event(excelsior_prost::v1::Event {
        payload: Some(excelsior_prost::v1::event::Payload::Account(
            excelsior_prost::v1::Account {
                slot: 9,
                data: data.to_vec(),
                pubkey: vec![1; 32],
                owner: vec![2; 32],
                ..excelsior_prost::v1::Account::default()
            },
        )),
    })
}

/// Returns the data of the account event a message must be, as borrowed views read it.
///
/// # Arguments
///
/// * `message` - The message.
///
/// # Returns
///
/// The account's data.
fn account_data<B: AsRef<[u8]>>(message: &Message<B>) -> Vec<u8> {
    use excelsior_client::views::event::Payload;
    let Message::Event(event) = message else {
        panic!("expected an event, got {message:?}");
    };
    match event.payload() {
        Some(Payload::Account(account)) => account.data().to_vec(),
        other => panic!("expected an account, got {other:?}"),
    }
}

/// A custom allocator gets one request per data frame, of the payload's exact length,
/// `Joined`'s included, and every buffer comes back once the messages read from it are
/// dropped.
fn a_payload_allocator_gets_one_buffer_per_payload<R: TestRuntime>() {
    let allocator = CountingAllocator::default();
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session_on(&server, &client, allocator.clone());
    let first = e.send_slot(7);
    let second = e.send_slot(8);

    let event = next(&mut r);
    assert_eq!(next_slot(&mut r), 8);
    let requests = allocator.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3, "Joined, then two events: {requests:?}");
    assert_eq!(requests[1..], [first, second]);

    drop(event);
    assert_eq!(allocator.live.load(Ordering::Relaxed), 0);
}

/// Buffers of messages never received come back when the receiver is dropped.
fn unreceived_payloads_are_given_back_when_the_receiver_drops<R: TestRuntime>() {
    let allocator = CountingAllocator::default();
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session_on(&server, &client, allocator.clone());
    e.send_slot(7);
    assert_eq!(next_slot(&mut r), 7);
    e.send_slot(8);
    e.send_slot(9);

    drop(r);
    assert!(e.client_closed());
    assert_eq!(allocator.live.load(Ordering::Relaxed), 0);
}

/// The default session reads its events in place, and they cross threads; so does its
/// receiver, which goes on reading on its new thread.
fn the_default_session_crosses_threads<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session(&server, &client);
    e.send(account_event(b"far"));
    e.send_slot(8);

    let message = next(&mut r);
    let data = std::thread::spawn(move || account_data(&message))
        .join()
        .expect("the reading thread");
    assert_eq!(data, b"far");

    let slot = std::thread::spawn(move || next_slot(&mut r))
        .join()
        .expect("the receiving thread");
    assert_eq!(slot, 8);
}

/// An allocator with room for a fixed number of payloads, refusing every one after.
struct BoundedAllocator {
    /// Payloads it still has room for.
    room: Arc<AtomicUsize>,
}

impl BoundedAllocator {
    /// Makes an allocator with room for `payloads` payloads.
    ///
    /// # Arguments
    ///
    /// * `payloads` - How many it hands out before refusing.
    ///
    /// # Returns
    ///
    /// The allocator.
    fn new(payloads: usize) -> Self {
        Self {
            room: Arc::new(AtomicUsize::new(payloads)),
        }
    }
}

impl PayloadAllocator for BoundedAllocator {
    type Buf = BoxBuf;

    fn name(&self) -> String {
        "bounded".to_owned()
    }

    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        self.room
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| AllocError::new(len))?;
        HeapAllocator.alloc(len)
    }

    fn into_buf(ptr: BufPtr, range: Range<usize>) -> BoxBuf {
        HeapAllocator::into_buf(ptr, range)
    }
}

/// An allocator with no room for `Joined` fails the join with its error, naming
/// `Joined`'s length, and the client closes the connection.
fn an_allocator_refusing_joined_fails_the_join<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let (sent, joined_len) = std::sync::mpsc::channel();
    let server_side = script(server.accept(), move |end| {
        end.read_opening();
        end.read_join();
        sent.send(end.send_joined()).expect("the test waits");
        assert!(end.client_closed());
    });

    let result =
        within(connection.join_with(BoundedAllocator::new(0), subscription_of([Kind::BlockMeta])));
    server_side.join().expect("the server's side");
    let joined_len = joined_len.recv().expect("Joined's length");
    match result {
        Err(JoinError::Alloc(e)) => assert_eq!(e.requested(), joined_len),
        other => panic!("expected the allocator's error, got {:?}", other.map(drop)),
    }
}

/// An allocator with no room for an event ends the session with its error, after every
/// message received before it; the client closes the connection, and every receive
/// after it is `Closed`.
fn an_allocator_refusing_an_event_ends_the_session<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    // Joined, then one event.
    let (_s, mut r, mut e) = session_on(&server, &client, BoundedAllocator::new(2));
    e.send_slot(7);
    let refused = e.send_slot(8);

    assert_eq!(next_slot(&mut r), 7);
    match end_of(&mut r) {
        RecvError::Alloc(error) => assert_eq!(error, AllocError::new(refused)),
        other => panic!("expected the allocator's error, got {other:?}"),
    }
    assert!(e.client_closed());
    assert!(matches!(r.try_recv(), Err(RecvError::Closed)));
}

/// An encoder that writes a marker per message instead of protobuf.
struct MarkerEncoder;

impl ClientMessageEncoder for MarkerEncoder {
    fn encode(&mut self, message: &ClientMessage<'_>, out: &mut Vec<u8>) {
        match message {
            ClientMessage::Join(join) => {
                out.extend_from_slice(b"join:");
                out.push(join.kinds().len() as u8);
            }
            ClientMessage::UpdateFilter(update) => {
                out.extend_from_slice(b"update:");
                out.extend_from_slice(&update.request_id.get().to_le_bytes());
            }
        }
    }
}

/// A custom encoder writes every message the client's connections send; the client
/// frames it.
fn an_encoder_writes_every_message<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder().encoder(MarkerEncoder)).expect("start");
    let connection = connect(&client, &server);
    let server_side = script(server.accept(), |end| {
        end.read_opening();
        assert_eq!(end.read_payload(), b"join:\x02");
        end.send_joined();
    });
    let (mut sender, _receiver) =
        within(connection.join(subscription_of([Kind::Account, Kind::Entry]))).expect("join");
    let mut end = server_side.join().expect("the server's side");

    let request = sender.change_filter().send().expect("update");
    let mut expected = b"update:".to_vec();
    expected.extend_from_slice(&request.get().to_le_bytes());
    assert_eq!(end.read_payload(), expected);
}

/// An encoder that holds the IO thread inside the first update's encoding until told to
/// go on: the sender's later changes then wait in its ring.
struct GateEncoder {
    /// Opened by the test.
    gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl ClientMessageEncoder for GateEncoder {
    fn encode(&mut self, message: &ClientMessage<'_>, out: &mut Vec<u8>) {
        if let ClientMessage::UpdateFilter(update) = message
            && update.request_id.get() == 1
        {
            let (open, opened) = &*self.gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = opened.wait(open).unwrap();
            }
        }
        ProstEncoder.encode(message, out);
    }
}

/// A sender holds at most 16 changes the runtime hasn't taken: one more is refused, takes
/// no request id, and the session carries on; once the runtime takes them, every change
/// is sent, in order.
fn a_full_update_queue_refuses_a_change<R: TestRuntime>() {
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let server = FakeServer::bind();
    let client = R::start(Client::builder().encoder(GateEncoder {
        gate: Arc::clone(&gate),
    }))
    .expect("start");
    let (mut s, mut r, mut e) = session(&server, &client);

    let first = s.change_filter().send().expect("update");
    assert_eq!(first.get(), 1);
    // The IO thread takes the first change, then waits inside its encoding; until it
    // has taken it, the ring may hold it too.
    let mut queued = 0;
    let refused = loop {
        match s.change_filter().send() {
            Ok(_) => queued += 1,
            Err(refused) => break refused,
        }
    };
    assert!(
        matches!(refused, UpdateError::Full { capacity: 16 }),
        "{refused:?}"
    );
    assert!((16..=17).contains(&(queued + 1)), "{queued} more queued");

    let (open, opened) = &*gate;
    *open.lock().unwrap() = true;
    opened.notify_all();
    for expected in 1..=queued + 1 {
        assert_eq!(e.read_update().request_id, expected);
    }
    let next = loop {
        // The runtime takes the queue as fast as it can now.
        if let Ok(next) = s.change_filter().send() {
            break next;
        }
        std::thread::yield_now();
    };
    assert_eq!(next.get(), queued + 2, "the refused change took no id");
    assert_eq!(e.read_update().request_id, next.get());
    e.send_slot(4);
    assert_eq!(next_slot(&mut r), 4);
}

/// A receiver whose queue fills stops the runtime reading its connection; once it
/// receives again, the runtime goes on, and every event arrives, in order, whatever the
/// queue's size.
fn a_full_receive_queue_holds_events_back_without_losing_any<R: TestRuntime>() {
    for queue in [1, 4] {
        let server = FakeServer::bind();
        let client = R::start(
            Client::builder().receive_queue(std::num::NonZeroUsize::new(queue).expect("non-zero")),
        )
        .expect("start");
        let (_s, mut r, e) = session(&server, &client);
        let flood = script(e, |e| {
            for slot in 0..5_000 {
                e.send_slot(slot);
            }
        });
        // Let the queue fill and the runtime park before receiving anything.
        std::thread::sleep(std::time::Duration::from_millis(20));
        for slot in 0..5_000 {
            assert_eq!(next_slot(&mut r), slot, "queue of {queue}");
        }
        flood.join().expect("the server's side");
    }
}

/// A session that ends while the runtime holds events back still delivers every event
/// before the end, then the end.
fn the_end_comes_after_the_events_held_back<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(
        Client::builder().receive_queue(std::num::NonZeroUsize::new(2).expect("non-zero")),
    )
    .expect("start");
    let (_s, mut r, mut e) = session(&server, &client);
    for slot in 0..10 {
        e.send_slot(slot);
    }
    e.send_terminal(ErrorCode::Shutdown, "restarting");
    std::thread::sleep(std::time::Duration::from_millis(20));
    for slot in 0..10 {
        assert_eq!(next_slot(&mut r), slot);
    }
    assert!(matches!(
        end_of(&mut r),
        RecvError::Terminated {
            code: ErrorCode::Shutdown,
            ..
        }
    ));
}

/// Dropping the client keeps its open sessions running.
fn dropping_the_client_keeps_its_sessions<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session(&server, &client);
    drop(client);

    e.send_slot(5);
    assert_eq!(next_slot(&mut r), 5);
}

runtime_tests!(
    a_pool_gets_every_slot_back_once,
    connect_takes_an_address_as_text_or_a_host_and_port,
    a_name_connects_through_whichever_address_listens,
    a_name_that_does_not_resolve_fails_to_resolve,
    an_invalid_address_fails_before_connecting,
    connect_takes_a_unix_socket,
    a_missing_unix_socket_fails_to_connect,
    a_session_runs_over_a_unix_socket,
    one_client_connects_to_two_servers,
    start_connects_nothing,
    connect_sends_the_preamble_and_the_hello,
    defaults_name_the_library_with_no_token,
    token_none_sends_no_token,
    token_takes_an_optional_string,
    token_limit_is_inclusive,
    a_refused_connection_fails_connect,
    one_client_holds_two_sessions_at_once,
    a_session_that_ended_is_replaced_by_connecting_again,
    an_unread_session_doesnt_hold_up_another,
    handles_and_futures_are_send,
    a_payload_allocator_gets_one_buffer_per_payload,
    unreceived_payloads_are_given_back_when_the_receiver_drops,
    the_default_session_crosses_threads,
    an_allocator_refusing_joined_fails_the_join,
    an_allocator_refusing_an_event_ends_the_session,
    an_encoder_writes_every_message,
    a_full_update_queue_refuses_a_change,
    a_full_receive_queue_holds_events_back_without_losing_any,
    the_end_comes_after_the_events_held_back,
    dropping_the_client_keeps_its_sessions,
);

/// A builder's `Debug` says whether a token is set, never what it is.
#[test]
fn builder_debug_never_shows_the_token() {
    let shown = format!(
        "{:?}",
        excelsior_client::Client::builder().token("s3cret-token")
    );
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
    let shown = format!("{:?}", excelsior_client::Client::builder());
    assert!(shown.contains("token: None"), "{shown}");
}
