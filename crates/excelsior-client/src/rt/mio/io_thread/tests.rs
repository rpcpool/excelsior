//! Unit tests of the IO thread's pieces, apart from any socket traffic: the connection
//! slot bitmap, the erased allocator, the session checks, delivery and parking, where an
//! end goes, closing, releasing a connection slot, and the requests the handles make.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering},
    },
    task::{Context, Wake, Waker},
};

use excelsior_prost::v1::{self, server_message::Kind as V1Kind};
use excelsior_proto::{
    Key, ProstEncoder,
    rules::{RuleChange, RuleEntry, RuleId, transaction},
};
use excelsior_wire::ErrorCode;
use mio::{Registry, event::Source};
use prost::Message as _;
use uuid::Uuid;

use super::*;
use crate::{alloc::HeapAllocator, session::frame::FrameReader};

/// What a [`TestSocket`] had done to it, and how it behaves.
#[derive(Debug, Default)]
struct Probe {
    /// It was deregistered from the poll.
    deregistered: AtomicBool,
    /// Times its sending side was ended.
    shutdowns: AtomicUsize,
    /// Times it was asked to reset on close.
    resets: AtomicUsize,
    /// It holds records to send that no write asked for, as a TLS alert: until flushed.
    alert_queued: AtomicBool,
    /// The bytes written when its sending side was ended.
    written_at_shutdown: std::sync::Mutex<Option<usize>>,
    /// Bytes it took and holds back until flushed, as TLS records.
    unflushed: AtomicUsize,
    /// A flush would block.
    flush_blocked: AtomicBool,
    /// A flush fails.
    flush_fails: AtomicBool,
    /// Ending the sending side would block, as a `close_notify` that doesn't fit.
    shutdown_blocked: AtomicBool,
    /// The connector can't open a stream.
    connect_fails: AtomicBool,
    /// The connector panics, taking the IO thread down with it.
    connect_panics: AtomicBool,
    /// Writes fail with `NotConnected`: the connect hasn't completed, as macOS answers a
    /// write to a socket still in SYN_SENT.
    not_connected: AtomicBool,
    /// Registering the stream with the poll fails.
    register_fails: AtomicBool,
    /// Bytes waiting to be read, as the kernel's receive queue holds them.
    inbound: std::sync::Mutex<std::collections::VecDeque<u8>>,
    /// Once `inbound` is empty, reads fail with this, rather than blocking.
    read_error: std::sync::Mutex<Option<io::ErrorKind>>,
    /// Once `inbound` is empty, reads return the end of the stream, rather than blocking.
    read_eof: AtomicBool,
    /// Reads to fail with `Interrupted` before any other answer.
    read_interrupts: AtomicUsize,
    /// Reads that returned bytes.
    reads: AtomicUsize,
    /// Bytes writes take before they would block; `None` for no limit.
    write_room: std::sync::Mutex<Option<usize>>,
    /// Writes fail.
    write_fails: AtomicBool,
    /// Writes take nothing, returning 0.
    write_zero: AtomicBool,
    /// Writes to fail with `Interrupted` before any other answer.
    write_interrupts: AtomicUsize,
    /// Every byte written, in order.
    written: std::sync::Mutex<Vec<u8>>,
}

impl Probe {
    /// Adds bytes to read.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The bytes.
    fn arrive(&self, bytes: &[u8]) {
        self.inbound.lock().unwrap().extend(bytes);
    }

    /// Returns how many bytes wait to be read.
    ///
    /// # Returns
    ///
    /// The bytes left in the socket.
    fn unread(&self) -> usize {
        self.inbound.lock().unwrap().len()
    }

    /// Takes one interruption from `interrupts`, if any are left.
    ///
    /// # Arguments
    ///
    /// * `interrupts` - The interruptions left.
    ///
    /// # Returns
    ///
    /// `true` if this call is interrupted.
    fn interrupted(interrupts: &AtomicUsize) -> bool {
        interrupts
            .fetch_update(StdOrdering::Relaxed, StdOrdering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }
}

/// A stream that reads what its probe holds, takes writes as its probe allows and holds
/// them back until flushed, as a TLS stream does, and records what was done to it.
struct TestSocket(Arc<Probe>);

impl Source for TestSocket {
    fn register(&mut self, _: &Registry, _: Token, _: Interest) -> io::Result<()> {
        if self.0.register_fails.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn reregister(&mut self, _: &Registry, _: Token, _: Interest) -> io::Result<()> {
        Ok(())
    }

    fn deregister(&mut self, _: &Registry) -> io::Result<()> {
        self.0.deregistered.store(true, StdOrdering::Relaxed);
        Ok(())
    }
}

impl io::Read for TestSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Probe::interrupted(&self.0.read_interrupts) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut inbound = self.0.inbound.lock().unwrap();
        if !inbound.is_empty() {
            let n = buf.len().min(inbound.len());
            for (slot, byte) in buf.iter_mut().zip(inbound.drain(..n)) {
                *slot = byte;
            }
            self.0.reads.fetch_add(1, StdOrdering::Relaxed);
            return Ok(n);
        }
        if let Some(kind) = *self.0.read_error.lock().unwrap() {
            return Err(kind.into());
        }
        if self.0.read_eof.load(StdOrdering::Relaxed) {
            return Ok(0);
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl io::Write for TestSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if Probe::interrupted(&self.0.write_interrupts) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.0.write_fails.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.0.not_connected.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.0.write_zero.load(StdOrdering::Relaxed) {
            return Ok(0);
        }
        let mut room = self.0.write_room.lock().unwrap();
        let n = match &mut *room {
            Some(0) => return Err(io::ErrorKind::WouldBlock.into()),
            Some(left) => {
                let n = buf.len().min(*left);
                *left -= n;
                n
            }
            None => buf.len(),
        };
        self.0.unflushed.fetch_add(n, StdOrdering::Relaxed);
        self.0.written.lock().unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.0.flush_fails.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.0.flush_blocked.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.0.unflushed.store(0, StdOrdering::Relaxed);
        self.0.alert_queued.store(false, StdOrdering::Relaxed);
        Ok(())
    }
}

impl TransportIO for TestSocket {
    fn shutdown_write(&mut self) -> io::Result<()> {
        if self.0.shutdown_blocked.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.0.shutdowns.fetch_add(1, StdOrdering::Relaxed);
        *self.0.written_at_shutdown.lock().unwrap() = Some(self.0.written.lock().unwrap().len());
        Ok(())
    }

    fn reset_on_close(&mut self) {
        self.0.resets.fetch_add(1, StdOrdering::Relaxed);
    }

    fn wants_flush(&self) -> bool {
        // Bytes taken and held until flushed, as TLS records are, or an alert.
        self.0.unflushed.load(StdOrdering::Relaxed) > 0
            || self.0.alert_queued.load(StdOrdering::Relaxed)
    }
}

/// Opens [`TestSocket`]s, all sharing one probe.
struct TestConnector(Arc<Probe>);

impl Connector for TestConnector {
    type IO = TestSocket;

    fn connect(&mut self, _: crate::rt::Target<'_>) -> io::Result<TestSocket> {
        if self.0.connect_panics.load(StdOrdering::Relaxed) {
            panic!("the test connector panics");
        }
        if self.0.connect_fails.load(StdOrdering::Relaxed) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok(TestSocket(Arc::clone(&self.0)))
    }
}

/// The connection limit of the tests' drivers: more than one bitmap word, so claims cross
/// words.
const MAX_CONNECTIONS: usize = 1024;

/// A driver with no thread behind it, and the poll its waker is registered with.
///
/// # Returns
///
/// The poll and the driver.
fn driver() -> (MioPoll, Arc<Driver>) {
    let poll = MioPoll::new().expect("a poll");
    let driver = Arc::new(Driver::new(poll.registry(), MAX_CONNECTIONS).expect("a driver"));
    (poll, driver)
}

/// Drains a driver's requests.
///
/// # Arguments
///
/// * `driver` - The driver.
///
/// # Returns
///
/// Each connection slot asked about, with its request bits.
fn drained(driver: &Driver) -> Vec<(u32, u32)> {
    let mut asked = Vec::new();
    driver
        .requests
        .drain(|connection_slot, request_bits| asked.push((connection_slot, request_bits)));
    asked.sort_unstable();
    asked
}

// ---------------------------------------------------------------------------------------
// The connection slot bitmap
// ---------------------------------------------------------------------------------------

/// Every connection slot is claimed once, lowest first; then there's none.
#[test]
fn every_slot_is_claimed_once_then_none() {
    let (_poll, driver) = driver();
    for expected in 0..MAX_CONNECTIONS as u32 {
        assert_eq!(driver.claim(), Some(expected));
    }
    assert_eq!(driver.claim(), None);
}

/// A freed connection slot is claimed again; the others stay taken.
#[test]
fn a_freed_slot_is_claimed_again() {
    let (_poll, driver) = driver();
    while driver.claim().is_some() {}
    driver.free(0);
    driver.free(700);
    driver.free(MAX_CONNECTIONS as u32 - 1);
    let mut again: Vec<_> = std::iter::from_fn(|| driver.claim()).collect();
    again.sort_unstable();
    assert_eq!(again, [0, 700, MAX_CONNECTIONS as u32 - 1]);
}

/// A limit that isn't a multiple of 64 claims exactly that many: the bits past the last
/// connection slot are never handed out.
#[test]
fn a_limit_claims_exactly_its_connection_slots() {
    for limit in [1, 8, 63, 64, 65, 130] {
        let poll = MioPoll::new().expect("a poll");
        let driver = Driver::new(poll.registry(), limit).expect("a driver");
        let claimed: Vec<u32> = std::iter::from_fn(|| driver.claim()).collect();
        assert_eq!(
            claimed,
            (0..limit as u32).collect::<Vec<_>>(),
            "limit {limit}"
        );
        assert_eq!(
            driver.driver_slot(),
            limit as u32,
            "the thread's entry is past them"
        );
    }
}

/// A limit of zero, or past the largest, is refused.
#[test]
fn a_limit_out_of_range_is_refused() {
    let poll = MioPoll::new().expect("a poll");
    for limit in [0, MAX_CONNECTIONS_LIMIT + 1] {
        let refused = Driver::new(poll.registry(), limit).err().expect("refused");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "limit {limit}");
    }
}

/// The thread's own entry takes requests apart from every connection slot's.
#[test]
fn the_driver_slot_is_apart_from_the_connection_slots() {
    let poll = MioPoll::new().expect("a poll");
    let driver = Driver::new(poll.registry(), 8).expect("a driver");
    driver.ask(7, Request::Close);
    driver.ask(driver.driver_slot(), Request::Stop);
    assert_eq!(
        drained(&driver),
        [
            (7, Request::Close.to_bitflag()),
            (8, Request::Stop.to_bitflag())
        ]
    );
}

/// Claims from many threads at once never hand out a connection slot twice.
#[test]
fn concurrent_claims_never_share_a_slot() {
    let (_poll, driver) = driver();
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let driver = Arc::clone(&driver);
            std::thread::spawn(move || {
                std::iter::from_fn(|| driver.claim())
                    .take(MAX_CONNECTIONS / 8)
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut claimed: Vec<_> = threads
        .into_iter()
        .flat_map(|thread| thread.join().expect("a claiming thread"))
        .collect();
    claimed.sort_unstable();
    assert_eq!(claimed, (0..MAX_CONNECTIONS as u32).collect::<Vec<_>>());
    assert_eq!(driver.claim(), None);
}

// ---------------------------------------------------------------------------------------
// The erased allocator
// ---------------------------------------------------------------------------------------

/// An allocator that counts its calls and its drop.
struct Counting {
    /// The lengths asked for.
    calls: Arc<std::sync::Mutex<Vec<usize>>>,
    /// Incremented on drop.
    drops: Arc<AtomicUsize>,
    /// Whether to refuse.
    refuse: bool,
}

impl Drop for Counting {
    fn drop(&mut self) {
        self.drops.fetch_add(1, StdOrdering::Relaxed);
    }
}

impl PayloadAllocator for Counting {
    type Buf = crate::alloc::BoxBuf;

    fn name(&self) -> String {
        "counting".to_owned()
    }

    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        self.calls.lock().unwrap().push(len);
        if self.refuse {
            return Err(AllocError::new(len));
        }
        HeapAllocator.alloc(len)
    }

    fn into_buf(ptr: BufPtr, range: Range<usize>) -> Self::Buf {
        HeapAllocator::into_buf(ptr, range)
    }
}

/// A [`Counting`] allocator and its counters.
///
/// # Arguments
///
/// * `refuse` - Whether it refuses every buffer.
///
/// # Returns
///
/// The allocator, the lengths it was asked for, and its drops.
fn counting(
    refuse: bool,
) -> (
    Counting,
    Arc<std::sync::Mutex<Vec<usize>>>,
    Arc<AtomicUsize>,
) {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let drops = Arc::new(AtomicUsize::new(0));
    let allocator = Counting {
        calls: Arc::clone(&calls),
        drops: Arc::clone(&drops),
        refuse,
    };
    (allocator, calls, drops)
}

/// The erased allocator calls the allocator it erased, with the length asked for.
#[test]
fn an_erased_allocator_calls_its_allocator() {
    let (allocator, calls, _) = counting(false);
    let mut erased = ErasedAlloc::new(allocator);
    assert_eq!(erased.alloc(7).expect("room").len(), 7);
    assert_eq!(erased.alloc(0).expect("room").len(), 0);
    assert_eq!(*calls.lock().unwrap(), [7, 0]);
}

/// The allocator's refusal comes back as it is.
#[test]
fn an_erased_allocators_refusal_comes_back() {
    let (allocator, _, _) = counting(true);
    let mut erased = ErasedAlloc::new(allocator);
    assert_eq!(erased.alloc(9).err(), Some(AllocError::new(9)));
}

/// Dropping the erased allocator drops the allocator, once.
#[test]
fn an_erased_allocator_drops_its_allocator_once() {
    let (allocator, _, drops) = counting(false);
    let erased = ErasedAlloc::new(allocator);
    assert_eq!(drops.load(StdOrdering::Relaxed), 0);
    drop(erased);
    assert_eq!(drops.load(StdOrdering::Relaxed), 1);
}

/// An allocator of no size is erased without allocating: its pointer is dangling.
#[test]
fn an_allocator_of_no_size_allocates_nothing() {
    let erased = ErasedAlloc::new(HeapAllocator);
    assert_eq!(erased.state, NonNull::<HeapAllocator>::dangling().cast());
}

/// Two allocator types get two vtables; one type, one.
#[test]
fn each_allocator_type_has_its_own_vtable() {
    let heap = ErasedAlloc::new(HeapAllocator);
    let other = ErasedAlloc::new(HeapAllocator);
    let (counting, _, _) = counting(false);
    let counted = ErasedAlloc::new(counting);
    assert!(std::ptr::eq(heap.vtable, other.vtable));
    assert!(!std::ptr::eq(heap.vtable, counted.vtable));
}

// ---------------------------------------------------------------------------------------
// The session checks
// ---------------------------------------------------------------------------------------

/// The receiving ends of a [`SessionIo`].
struct Ends {
    /// The receiver's frames.
    frames: ring::Consumer<Delivery>,
    /// The join's answer.
    joined: oneshot::Receiver<Result<Joined, End>>,
    /// The session's end.
    end: oneshot::Receiver<End>,
}

/// A session waiting for `Joined`, over a ring of `capacity`.
///
/// # Arguments
///
/// * `capacity` - The receiver's ring's capacity.
///
/// # Returns
///
/// The session and its receiving ends.
fn session_io(capacity: usize) -> (SessionIo, Ends) {
    let (inbound, frames) = ring::channel(capacity);
    let (joined_tx, joined) = oneshot::channel();
    let (end_tx, end) = oneshot::channel();
    let session = SessionIo {
        alloc: ErasedAlloc::new(HeapAllocator),
        inbound,
        joined: Some(joined_tx),
        end: Some(end_tx),
        parked: None,
        deferred_end: None,
        sent: 0,
        answered: 0,
        delta_entries: DeltaEntries::new(SessionBlocks::new(&heap_deltas())),
        entries: SessionEntries::new(&heap_deltas()),
        key_table: KeyTable::new(KeyTableMemory::new(1).expect("maps").take(0)),
    };
    (
        session,
        Ends {
            frames,
            joined,
            end,
        },
    )
}

/// A session that has received `Joined`, with `sent` changes sent.
///
/// # Arguments
///
/// * `sent` - The changes sent.
///
/// # Returns
///
/// The session and its receiving ends.
fn joined_session(sent: u64) -> (SessionIo, Ends) {
    let (mut session, ends) = session_io(8);
    session.joined = None;
    session.sent = sent;
    (session, ends)
}

/// A data frame's payload holding `kind`.
///
/// # Arguments
///
/// * `kind` - What the `ServerMessage` holds.
///
/// # Returns
///
/// The payload, as the IO thread holds it.
fn payload(kind: V1Kind) -> BufPtr {
    let bytes = v1::ServerMessage { kind: Some(kind) }.encode_to_vec();
    BufPtr::from_box(bytes.into_boxed_slice())
}

/// A `Joined` payload.
///
/// # Returns
///
/// The payload.
fn joined_payload() -> BufPtr {
    payload(V1Kind::Joined(v1::Joined {
        session_id: vec![1; 16],
        instance_id: 7,
        server_version: "test".into(),
        protocol_version: u32::from(excelsior_wire::PROTOCOL_VERSION),
        delta_max_accounts: 8,
        delta_min_data_len: 9,
    }))
}

/// A slot-status event's payload.
///
/// # Returns
///
/// The payload.
fn event_payload() -> BufPtr {
    payload(V1Kind::Event(v1::Event {
        payload: Some(v1::event::Payload::SlotStatus(v1::SlotStatus {
            slot: 3,
            ..v1::SlotStatus::default()
        })),
    }))
}

/// A change putting one transaction rule, of transactions writing one of `keys`.
///
/// # Arguments
///
/// * `request_id` - The change's request id.
/// * `keys` - The addresses the rule lists.
///
/// # Returns
///
/// The change, its request id assigned.
fn writes_change(request_id: u64, keys: impl IntoIterator<Item = Key>) -> FilterChangeRequest {
    let rule = transaction().writes_one_of(keys.into_iter().collect::<Vec<_>>());
    FilterChangeRequest {
        request_id: RequestId::new(request_id),
        rule_changes: vec![RuleChange::PutTransaction(RuleEntry {
            rule_id: RuleId::new(std::num::NonZeroU32::MIN),
            rule: rule.into(),
        })],
        new_address_lists: Vec::new(),
        address_list_deltas: Vec::new(),
    }
}

/// A subscription to slot statuses alone.
///
/// # Returns
///
/// The subscription.
fn slot_status() -> Subscription {
    let mut subscription = Subscription::new();
    subscription.block_meta();
    subscription
}

/// A `FilterUpdated` payload.
///
/// # Arguments
///
/// * `id` - The request id it answers.
///
/// # Returns
///
/// The payload.
fn updated_payload(id: u64) -> BufPtr {
    payload(V1Kind::FilterUpdated(v1::FilterUpdated { request_id: id }))
}

/// `buf` as a plain data frame's payload, with the frame's length on the wire.
fn plain(buf: BufPtr) -> FramePayload {
    let wire_len = (excelsior_wire::HEADER_LEN + buf.len()) as u32;
    FramePayload { buf, wire_len }
}

/// Returns the protocol error a check ended with.
///
/// # Arguments
///
/// * `result` - The check's result.
///
/// # Returns
///
/// The error.
fn protocol_error(result: Result<Option<Delivery>, End>) -> ProtocolError {
    match result {
        Err(End::Protocol(e)) => e,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

/// Before a join, any data frame is out of place.
#[test]
fn a_data_frame_before_the_join_is_out_of_place() {
    for ptr in [joined_payload(), event_payload(), updated_payload(1)] {
        assert!(matches!(
            protocol_error(check(None, plain(ptr))),
            ProtocolError::BeforeJoined
        ));
    }
}

/// Before the join, a data frame is refused at its header: the client doesn't allocate
/// its announced length, up to 16 MiB, only to refuse it as out of place once read.
#[test]
fn a_data_frame_before_the_join_is_refused_at_its_header() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, _share) = place(&mut io);
    let probe = probe_of(&io, connection_slot);
    assert!(
        io.conns[connection_slot]
            .as_ref()
            .expect("placed")
            .session
            .is_none()
    );
    // Only the header of the largest data frame: its payload never comes.
    probe.arrive(&excelsior_wire::header(excelsior_wire::MAX_SERVER_FRAME));
    io.read(connection_slot);
    let conn = io.conns[connection_slot].as_ref().expect("kept");
    assert!(
        matches!(conn.cause, Some(End::Protocol(ProtocolError::BeforeJoined))),
        "{:?}",
        conn.cause
    );
}

/// `Joined` goes to the join, and is not delivered to the receiver.
#[test]
fn joined_goes_to_the_join() {
    let (mut session, mut ends) = session_io(8);
    assert!(matches!(
        check(Some(&mut session), plain(joined_payload())),
        Ok(None)
    ));
    assert!(session.joined.is_none());
    let joined = ends
        .joined
        .try_recv()
        .expect("open")
        .expect("sent")
        .expect("Ok");
    assert_eq!(
        joined,
        Joined {
            session_id: Uuid::from_bytes([1; 16]),
            instance_id: 7,
            server_version: "test".into(),
            delta_max_accounts: 8,
            delta_min_data_len: 9,
        }
    );
    assert!(ends.frames.pop().value.is_none());
}

/// While the join waits, an event or a `FilterUpdated` is out of place.
#[test]
fn an_event_or_an_answer_before_joined_is_out_of_place() {
    for ptr in [event_payload(), updated_payload(1)] {
        let (mut session, _ends) = session_io(8);
        session.sent = 1;
        assert!(matches!(
            protocol_error(check(Some(&mut session), plain(ptr))),
            ProtocolError::BeforeJoined
        ));
    }
}

/// A second `Joined` is refused.
#[test]
fn a_second_joined_is_refused() {
    let (mut session, _ends) = joined_session(0);
    assert!(matches!(
        protocol_error(check(Some(&mut session), plain(joined_payload()))),
        ProtocolError::JoinedTwice
    ));
}

/// An event is delivered as the payload, the event's bytes within it, and its frame's length.
#[test]
fn an_event_is_delivered_with_its_range() {
    let (mut session, _ends) = joined_session(0);
    let expected = v1::Event {
        payload: Some(v1::event::Payload::SlotStatus(v1::SlotStatus {
            slot: 3,
            ..v1::SlotStatus::default()
        })),
    }
    .encode_to_vec();
    let payload = event_payload();
    let payload_len = payload.len();
    match check(Some(&mut session), plain(payload)) {
        Ok(Some(Delivery::Event {
            ptr,
            range,
            wire_len,
        })) => {
            assert_eq!(&ptr.as_ref()[range], expected);
            assert_eq!(wire_len as usize, excelsior_wire::HEADER_LEN + payload_len);
        }
        other => panic!("expected an event, got {other:?}"),
    }
}

/// A `FilterUpdated` must answer the oldest change unanswered: not one never sent, not
/// one out of order, not one twice; each answer moves the oldest on.
#[test]
fn filter_updated_answers_the_oldest_change() {
    let (mut session, _ends) = joined_session(0);
    assert!(matches!(
        protocol_error(check(Some(&mut session), plain(updated_payload(1)))),
        ProtocolError::UnknownRequest(id) if id.get() == 1
    ));

    let (mut session, _ends) = joined_session(2);
    assert!(matches!(
        protocol_error(check(Some(&mut session), plain(updated_payload(2)))),
        ProtocolError::UnknownRequest(id) if id.get() == 2
    ));

    let (mut session, _ends) = joined_session(2);
    for id in [1, 2] {
        assert!(matches!(
            check(Some(&mut session), plain(updated_payload(id))),
            Ok(Some(Delivery::FilterUpdated(answered))) if answered.get() == id
        ));
        assert_eq!(session.answered, id);
    }
    assert!(matches!(
        protocol_error(check(Some(&mut session), plain(updated_payload(2)))),
        ProtocolError::UnknownRequest(id) if id.get() == 2
    ));
}

/// A malformed envelope is refused, joined or not.
#[test]
fn a_malformed_envelope_is_refused() {
    let malformed = || BufPtr::from_box(vec![0xff, 0xff, 0xff].into_boxed_slice());
    assert!(matches!(
        protocol_error(check(None, plain(malformed()))),
        ProtocolError::Malformed(_)
    ));
    let (mut session, _ends) = joined_session(0);
    assert!(matches!(
        protocol_error(check(Some(&mut session), plain(malformed()))),
        ProtocolError::Malformed(_)
    ));
}

// ---------------------------------------------------------------------------------------
// Delivery and parking
// ---------------------------------------------------------------------------------------

/// A frame goes into a ring with room; one the full ring refuses is parked, and the
/// receiver's next pop resumes the session.
#[test]
fn a_full_ring_parks_the_frame() {
    let (mut session, mut ends) = joined_session(0);
    session.inbound = {
        let (inbound, frames) = ring::channel(1);
        ends.frames = frames;
        inbound
    };
    assert!(deliver(
        &mut session,
        Delivery::FilterUpdated(RequestId::new(1)),
        &RuntimeCounters::default(),
    ));
    assert!(session.parked.is_none());
    assert!(deliver(
        &mut session,
        Delivery::FilterUpdated(RequestId::new(2)),
        &RuntimeCounters::default(),
    ));
    assert!(matches!(session.parked, Some(Delivery::FilterUpdated(id)) if id.get() == 2));

    let popped = ends.frames.pop();
    assert!(matches!(popped.value, Some(Delivery::FilterUpdated(id)) if id.get() == 1));
    assert!(popped.resume, "the pop resumes the parked session");
}

// ---------------------------------------------------------------------------------------
// Where an end goes, and closing
// ---------------------------------------------------------------------------------------

/// A waker counting its wakes.
#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, StdOrdering::Relaxed);
    }
}

/// An open connection over a [`TestSocket`].
///
/// # Returns
///
/// The connection, its socket's probe, and its sender's ring.
fn open_conn() -> (Conn<TestSocket>, Arc<Probe>, ring::Producer<Outgoing>) {
    let probe = Arc::new(Probe::default());
    let (outbound_tx, outbound) = ring::channel(UPDATE_QUEUE);
    let conn = Conn {
        socket: Some(TestSocket(Arc::clone(&probe))),
        shared: Arc::new(ConnShared::default()),
        outbound,
        connect_reply: None,
        out: Zeroizing::new(b"queued".to_vec()),
        written: 2,
        finish: false,
        finished: false,
        frames: FrameReader::new(),
        session: None,
        cause: None,
        deadline: None,
    };
    (conn, probe, outbound_tx)
}

/// Registers a counting waker as the connection's receiver.
///
/// # Arguments
///
/// * `conn` - The connection.
///
/// # Returns
///
/// The counter.
fn watch(conn: &Conn<TestSocket>) -> Arc<Counter> {
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(Arc::clone(&counter));
    conn.shared
        .receiver
        .register(Context::from_waker(&waker).waker());
    counter
}

/// The terminal frame an end in these tests carries.
///
/// # Returns
///
/// The end.
fn shutdown() -> End {
    End::Terminated {
        code: ErrorCode::Shutdown,
        message: "bye".into(),
    }
}

/// Closing deregisters the socket, drops it and what was left to write, and makes the
/// sender refuse changes.
#[test]
fn close_drops_the_socket_and_the_queue() {
    let poll = MioPoll::new().expect("a poll");
    let (mut conn, probe, _outbound) = open_conn();
    close(&poll, &mut conn);
    assert!(conn.socket.is_none());
    assert!(probe.deregistered.load(StdOrdering::Relaxed));
    assert!(conn.out.is_empty());
    assert_eq!(conn.written, 0);
    assert!(conn.shared.is_closed());
}

/// While connecting, an end answers the connect: its IO error as it is, any other cause
/// as an error naming it.
#[test]
fn an_end_while_connecting_answers_the_connect() {
    let poll = MioPoll::new().expect("a poll");
    for (cause, kind) in [
        (
            End::Io(io::ErrorKind::ConnectionRefused.into()),
            io::ErrorKind::ConnectionRefused,
        ),
        (shutdown(), io::ErrorKind::Other),
    ] {
        let (mut conn, _probe, _outbound) = open_conn();
        let (reply, mut replied) = oneshot::channel();
        conn.connect_reply = Some(reply);
        end(&poll, &mut conn, cause, &RuntimeCounters::default());
        match replied.try_recv() {
            Ok(Some(Err(e))) => assert_eq!(e.kind(), kind),
            other => panic!("expected the connect's error, got {other:?}"),
        }
        assert!(conn.socket.is_none());
        assert!(conn.cause.is_none(), "the connect was told: nothing kept");
    }
}

/// Before a join, an end is kept for the join to come.
#[test]
fn an_end_before_a_join_is_kept_for_it() {
    let poll = MioPoll::new().expect("a poll");
    let (mut conn, _probe, _outbound) = open_conn();
    end(&poll, &mut conn, shutdown(), &RuntimeCounters::default());
    assert!(matches!(
        conn.cause,
        Some(End::Terminated {
            code: ErrorCode::Shutdown,
            ..
        })
    ));
    assert!(conn.socket.is_none());
}

/// While the join waits for `Joined`, an end answers the join.
#[test]
fn an_end_while_joining_answers_the_join() {
    let poll = MioPoll::new().expect("a poll");
    let (mut conn, _probe, _outbound) = open_conn();
    let (session, mut ends) = session_io(8);
    conn.session = Some(session);
    end(&poll, &mut conn, shutdown(), &RuntimeCounters::default());
    assert!(matches!(
        ends.joined.try_recv(),
        Ok(Some(Err(End::Terminated {
            code: ErrorCode::Shutdown,
            ..
        })))
    ));
    assert_eq!(
        ends.end.try_recv().err(),
        None,
        "the end one-shot is left alone"
    );
}

/// Once joined, an end goes to the receiver, and wakes it.
#[test]
fn an_end_once_joined_goes_to_the_receiver() {
    let poll = MioPoll::new().expect("a poll");
    let (mut conn, _probe, _outbound) = open_conn();
    let (session, mut ends) = joined_session(0);
    conn.session = Some(session);
    let woken = watch(&conn);
    end(&poll, &mut conn, shutdown(), &RuntimeCounters::default());
    assert!(matches!(
        ends.end.try_recv(),
        Ok(Some(End::Terminated {
            code: ErrorCode::Shutdown,
            ..
        }))
    ));
    assert_eq!(woken.0.load(StdOrdering::Relaxed), 1);
}

/// An end that comes while a frame is parked waits behind it: the receiver isn't told
/// until the frame is delivered.
#[test]
fn an_end_waits_behind_a_parked_frame() {
    let poll = MioPoll::new().expect("a poll");
    let (mut conn, _probe, _outbound) = open_conn();
    let (mut session, mut ends) = joined_session(0);
    session.parked = Some(Delivery::FilterUpdated(RequestId::new(1)));
    conn.session = Some(session);
    end(&poll, &mut conn, shutdown(), &RuntimeCounters::default());
    let session = conn.session.as_ref().expect("the session");
    assert!(matches!(session.deferred_end, Some(End::Terminated { .. })));
    assert_eq!(ends.end.try_recv().map(|end| end.is_some()), Ok(false));
}

/// Only the first end counts: a later one changes nothing.
#[test]
fn only_the_first_end_counts() {
    let poll = MioPoll::new().expect("a poll");
    let (mut conn, _probe, _outbound) = open_conn();
    end(&poll, &mut conn, shutdown(), &RuntimeCounters::default());
    end(
        &poll,
        &mut conn,
        End::Io(io::ErrorKind::ConnectionReset.into()),
        &RuntimeCounters::default(),
    );
    assert!(matches!(conn.cause, Some(End::Terminated { .. })));
}

// ---------------------------------------------------------------------------------------
// Serving requests: closing and releasing a connection slot
// ---------------------------------------------------------------------------------------

/// An IO thread with no thread behind it, over [`TestSocket`]s.
///
/// # Returns
///
/// The thread's state, and the probe its sockets share.
fn io_thread() -> (IoThread<TestConnector, ProstEncoder>, Arc<Probe>) {
    let (poll, driver) = driver();
    let probe = Arc::new(Probe::default());
    let io = IoThread {
        poll,
        connector: TestConnector(Arc::clone(&probe)),
        encoder: ProstEncoder,
        driver,
        conns: (0..MAX_CONNECTIONS).map(|_| None).collect(),
        deadlines: Deadlines {
            connect: DEFAULT_CONNECT_TIMEOUT,
            join: DEFAULT_JOIN_TIMEOUT,
        },
        connect_deadlines: VecDeque::new(),
        join_deadlines: VecDeque::new(),
        reads_left: Vec::new(),
        deltas: heap_deltas(),
        key_tables: KeyTableMemory::new(MAX_CONNECTIONS).expect("maps"),
    };
    (io, probe)
}

/// Places an open connection in a connection slot the driver has claimed.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
///
/// # Returns
///
/// The connection slot, and a share of the connection, as a handle holds one.
fn place(io: &mut IoThread<TestConnector, ProstEncoder>) -> (usize, Arc<ConnShared>) {
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (conn, _probe, _outbound) = open_conn();
    let share = Arc::clone(&conn.shared);
    io.conns[connection_slot] = Some(conn);
    (connection_slot, share)
}

/// A close drops the session, and with it the allocator and the frames never taken,
/// before closing the socket.
#[test]
fn a_close_drops_the_session_then_the_socket() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, _share) = place(&mut io);
    let (allocator, _, drops) = counting(false);
    let (mut session, _ends) = joined_session(0);
    session.alloc = ErasedAlloc::new(allocator);
    io.conns[connection_slot].as_mut().expect("placed").session = Some(session);

    io.serve(connection_slot, Request::Close.to_bitflag());
    let conn = io.conns[connection_slot]
        .as_ref()
        .expect("kept until released");
    assert!(conn.session.is_none());
    assert!(conn.socket.is_none());
    assert_eq!(
        drops.load(StdOrdering::Relaxed),
        1,
        "the allocator went with it"
    );
}

/// The application leaving a live session, by a close or the last handle's release,
/// resets the connection; a close of a connection the session's end closed already, or
/// the end itself, doesn't.
#[test]
fn leaving_a_live_session_resets_it() {
    /// Places an open connection, returning its own probe.
    fn place_probed(
        io: &mut IoThread<TestConnector, ProstEncoder>,
    ) -> (usize, Arc<ConnShared>, Arc<Probe>) {
        let connection_slot = io.driver.claim().expect("a free slot") as usize;
        let (conn, probe, _outbound) = open_conn();
        let share = Arc::clone(&conn.shared);
        io.conns[connection_slot] = Some(conn);
        (connection_slot, share, probe)
    }

    // A close.
    let (mut io, _) = io_thread();
    let (connection_slot, _share, probe) = place_probed(&mut io);
    io.serve(connection_slot, Request::Close.to_bitflag());
    assert_eq!(probe.resets.load(StdOrdering::Relaxed), 1);
    assert!(probe.deregistered.load(StdOrdering::Relaxed));

    // The last handle's release.
    let (connection_slot, share, probe) = place_probed(&mut io);
    drop(share);
    io.serve(connection_slot, Request::Release.to_bitflag());
    assert_eq!(probe.resets.load(StdOrdering::Relaxed), 1);
    assert!(io.conns[connection_slot].is_none());

    // An end, then the application's close and release: nothing to reset.
    let (connection_slot, share, probe) = place_probed(&mut io);
    end(
        &io.poll,
        io.conns[connection_slot].as_mut().expect("placed"),
        End::Io(io::ErrorKind::ConnectionReset.into()),
        io.driver.counters(),
    );
    drop(share);
    io.serve(
        connection_slot,
        Request::Close.to_bitflag() | Request::Release.to_bitflag(),
    );
    assert_eq!(probe.resets.load(StdOrdering::Relaxed), 0);
    assert!(probe.deregistered.load(StdOrdering::Relaxed));
}

/// Both handles dropped in one pass, the sender's finish and the receiver's close: the
/// connection is reset, without ending its sending side first.
#[test]
fn a_finish_and_a_close_together_reset_without_a_half_close() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (conn, probe, _outbound) = open_conn();
    io.conns[connection_slot] = Some(conn);
    io.serve(
        connection_slot,
        Request::Finish.to_bitflag() | Request::Close.to_bitflag(),
    );
    assert_eq!(
        probe.shutdowns.load(StdOrdering::Relaxed),
        0,
        "no half-close"
    );
    assert_eq!(probe.resets.load(StdOrdering::Relaxed), 1);
}

/// A release frees the connection slot only once no handle holds a share: until then the
/// connection stays.
#[test]
fn a_release_frees_the_slot_only_once_no_handle_holds_it() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, share) = place(&mut io);

    io.serve(connection_slot, Request::Release.to_bitflag());
    assert!(
        io.conns[connection_slot].is_some(),
        "a handle still holds a share"
    );
    assert_ne!(io.driver.claim(), Some(connection_slot as u32));

    drop(share);
    io.serve(connection_slot, Request::Release.to_bitflag());
    assert!(io.conns[connection_slot].is_none());
    // The connection slots claimed since are taken; the freed one is claimed again.
    let freed = std::iter::from_fn(|| io.driver.claim()).find(|&s| s == connection_slot as u32);
    assert_eq!(freed, Some(connection_slot as u32));
}

/// A release of a connection slot with no connection does nothing.
#[test]
fn a_release_of_an_empty_slot_does_nothing() {
    let (mut io, _probe) = io_thread();
    io.serve(
        5,
        Request::Release.to_bitflag()
            | Request::Close.to_bitflag()
            | Request::Resume.to_bitflag()
            | Request::Finish.to_bitflag()
            | Request::Outbound.to_bitflag(),
    );
    assert!(io.conns[5].is_none());
}

/// A finish shuts the sending side down once what's queued is written, once.
#[test]
fn a_finish_shuts_down_after_the_queue() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, _share) = place(&mut io);
    let probe = Arc::clone(
        &io.conns[connection_slot]
            .as_ref()
            .expect("placed")
            .socket
            .as_ref()
            .expect("open")
            .0,
    );
    io.serve(connection_slot, Request::Finish.to_bitflag());
    io.serve(connection_slot, Request::Finish.to_bitflag());
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 1);
    assert!(
        io.conns[connection_slot]
            .as_ref()
            .expect("placed")
            .out
            .is_empty(),
        "written first"
    );
}

/// Claims a connection slot and hands the IO thread a connect in its cell, as
/// `connect` does, without asking for it yet.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
///
/// # Returns
///
/// The connection slot, the connect's answer, and the connecting handle's share.
fn hand_connect(
    io: &IoThread<TestConnector, ProstEncoder>,
) -> (usize, oneshot::Receiver<io::Result<()>>, Arc<ConnShared>) {
    let connection_slot = io.driver.claim().expect("a free slot");
    let (_outbound_tx, outbound) = ring::channel(UPDATE_QUEUE);
    let (reply, replied) = oneshot::channel();
    let share = Arc::new(ConnShared::default());
    // SAFETY: the connection slot was just claimed, and nothing else touches its cell.
    unsafe {
        io.driver.cells[connection_slot as usize].put(Connect {
            target: OwnedTarget::Unix("/nowhere".into()),
            opening: Arc::new(Zeroizing::new(b"EXC1".to_vec())),
            shared: Arc::clone(&share),
            outbound,
            reply,
        });
    }
    (connection_slot as usize, replied, share)
}

/// A connect takes the slot's cell, opens the stream, and answers once the opening is
/// written, on the socket's first writable event.
#[test]
fn a_connect_opens_and_answers_once_the_opening_is_written() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, mut replied, _share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    // The socket's first writable event writes it.
    io.outbound(connection_slot);
    assert!(matches!(replied.try_recv(), Ok(Some(Ok(())))));
    let conn = io.conns[connection_slot].as_ref().expect("opened");
    assert!(conn.socket.is_some());
    assert!(conn.out.is_empty(), "the opening is written");
}

/// The opening waits for the socket's first writable event: written inside `connect`,
/// it would meet a connect still in progress, which macOS answers with `NotConnected`
/// (Linux with `EAGAIN`), and the connection would end before it began.
#[test]
fn the_opening_waits_for_the_connect_to_complete() {
    let (mut io, probe) = io_thread();
    probe.not_connected.store(true, StdOrdering::Relaxed);
    let (connection_slot, mut replied, _share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    let conn = io.conns[connection_slot].as_ref().expect("opened");
    assert!(conn.cause.is_none(), "not ended: {:?}", conn.cause);
    assert!(conn.socket.is_some());
    assert!(matches!(replied.try_recv(), Ok(None)), "not answered yet");

    // The connect completes: the socket's first writable event sends the opening.
    probe.not_connected.store(false, StdOrdering::Relaxed);
    io.outbound(connection_slot);
    assert!(matches!(replied.try_recv(), Ok(Some(Ok(())))));
    let conn = io.conns[connection_slot].as_ref().expect("open");
    assert!(conn.out.is_empty(), "the opening is written");
    assert_eq!(probe.written.lock().unwrap().len(), 4);
}

/// A connector that can't open a stream answers the connect with its error; the slot is
/// kept, closed, until the connecting handle releases it, then freed.
#[test]
fn a_connector_that_fails_answers_the_connect_with_its_error() {
    let (mut io, probe) = io_thread();
    probe.connect_fails.store(true, StdOrdering::Relaxed);
    let (connection_slot, mut replied, share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    match replied.try_recv() {
        Ok(Some(Err(e))) => assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused),
        other => panic!("expected the connector's error, got {other:?}"),
    }
    let conn = io.conns[connection_slot]
        .as_ref()
        .expect("kept until released");
    assert!(conn.socket.is_none());
    assert!(share.is_closed());

    drop(share);
    io.serve(connection_slot, Request::Release.to_bitflag());
    assert!(io.conns[connection_slot].is_none());
    let freed = std::iter::from_fn(|| io.driver.claim()).find(|&s| s == connection_slot as u32);
    assert_eq!(freed, Some(connection_slot as u32));
}

/// A stream the poll won't register answers the connect with the poll's error, and is
/// dropped unopened.
#[test]
fn a_stream_the_poll_refuses_answers_the_connect_with_its_error() {
    let (mut io, probe) = io_thread();
    probe.register_fails.store(true, StdOrdering::Relaxed);
    let (connection_slot, mut replied, share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    match replied.try_recv() {
        Ok(Some(Err(e))) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
        other => panic!("expected the poll's error, got {other:?}"),
    }
    assert!(
        io.conns[connection_slot]
            .as_ref()
            .expect("kept")
            .socket
            .is_none()
    );
    assert_eq!(
        probe.unflushed.load(StdOrdering::Relaxed),
        0,
        "nothing was written"
    );
    assert!(share.is_closed());
}

/// A connect whose handle is gone by the time the IO thread serves it, as a cancelled
/// connect, is opened, then closed and its slot freed in the same pass.
#[test]
fn a_cancelled_connect_is_closed_and_freed() {
    let (mut io, probe) = io_thread();
    let (connection_slot, replied, share) = hand_connect(&io);
    drop((replied, share));
    io.serve(
        connection_slot,
        Request::Connect.to_bitflag() | Request::Release.to_bitflag(),
    );
    assert!(io.conns[connection_slot].is_none());
    assert!(
        probe.deregistered.load(StdOrdering::Relaxed),
        "opened, then closed"
    );
    let freed = std::iter::from_fn(|| io.driver.claim()).find(|&s| s == connection_slot as u32);
    assert_eq!(freed, Some(connection_slot as u32));
}

/// A connect asked for twice is served once: the second finds the cell empty.
#[test]
fn a_connect_is_served_once() {
    let (mut io, probe) = io_thread();
    let (connection_slot, mut replied, _share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    io.serve(connection_slot, Request::Connect.to_bitflag());
    // The socket's first writable event writes the opening, which answers the connect.
    io.outbound(connection_slot);
    assert!(matches!(replied.try_recv(), Ok(Some(Ok(())))));
    assert_eq!(
        probe.written.lock().unwrap().len(),
        4,
        "one opening, written once"
    );
    assert!(
        io.conns[connection_slot]
            .as_ref()
            .expect("opened")
            .socket
            .is_some()
    );
}

/// The probe of the socket a connection slot's connection runs over.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
/// * `connection_slot` - The connection slot.
///
/// # Returns
///
/// The probe.
fn probe_of(io: &IoThread<TestConnector, ProstEncoder>, connection_slot: usize) -> Arc<Probe> {
    let conn = io.conns[connection_slot].as_ref().expect("a connection");
    Arc::clone(&conn.socket.as_ref().expect("open").0)
}

/// A connect is answered only once its opening is flushed, not merely written: a stream
/// holding it back, as TLS does, hasn't sent it.
#[test]
fn a_connect_is_answered_once_the_opening_is_flushed() {
    let (mut io, probe) = io_thread();
    probe.flush_blocked.store(true, StdOrdering::Relaxed);
    let (connection_slot, mut replied, _share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    // The socket's first writable event writes it.
    io.outbound(connection_slot);
    assert_eq!(
        probe.unflushed.load(StdOrdering::Relaxed),
        4,
        "written, held back"
    );
    assert!(
        matches!(replied.try_recv(), Ok(None)),
        "not answered before the flush"
    );

    probe.flush_blocked.store(false, StdOrdering::Relaxed);
    io.flush(connection_slot);
    assert_eq!(probe.unflushed.load(StdOrdering::Relaxed), 0);
    assert!(matches!(replied.try_recv(), Ok(Some(Ok(())))));
}

/// The sending side ends only once what's queued is flushed.
#[test]
fn a_finish_waits_for_the_flush() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, _share) = place(&mut io);
    let probe = probe_of(&io, connection_slot);
    probe.flush_blocked.store(true, StdOrdering::Relaxed);
    io.serve(connection_slot, Request::Finish.to_bitflag());
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 0);

    probe.flush_blocked.store(false, StdOrdering::Relaxed);
    // The next writable event.
    io.outbound(connection_slot);
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 1);
}

/// Ending the sending side that would block, as a `close_notify` that doesn't fit, is
/// tried again on the next writable event, and done once.
#[test]
fn a_shutdown_that_would_block_is_tried_again() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, _share) = place(&mut io);
    let probe = probe_of(&io, connection_slot);
    probe.shutdown_blocked.store(true, StdOrdering::Relaxed);
    io.serve(connection_slot, Request::Finish.to_bitflag());
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 0);
    assert!(!io.conns[connection_slot].as_ref().expect("placed").finished);

    probe.shutdown_blocked.store(false, StdOrdering::Relaxed);
    // The next writable events.
    io.outbound(connection_slot);
    io.outbound(connection_slot);
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 1);
    assert!(io.conns[connection_slot].as_ref().expect("placed").finished);
}

/// A flush that fails ends the session with its error.
#[test]
fn a_failed_flush_ends_the_session() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, _share) = place(&mut io);
    let probe = probe_of(&io, connection_slot);
    probe.flush_fails.store(true, StdOrdering::Relaxed);
    io.flush(connection_slot);
    let conn = io.conns[connection_slot]
        .as_ref()
        .expect("kept until released");
    assert!(conn.socket.is_none());
    assert!(matches!(&conn.cause, Some(End::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe));
}

// ---------------------------------------------------------------------------------------
// The handles' requests
// ---------------------------------------------------------------------------------------

/// A handle's share of a connection slot, on `driver`.
///
/// # Arguments
///
/// * `driver` - The driver.
/// * `connection_slot` - The connection slot.
///
/// # Returns
///
/// The handle, and the connection's shared state.
fn conn_ref(driver: &Arc<Driver>, connection_slot: u32) -> (ConnRef, Arc<ConnShared>) {
    let shared = Arc::new(ConnShared::default());
    let handle = Arc::new(DriverHandle {
        driver: Arc::clone(driver),
    });
    let conn = ConnRef {
        driver: handle,
        connection_slot,
        shared: ManuallyDrop::new(Arc::clone(&shared)),
    };
    (conn, shared)
}

/// Every request has a bit of its own, so a connection slot's word holds any mix of them.
#[test]
fn every_request_has_its_own_bit() {
    let requests = [
        Request::Connect,
        Request::Outbound,
        Request::Finish,
        Request::Close,
        Request::Resume,
        Request::Release,
        Request::Stop,
    ];
    let mut seen = 0;
    for request in requests {
        let bit = request.to_bitflag();
        assert_eq!(bit.count_ones(), 1, "{request:?}");
        assert_eq!(seen & bit, 0, "{request:?} shares a bit");
        seen |= bit;
    }
}

/// Each of a handle's requests asks for its own bit on its own connection slot.
#[test]
fn each_request_asks_its_own_bit() {
    let (_poll, driver) = driver();
    let (conn, _shared) = conn_ref(&driver, 9);
    for (ask, bit) in [
        (
            ConnRef::ask_outbound as fn(&ConnRef),
            Request::Outbound.to_bitflag(),
        ),
        (ConnRef::ask_finish, Request::Finish.to_bitflag()),
        (ConnRef::ask_close, Request::Close.to_bitflag()),
        (ConnRef::ask_resume, Request::Resume.to_bitflag()),
    ] {
        ask(&conn);
        assert_eq!(drained(&driver), [(9, bit)]);
    }
}

/// Dropping a handle gives its share back before asking for the release: when the IO
/// thread serves it, the share is gone already.
#[test]
fn a_dropped_handle_gives_its_share_back_before_the_release() {
    let (_poll, driver) = driver();
    let (conn, shared) = conn_ref(&driver, 4);
    let copy = conn.clone();
    assert_eq!(Arc::strong_count(&shared), 3);
    drop(conn);
    drop(copy);
    let mut released = false;
    driver.requests.drain(|connection_slot, request_bits| {
        if connection_slot == 4 && request_bits & Request::Release.to_bitflag() != 0 {
            assert_eq!(
                Arc::strong_count(&shared),
                1,
                "every share given back first"
            );
            released = true;
        }
    });
    assert!(released);
}

/// The last handle on the IO thread asks it to stop.
#[test]
fn the_last_driver_handle_asks_to_stop() {
    let (_poll, driver) = driver();
    drop(DriverHandle {
        driver: Arc::clone(&driver),
    });
    assert_eq!(
        drained(&driver),
        [(driver.driver_slot(), Request::Stop.to_bitflag())]
    );
}

/// A closed connection's shared state tells the sender so.
#[test]
fn closing_the_shared_state_is_seen() {
    let shared = ConnShared::default();
    assert!(!shared.is_closed());
    shared.close();
    assert!(shared.is_closed());
}

/// A read that would block is pending to the frame reader.
#[test]
fn read_socket_maps_would_block_to_pending() {
    let mut socket = TestSocket(Arc::new(Probe::default()));
    assert!(read_socket(&mut socket, &mut [0; 4]).is_pending());
}

// ---------------------------------------------------------------------------------------
// Reading and writing a socket: frames, backpressure, and IO errors
// ---------------------------------------------------------------------------------------

/// A data frame holding `kind`, header included, as the server writes it.
///
/// # Arguments
///
/// * `kind` - What the `ServerMessage` holds.
///
/// # Returns
///
/// The frame's bytes.
fn frame(kind: V1Kind) -> Vec<u8> {
    let payload = v1::ServerMessage { kind: Some(kind) }.encode_to_vec();
    let mut frame = excelsior_wire::header(payload.len()).to_vec();
    frame.extend_from_slice(&payload);
    frame
}

/// An account event whose data is `data_len` bytes of `marker`: its frame, and its
/// payload, to compare with what is delivered.
///
/// # Arguments
///
/// * `marker` - Every byte of the data.
/// * `data_len` - The data's length.
///
/// # Returns
///
/// The frame and the payload.
fn account_frame(marker: u8, data_len: usize) -> (Vec<u8>, Vec<u8>) {
    let kind = V1Kind::Event(v1::Event {
        payload: Some(v1::event::Payload::Account(v1::Account {
            slot: 1,
            data: vec![marker; data_len],
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            ..v1::Account::default()
        })),
    });
    let payload = v1::ServerMessage {
        kind: Some(kind.clone()),
    }
    .encode_to_vec();
    (frame(kind), payload)
}

/// A joined session placed in a connection slot of `io`, over a socket whose probe the
/// test drives, with a receiver's ring of `capacity`.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
/// * `capacity` - The receiver's ring's capacity.
///
/// # Returns
///
/// The connection slot, the socket's probe, the session's receiving ends, and the
/// receiver's wake counter.
fn placed_session(
    io: &mut IoThread<TestConnector, ProstEncoder>,
    capacity: usize,
) -> (usize, Arc<Probe>, Ends, Arc<Counter>) {
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (mut conn, probe, _outbound) = open_conn();
    conn.out.clear();
    conn.written = 0;
    let (mut session, ends) = session_io(capacity);
    session.joined = None;
    conn.session = Some(session);
    let woken = watch(&conn);
    io.conns[connection_slot] = Some(conn);
    (connection_slot, probe, ends, woken)
}

/// Pops every delivery waiting in the receiver's ring.
///
/// # Arguments
///
/// * `ends` - The session's receiving ends.
///
/// # Returns
///
/// Each delivered event's payload, in order, and whether a pop asked for a resume.
fn pop_all(ends: &mut Ends) -> (Vec<Vec<u8>>, bool) {
    let mut payloads = Vec::new();
    let mut resume = false;
    loop {
        let popped = ends.frames.pop();
        resume |= popped.resume;
        match popped.value {
            Some(Delivery::Event { ptr, .. }) => payloads.push(ptr.as_ref().to_vec()),
            Some(other) => panic!("expected an event, got {other:?}"),
            None => return (payloads, resume),
        }
    }
}

/// Returns the session's end, if it has been told.
///
/// # Arguments
///
/// * `ends` - The session's receiving ends.
///
/// # Returns
///
/// The end.
fn told_end(ends: &mut Ends) -> Option<End> {
    ends.end
        .try_recv()
        .expect("the end's sender is alive or sent")
}

/// One read takes every whole frame the socket holds, delivers each in order, and wakes
/// the receiver once.
#[test]
fn a_read_delivers_every_whole_frame_and_wakes_once() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, woken) = placed_session(&mut io, 8);
    let frames: Vec<_> = (0..3).map(|marker| account_frame(marker, 10)).collect();
    for (bytes, _) in &frames {
        probe.arrive(bytes);
    }
    io.read(connection_slot);
    let (payloads, _) = pop_all(&mut ends);
    let expected: Vec<_> = frames.into_iter().map(|(_, payload)| payload).collect();
    assert_eq!(payloads, expected);
    assert_eq!(
        woken.0.load(StdOrdering::Relaxed),
        1,
        "one wake for the batch"
    );
    assert!(told_end(&mut ends).is_none());
}

/// A frame split across reads is delivered once its last byte arrives, whatever byte it
/// is cut at, its header included.
#[test]
fn a_frame_cut_anywhere_is_delivered_once_whole() {
    let (bytes, payload) = account_frame(7, 40);
    for cut in 1..bytes.len() {
        let (mut io, _) = io_thread();
        let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
        probe.arrive(&bytes[..cut]);
        io.read(connection_slot);
        assert!(pop_all(&mut ends).0.is_empty(), "nothing at {cut} bytes");
        probe.arrive(&bytes[cut..]);
        io.read(connection_slot);
        assert_eq!(
            pop_all(&mut ends).0,
            std::slice::from_ref(&payload),
            "cut at {cut}"
        );
    }
}

/// An interrupted read is tried again at once: the frames behind it are delivered.
#[test]
fn an_interrupted_read_is_tried_again() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    let (bytes, payload) = account_frame(1, 10);
    probe.arrive(&bytes);
    probe.read_interrupts.store(2, StdOrdering::Relaxed);
    io.read(connection_slot);
    assert_eq!(pop_all(&mut ends).0, [payload]);
    assert!(told_end(&mut ends).is_none());
}

/// A full ring stops the reading: the frame it refused is parked, and what the server sent
/// past the read-ahead stays in the socket, which pushes back on the server.
#[test]
fn a_full_ring_stops_reading_and_leaves_the_rest_in_the_socket() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 1);
    // 8 frames of 20 KiB: more than the 64 KiB read-ahead holds.
    for marker in 0..8 {
        probe.arrive(&account_frame(marker, 20 << 10).0);
    }
    io.read(connection_slot);
    let session = io.conns[connection_slot]
        .as_ref()
        .and_then(|conn| conn.session.as_ref())
        .expect("the session");
    assert!(session.parked.is_some(), "the second frame is parked");
    assert!(probe.unread() > 0, "the rest stays in the socket");
    let reads = probe.reads.load(StdOrdering::Relaxed);
    io.read(connection_slot);
    assert_eq!(
        probe.reads.load(StdOrdering::Relaxed),
        reads,
        "a readable event while parked reads nothing"
    );
    let (payloads, resume) = pop_all(&mut ends);
    assert_eq!(payloads.len(), 1);
    assert!(resume, "the pop that made room asks for a resume");
}

/// Resuming delivers the parked frame, then reads on: popping and resuming, the receiver
/// gets every frame, in order, none lost or twice.
#[test]
fn resuming_delivers_every_frame_in_order() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 2);
    let frames: Vec<_> = (0..12)
        .map(|marker| account_frame(marker, 20 << 10))
        .collect();
    for (bytes, _) in &frames {
        probe.arrive(bytes);
    }
    io.read(connection_slot);
    let mut received = Vec::new();
    for _ in 0..frames.len() {
        let (payloads, resume) = pop_all(&mut ends);
        received.extend(payloads);
        if resume {
            io.resume(connection_slot);
        }
    }
    received.extend(pop_all(&mut ends).0);
    let expected: Vec<_> = frames.into_iter().map(|(_, payload)| payload).collect();
    assert_eq!(received.len(), expected.len());
    assert!(received == expected, "every frame once, in order");
    assert_eq!(probe.unread(), 0);
}

/// A resume reads what arrived even with nothing parked: an edge-triggered poll raised no
/// event for bytes that came while the thread wasn't reading.
#[test]
fn a_resume_reads_what_arrived_meanwhile() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    let (bytes, payload) = account_frame(3, 10);
    probe.arrive(&bytes);
    io.resume(connection_slot);
    assert_eq!(pop_all(&mut ends).0, [payload]);
}

/// A read error ends the session after the frames before it, closes the socket, and
/// tells the receiver why.
#[test]
fn a_read_error_ends_the_session_after_the_frames_before_it() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    let frames: Vec<_> = (0..2).map(|marker| account_frame(marker, 10)).collect();
    for (bytes, _) in &frames {
        probe.arrive(bytes);
    }
    *probe.read_error.lock().unwrap() = Some(io::ErrorKind::ConnectionReset);
    io.read(connection_slot);
    let expected: Vec<_> = frames.into_iter().map(|(_, payload)| payload).collect();
    assert_eq!(pop_all(&mut ends).0, expected);
    assert!(matches!(
        told_end(&mut ends),
        Some(End::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
    ));
    let conn = io.conns[connection_slot]
        .as_ref()
        .expect("kept until released");
    assert!(conn.socket.is_none(), "closed");
    assert!(conn.shared.is_closed(), "the sender refuses changes");
    assert!(probe.deregistered.load(StdOrdering::Relaxed));
}

/// A terminal frame ends the sending side before the close: TLS's `close_notify`.
#[test]
fn a_terminal_frame_ends_the_sending_side_before_the_close() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    let mut terminal = [0; excelsior_wire::MAX_TERMINAL_FRAME];
    let len = excelsior_wire::Terminal {
        code: ErrorCode::Shutdown,
        message: "bye",
    }
    .encode(&mut terminal)
    .expect("a terminal frame");
    probe.arrive(&terminal[..len]);
    io.read(connection_slot);
    assert!(matches!(told_end(&mut ends), Some(End::Terminated { .. })));
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 1);
    assert!(probe.deregistered.load(StdOrdering::Relaxed), "then closed");
}

/// A read that fails with records still to send, as the alert a TLS failure queues,
/// flushes them before the socket closes, so the server learns why.
#[test]
fn a_read_error_flushes_the_alert_before_the_close() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    probe.alert_queued.store(true, StdOrdering::Relaxed);
    *probe.read_error.lock().unwrap() = Some(io::ErrorKind::InvalidData);
    io.read(connection_slot);
    assert!(
        !probe.alert_queued.load(StdOrdering::Relaxed),
        "flushed before the close"
    );
    assert!(matches!(
        told_end(&mut ends),
        Some(End::Io(e)) if e.kind() == io::ErrorKind::InvalidData
    ));
    assert!(probe.deregistered.load(StdOrdering::Relaxed), "then closed");
}

/// A read error behind a parked frame reaches the receiver only after every frame before
/// it: reading stops while parked, so the error is met on a resume, and the end is never
/// told while a frame is parked. (It may be told while frames wait in the ring: the
/// receiver pops its ring before it looks at the end.)
#[test]
fn a_read_error_behind_parked_frames_comes_after_them() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 1);
    let frames: Vec<_> = (0..3).map(|marker| account_frame(marker, 10)).collect();
    for (bytes, _) in &frames {
        probe.arrive(bytes);
    }
    *probe.read_error.lock().unwrap() = Some(io::ErrorKind::ConnectionReset);
    io.read(connection_slot);
    let mut received = Vec::new();
    let mut end = None;
    loop {
        let parked = io.conns[connection_slot]
            .as_ref()
            .and_then(|conn| conn.session.as_ref())
            .is_some_and(|session| session.parked.is_some());
        if let Some(told) = told_end(&mut ends) {
            assert!(!parked, "an end told while a frame is parked");
            end = Some(told);
        }
        let (payloads, resume) = pop_all(&mut ends);
        received.extend(payloads);
        if !resume {
            break;
        }
        io.resume(connection_slot);
    }
    let expected: Vec<_> = frames.into_iter().map(|(_, payload)| payload).collect();
    assert_eq!(received, expected);
    let end = end.or_else(|| told_end(&mut ends));
    assert!(matches!(end, Some(End::Io(_))));
}

/// The end of the stream without a terminal frame ends the session as an unexpected end,
/// between frames or inside one.
#[test]
fn the_end_of_the_stream_is_an_unexpected_eof() {
    let (bytes, _) = account_frame(1, 10);
    for sent in [0, 2, bytes.len() - 1] {
        let (mut io, _) = io_thread();
        let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
        probe.arrive(&bytes[..sent]);
        probe.read_eof.store(true, StdOrdering::Relaxed);
        io.read(connection_slot);
        assert!(pop_all(&mut ends).0.is_empty());
        assert!(
            matches!(
                told_end(&mut ends),
                Some(End::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
            ),
            "after {sent} bytes"
        );
    }
}

/// A terminal frame ends the session with its code, after the frames before it; nothing
/// after it is delivered.
#[test]
fn a_terminal_frame_ends_the_session_and_nothing_after_it_is_read() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    let (before, payload) = account_frame(1, 10);
    probe.arrive(&before);
    let mut terminal = [0; excelsior_wire::MAX_TERMINAL_FRAME];
    let len = excelsior_wire::Terminal {
        code: ErrorCode::SlowConsumer,
        message: "behind",
    }
    .encode(&mut terminal)
    .expect("a terminal frame");
    probe.arrive(&terminal[..len]);
    probe.arrive(&account_frame(2, 10).0);
    io.read(connection_slot);
    assert_eq!(pop_all(&mut ends).0, [payload]);
    assert!(matches!(
        told_end(&mut ends),
        Some(End::Terminated {
            code: ErrorCode::SlowConsumer,
            ..
        })
    ));
}

/// A read of a closed connection, or of an empty connection slot, does nothing.
#[test]
fn a_read_of_a_closed_connection_does_nothing() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    io.serve(connection_slot, Request::Close.to_bitflag());
    probe.arrive(&account_frame(1, 10).0);
    io.read(connection_slot);
    assert_eq!(probe.reads.load(StdOrdering::Relaxed), 0);
    assert!(pop_all(&mut ends).0.is_empty());
    let free_slot = io.driver.claim().expect("a free slot") as usize;
    io.read(free_slot);
}

/// Queues a filter change on a placed session's connection, as its sender does.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
/// * `connection_slot` - The connection slot.
/// * `key_count` - How many addresses the change replaces the lists with.
fn queue_change(
    io: &mut IoThread<TestConnector, ProstEncoder>,
    connection_slot: usize,
    key_count: usize,
) {
    let keys = (0..key_count).map(|n| {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&(n as u64).to_le_bytes());
        key
    });
    let change = writes_change(1, keys);
    io.send(connection_slot, &ClientMessage::UpdateFilter(&change));
}

/// A socket that takes only part of the bytes keeps the rest for its next writable event,
/// and every byte goes out once, in order.
#[test]
fn a_socket_taking_part_of_the_bytes_gets_the_rest_later() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    *probe.write_room.lock().unwrap() = Some(1000);
    queue_change(&mut io, connection_slot, 2000);
    let queued = io.conns[connection_slot]
        .as_ref()
        .expect("the connection")
        .out
        .to_vec();
    io.flush(connection_slot);
    {
        let conn = io.conns[connection_slot].as_ref().expect("the connection");
        assert_eq!(conn.written, 1000, "what the socket took");
        assert_eq!(conn.out.len(), queued.len(), "the rest waits");
    }
    for _ in 0..queued.len() / 1000 + 1 {
        *probe.write_room.lock().unwrap() = Some(1000);
        io.flush(connection_slot);
    }
    let conn = io.conns[connection_slot].as_ref().expect("the connection");
    assert!(conn.out.is_empty(), "all written");
    assert_eq!(
        *probe.written.lock().unwrap(),
        queued,
        "once each, in order"
    );
    assert!(told_end(&mut ends).is_none());
}

/// Reading carries on while the socket takes no more writes: incoming frames don't wait
/// for outgoing bytes.
#[test]
fn reading_carries_on_while_writes_are_held_back() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    *probe.write_room.lock().unwrap() = Some(0);
    queue_change(&mut io, connection_slot, 100);
    io.flush(connection_slot);
    let (bytes, payload) = account_frame(5, 10);
    probe.arrive(&bytes);
    io.read(connection_slot);
    assert_eq!(pop_all(&mut ends).0, [payload]);
    let conn = io.conns[connection_slot].as_ref().expect("the connection");
    assert!(!conn.out.is_empty(), "the change still waits to be written");
    assert!(conn.socket.is_some());
}

/// A write that fails ends the session with its error, and closes the socket.
#[test]
fn a_write_error_ends_the_session_with_it() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    probe.write_fails.store(true, StdOrdering::Relaxed);
    queue_change(&mut io, connection_slot, 1);
    io.flush(connection_slot);
    assert!(matches!(
        told_end(&mut ends),
        Some(End::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe
    ));
    let conn = io.conns[connection_slot]
        .as_ref()
        .expect("kept until released");
    assert!(conn.socket.is_none());
    assert!(conn.out.is_empty(), "what was queued is dropped");
}

/// A write that takes nothing ends the session: the socket will never take more.
#[test]
fn a_write_of_nothing_ends_the_session() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    probe.write_zero.store(true, StdOrdering::Relaxed);
    queue_change(&mut io, connection_slot, 1);
    io.flush(connection_slot);
    assert!(matches!(
        told_end(&mut ends),
        Some(End::Io(e)) if e.kind() == io::ErrorKind::WriteZero
    ));
}

/// An interrupted write is tried again at once.
#[test]
fn an_interrupted_write_is_tried_again() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    probe.write_interrupts.store(3, StdOrdering::Relaxed);
    queue_change(&mut io, connection_slot, 1);
    let queued = io.conns[connection_slot]
        .as_ref()
        .expect("the connection")
        .out
        .to_vec();
    io.flush(connection_slot);
    assert_eq!(*probe.written.lock().unwrap(), queued);
    assert!(told_end(&mut ends).is_none());
}

/// A write error on one connection leaves another of the same thread running.
#[test]
fn an_error_on_one_connection_leaves_the_others_running() {
    let (mut io, _) = io_thread();
    let (broken, broken_probe, mut broken_ends, _) = placed_session(&mut io, 8);
    let (healthy, healthy_probe, mut healthy_ends, _) = placed_session(&mut io, 8);
    *broken_probe.read_error.lock().unwrap() = Some(io::ErrorKind::ConnectionReset);
    io.read(broken);
    let (bytes, payload) = account_frame(9, 10);
    healthy_probe.arrive(&bytes);
    io.read(healthy);
    assert!(matches!(told_end(&mut broken_ends), Some(End::Io(_))));
    assert_eq!(pop_all(&mut healthy_ends).0, [payload]);
    assert!(told_end(&mut healthy_ends).is_none());
}

// ---------------------------------------------------------------------------------------
// What the runtime counts, for its metrics
// ---------------------------------------------------------------------------------------

/// The connections a runtime holds are its claimed connection slots, counted from the
/// bitmap without the bits past the limit, at any limit.
#[test]
fn the_connection_count_is_the_claimed_slots() {
    for limit in [1, 8, 64, 65, 130] {
        let poll = MioPoll::new().expect("a poll");
        let driver = Driver::new(poll.registry(), limit).expect("a driver");
        assert_eq!(driver.connection_count(), 0, "limit {limit}");
        assert_eq!(driver.max_connections(), limit);
        let claimed: Vec<u32> = std::iter::from_fn(|| driver.claim()).collect();
        assert_eq!(
            driver.connection_count(),
            limit,
            "every slot, limit {limit}"
        );
        driver.free(claimed[0]);
        assert_eq!(
            driver.connection_count(),
            limit - 1,
            "one freed, limit {limit}"
        );
    }
}

/// Every runtime gets an index of its own, in the order they start.
#[test]
fn each_runtime_has_its_own_index() {
    let (_first_poll, first) = driver();
    let (_second_poll, second) = driver();
    assert!(second.runtime_idx() > first.runtime_idx());
}

/// A read counts the bytes it took from the socket, and each event it delivers, but not
/// a `FilterUpdated`.
#[test]
fn a_read_counts_its_bytes_and_events() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    io.conns[connection_slot]
        .as_mut()
        .and_then(|conn| conn.session.as_mut())
        .expect("the session")
        .sent = 1;
    let mut bytes = Vec::new();
    for marker in 0..3 {
        bytes.extend(account_frame(marker, 10).0);
    }
    bytes.extend(frame(V1Kind::FilterUpdated(v1::FilterUpdated {
        request_id: 1,
    })));
    probe.arrive(&bytes);
    io.read(connection_slot);
    let counters = io.driver.counters();
    assert_eq!(counters.received.get(), bytes.len() as u64);
    assert_eq!(
        counters.events_received.get(),
        3,
        "the FilterUpdated isn't an event"
    );
    let _ = pop_all_deliveries(&mut ends);
}

/// Pops every delivery waiting in the receiver's ring, events and answers alike.
///
/// # Arguments
///
/// * `ends` - The session's receiving ends.
///
/// # Returns
///
/// How many were popped.
fn pop_all_deliveries(ends: &mut Ends) -> usize {
    std::iter::from_fn(|| ends.frames.pop().value).count()
}

/// Every park is counted: the first, and one again on a resume that finds the ring full.
/// An event parked and delivered later is counted once.
#[test]
fn every_park_is_counted_and_each_event_once() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 1);
    for marker in 0..4 {
        probe.arrive(&account_frame(marker, 10).0);
    }
    io.read(connection_slot);
    assert_eq!(io.driver.counters().parks.get(), 1);
    assert_eq!(
        io.driver.counters().events_received.get(),
        2,
        "one in the ring, one parked"
    );

    let mut received = pop_all(&mut ends).0.len();
    io.resume(connection_slot);
    assert_eq!(
        io.driver.counters().parks.get(),
        2,
        "the next frame parked again"
    );
    while received < 4 {
        let (payloads, resume) = pop_all(&mut ends);
        received += payloads.len();
        if resume {
            io.resume(connection_slot);
        }
    }
    assert_eq!(
        io.driver.counters().events_received.get(),
        4,
        "each event once"
    );
}

/// While the last batch isn't all out, queued changes stay in the sender's ring, so its
/// bound refuses more; once the socket takes everything, they go out, in order.
#[test]
fn queued_changes_wait_while_the_socket_holds_the_last_batch() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (mut conn, probe, mut outbound) = open_conn();
    conn.out.clear();
    conn.written = 0;
    io.conns[connection_slot] = Some(conn);
    let change = |id: u64| Outgoing::Update(writes_change(id, [[id as u8; 32]]));
    // The socket takes 10 bytes, then blocks.
    *probe.write_room.lock().unwrap() = Some(10);
    for id in 1..=2 {
        assert!(outbound.push(change(id)).is_ok());
    }
    io.serve(connection_slot, Request::Outbound.to_bitflag());
    let held = io.conns[connection_slot].as_ref().expect("open").out.len();
    assert!(held > 10, "both taken, part written");
    // More changes, asked for: none is taken while bytes wait.
    for id in 3..=4 {
        assert!(outbound.push(change(id)).is_ok());
    }
    io.serve(connection_slot, Request::Outbound.to_bitflag());
    assert_eq!(
        io.conns[connection_slot].as_ref().expect("open").out.len(),
        held,
        "nothing more taken"
    );
    // The ring fills: its bound is the sender's backpressure.
    let mut queued = 2;
    while outbound.push(change(10 + queued)).is_ok() {
        queued += 1;
    }
    assert_eq!(queued, UPDATE_QUEUE as u64);
    // The socket drains, and says it is writable: every change goes out.
    *probe.write_room.lock().unwrap() = None;
    io.outbound(connection_slot);
    assert!(!io.holds_unsent(connection_slot));
    let written = probe.written.lock().unwrap().len();
    assert!(written > held, "the later changes went out too");
    assert!(outbound.push(change(99)).is_ok(), "room in the ring again");
}

/// A sender refilling its ring as fast as the thread drains it doesn't keep the thread
/// in `outbound`: one call takes at most a ring's worth, and returns.
#[test]
fn a_refilling_sender_doesnt_hold_the_thread() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (mut conn, _probe, mut outbound) = open_conn();
    conn.out.clear();
    conn.written = 0;
    io.conns[connection_slot] = Some(conn);
    let stop = Arc::new(AtomicBool::new(false));
    let pushed = Arc::new(AtomicUsize::new(0));
    let producer = {
        let (stop, pushed) = (Arc::clone(&stop), Arc::clone(&pushed));
        std::thread::spawn(move || {
            let mut id = 1;
            while !stop.load(StdOrdering::Relaxed) {
                let change = Outgoing::Update(writes_change(id, [[7; 32]]));
                if outbound.push(change).is_ok() {
                    id += 1;
                    pushed.fetch_add(1, StdOrdering::Relaxed);
                }
            }
        })
    };
    // Once the producer is going.
    while pushed.load(StdOrdering::Relaxed) < UPDATE_QUEUE {
        std::thread::yield_now();
    }
    let start = std::time::Instant::now();
    io.outbound(connection_slot);
    let took = start.elapsed();
    stop.store(true, StdOrdering::Relaxed);
    producer.join().unwrap();
    assert!(
        took < Duration::from_millis(500),
        "outbound held the thread {took:?}"
    );
}

/// The sender gone with changes still queued behind a blocked flush: the sending side
/// ends only after they are all written.
#[test]
fn a_finish_waits_for_the_changes_still_queued() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (mut conn, probe, mut outbound) = open_conn();
    conn.out.clear();
    conn.written = 0;
    io.conns[connection_slot] = Some(conn);
    let change = |id: u64| Outgoing::Update(writes_change(id, [[id as u8; 32]]));
    // A first change, cut by a socket that takes 10 bytes; two more wait in the ring.
    *probe.write_room.lock().unwrap() = Some(10);
    assert!(outbound.push(change(1)).is_ok());
    io.serve(connection_slot, Request::Outbound.to_bitflag());
    for id in 2..=3 {
        assert!(outbound.push(change(id)).is_ok());
    }
    drop(outbound);
    io.serve(
        connection_slot,
        Request::Outbound.to_bitflag() | Request::Finish.to_bitflag(),
    );
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 0, "bytes wait");
    // The socket drains: the first change's rest, then the two, then the end.
    *probe.write_room.lock().unwrap() = None;
    io.outbound(connection_slot);
    assert_eq!(probe.shutdowns.load(StdOrdering::Relaxed), 1);
    let written = probe.written.lock().unwrap().len();
    assert_eq!(
        *probe.written_at_shutdown.lock().unwrap(),
        Some(written),
        "nothing written after the end"
    );
    assert!(!io.holds_unsent(connection_slot));
}

/// A buffer a burst grew is given back once everything is out: the connection doesn't
/// keep the burst's size for its life.
#[test]
fn a_drained_buffer_gives_back_what_a_burst_grew() {
    let (mut io, _) = io_thread();
    let (connection_slot, _probe, _ends, _) = placed_session(&mut io, 8);
    queue_change(&mut io, connection_slot, 20_000);
    let grown = io.conns[connection_slot]
        .as_ref()
        .expect("placed")
        .out
        .capacity();
    assert!(grown > MAX_KEPT_OUT, "{grown}");
    io.flush(connection_slot);
    let conn = io.conns[connection_slot].as_ref().expect("placed");
    assert!(conn.out.is_empty());
    assert!(
        conn.out.capacity() <= MAX_KEPT_OUT,
        "{}",
        conn.out.capacity()
    );
}

/// A read takes at most `READ_BUDGET` frames, then leaves the connection to be read again
/// on the loop's next pass: a stream of tiny events doesn't keep the thread in one read.
/// The next turn takes the rest, and a read that ends dry isn't queued again.
#[test]
fn a_read_stops_at_its_budget_and_is_taken_up_again() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 4096);
    let total = READ_BUDGET + READ_BUDGET / 2;
    let mut expected = Vec::new();
    for marker in 0..total {
        let (bytes, payload) = account_frame(marker as u8, 1);
        probe.arrive(&bytes);
        expected.push(payload);
    }
    io.read(connection_slot);
    assert_eq!(io.reads_left, [connection_slot]);
    let (first, _) = pop_all(&mut ends);
    assert_eq!(first.len(), READ_BUDGET);
    // The loop's next pass.
    for slot in mem::take(&mut io.reads_left) {
        io.read(slot);
    }
    assert!(
        io.reads_left.is_empty(),
        "read to the end, not queued again"
    );
    let (rest, _) = pop_all(&mut ends);
    assert_eq!([first, rest].concat(), expected);
}

/// A write counts only the bytes the socket took.
#[test]
fn a_write_counts_the_bytes_the_socket_took() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, _ends, _) = placed_session(&mut io, 8);
    *probe.write_room.lock().unwrap() = Some(100);
    queue_change(&mut io, connection_slot, 50);
    io.flush(connection_slot);
    assert_eq!(io.driver.counters().sent.get(), 100);
    *probe.write_room.lock().unwrap() = None;
    io.flush(connection_slot);
    assert_eq!(
        io.driver.counters().sent.get(),
        probe.written.lock().unwrap().len() as u64
    );
}

/// A joined session's end is counted once, by its cause, however many failures follow.
#[test]
fn a_sessions_end_is_counted_once() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, _ends, _) = placed_session(&mut io, 8);
    *probe.read_error.lock().unwrap() = Some(io::ErrorKind::ConnectionReset);
    io.read(connection_slot);
    probe.write_fails.store(true, StdOrdering::Relaxed);
    io.flush(connection_slot);
    io.read(connection_slot);
    let ended = stats_of(&io.driver).sessions_ended;
    assert_eq!(ended.io, 1);
    assert_eq!((ended.terminated(), ended.protocol, ended.alloc), (0, 0, 0));
}

/// What a driver has counted, as the client's metrics read it.
///
/// # Arguments
///
/// * `driver` - The driver.
///
/// # Returns
///
/// Its [`ClientStats`](crate::metrics::ClientStats).
fn stats_of(driver: &Arc<Driver>) -> crate::metrics::ClientStats {
    crate::metrics::ClientMetrics::new(Arc::clone(driver)).stats()
}

/// A connection that fails before its connect is answered is the connect's failure,
/// counted by the connecting handle, not a session's end.
#[test]
fn a_failure_before_the_connect_is_answered_isnt_a_sessions_end() {
    let (poll, driver) = driver();
    let (mut conn, _probe, _outbound) = open_conn();
    let (reply, _replied) = oneshot::channel();
    conn.connect_reply = Some(reply);
    end(
        &poll,
        &mut conn,
        End::Io(io::ErrorKind::ConnectionReset.into()),
        driver.counters(),
    );
    assert_eq!(stats_of(&driver).sessions_ended.io, 0);
}

/// An end that came before the thread took the `Join` is counted when the join is told.
#[test]
fn an_end_before_the_join_is_counted_when_the_join_is_told() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (mut conn, _probe, _outbound) = open_conn();
    end(&io.poll, &mut conn, shutdown(), io.driver.counters());
    assert_eq!(
        stats_of(&io.driver).sessions_ended.terminated(),
        0,
        "no session yet"
    );
    io.conns[connection_slot] = Some(conn);
    let (session, mut ends) = session_io(8);
    io.join(
        connection_slot,
        &slot_status(),
        Session {
            alloc: session.alloc,
            inbound: session.inbound,
            joined: session.joined.expect("a pending join"),
            end: session.end.expect("an end"),
        },
    );
    assert!(matches!(
        ends.joined.try_recv(),
        Ok(Some(Err(End::Terminated { .. })))
    ));
    let ended = stats_of(&io.driver).sessions_ended;
    assert_eq!(ended.terminated_with(ErrorCode::Shutdown), 1);
    assert_eq!(ended.terminated(), 1);
}

// --- Deadlines -------------------------------------------------------------------------

/// Places a connection waiting for its connect's answer, with a deadline.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
/// * `deadline` - When the connect times out.
///
/// # Returns
///
/// The connection slot, and where the connect's answer arrives.
fn connecting(
    io: &mut IoThread<TestConnector, ProstEncoder>,
    deadline: Instant,
) -> (usize, oneshot::Receiver<io::Result<()>>) {
    let (connection_slot, _share) = place(io);
    let (reply, replied) = oneshot::channel();
    let conn = io.conns[connection_slot].as_mut().expect("placed");
    conn.connect_reply = Some(reply);
    conn.deadline = Some(deadline);
    io.connect_deadlines.push_back((deadline, connection_slot));
    (connection_slot, replied)
}

/// Places a connection whose join waits for `Joined`, with a deadline.
///
/// # Arguments
///
/// * `io` - The IO thread's state.
/// * `deadline` - When the join times out.
///
/// # Returns
///
/// The connection slot, and the session's receiving ends.
fn joining(io: &mut IoThread<TestConnector, ProstEncoder>, deadline: Instant) -> (usize, Ends) {
    let (connection_slot, _share) = place(io);
    let (session, ends) = session_io(8);
    let conn = io.conns[connection_slot].as_mut().expect("placed");
    conn.session = Some(session);
    conn.deadline = Some(deadline);
    io.join_deadlines.push_back((deadline, connection_slot));
    (connection_slot, ends)
}

/// A connect still unanswered at its deadline fails with `TimedOut`, and its socket
/// closes; one nanosecond earlier, nothing happens.
#[test]
fn a_connect_past_its_deadline_times_out() {
    let (mut io, _probe) = io_thread();
    let deadline = Instant::now() + Duration::from_secs(10);
    let (connection_slot, mut replied) = connecting(&mut io, deadline);
    io.expire(deadline - Duration::from_nanos(1));
    assert!(matches!(replied.try_recv(), Ok(None)), "not yet");
    assert_eq!(io.next_deadline(), Some(deadline));
    io.expire(deadline);
    match replied.try_recv() {
        Ok(Some(Err(e))) => {
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            assert!(e.to_string().contains("complete the connection"), "{e}");
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
    assert!(
        io.conns[connection_slot]
            .as_ref()
            .expect("kept")
            .socket
            .is_none()
    );
    assert_eq!(io.next_deadline(), None);
}

/// A join still waiting for `Joined` at its deadline fails with `TimedOut`.
#[test]
fn a_join_past_its_deadline_times_out() {
    let (mut io, _probe) = io_thread();
    let deadline = Instant::now() + Duration::from_secs(10);
    let (connection_slot, mut ends) = joining(&mut io, deadline);
    io.expire(deadline - Duration::from_nanos(1));
    assert!(matches!(ends.joined.try_recv(), Ok(None)), "not yet");
    io.expire(deadline + Duration::from_secs(1));
    match ends.joined.try_recv() {
        Ok(Some(Err(End::Io(e)))) => {
            assert_eq!(e.kind(), io::ErrorKind::TimedOut);
            assert!(e.to_string().contains("answer the Join"), "{e}");
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
    assert!(
        io.conns[connection_slot]
            .as_ref()
            .expect("kept")
            .socket
            .is_none()
    );
}

/// A connection past the step its deadline was for is left alone: a connect answered, a
/// join answered by `Joined`.
#[test]
fn a_deadline_whose_step_is_done_does_nothing() {
    let (mut io, _probe) = io_thread();
    let deadline = Instant::now();
    let (connected, _replied) = connecting(&mut io, deadline);
    // Answered: the connect's reply is gone.
    io.conns[connected].as_mut().expect("placed").connect_reply = None;
    let (joined, mut ends) = joining(&mut io, deadline);
    io.conns[joined]
        .as_mut()
        .expect("placed")
        .session
        .as_mut()
        .expect("a session")
        .joined = None;
    io.expire(deadline + Duration::from_secs(60));
    assert!(io.conns[connected].as_ref().expect("kept").socket.is_some());
    assert!(io.conns[joined].as_ref().expect("kept").socket.is_some());
    assert_eq!(ends.end.try_recv().err(), None, "nothing ended");
    assert_eq!(io.next_deadline(), None, "both entries are gone");
}

/// A deadline left in the queue by a connection whose slot now holds another, with a
/// deadline of its own, never ends the new one early.
#[test]
fn a_stale_deadline_never_ends_a_later_connection() {
    let (mut io, _probe) = io_thread();
    let early = Instant::now();
    let later = early + Duration::from_secs(10);
    let (connection_slot, mut replied) = connecting(&mut io, later);
    // An entry of an earlier connection of the slot, which the queue still holds.
    io.connect_deadlines.push_front((early, connection_slot));
    io.expire(early + Duration::from_secs(1));
    assert!(
        matches!(replied.try_recv(), Ok(None)),
        "its own deadline hasn't passed"
    );
    assert_eq!(io.next_deadline(), Some(later));
}

/// The next deadline is the earliest of both queues.
#[test]
fn the_next_deadline_is_the_earliest_of_connects_and_joins() {
    let (mut io, _probe) = io_thread();
    let now = Instant::now();
    assert_eq!(io.next_deadline(), None);
    connecting(&mut io, now + Duration::from_secs(5));
    joining(&mut io, now + Duration::from_secs(3));
    assert_eq!(io.next_deadline(), Some(now + Duration::from_secs(3)));
}

/// A timeout too long for the clock to hold, such as `Duration::MAX`, is no deadline: the
/// connect and the join go on, and nothing is ever due.
#[test]
fn a_timeout_past_the_clock_is_no_deadline() {
    let (mut io, _probe) = io_thread();
    io.deadlines = Deadlines {
        connect: Duration::MAX,
        join: Duration::MAX,
    };
    let (connection_slot, _replied, _share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    let conn = io.conns[connection_slot].as_ref().expect("opened");
    assert!(conn.socket.is_some());
    assert_eq!(conn.deadline, None);
    assert_eq!(io.next_deadline(), None);

    let joining_slot = io.driver.claim().expect("a free slot") as usize;
    let (conn, _probe, _outbound) = open_conn();
    io.conns[joining_slot] = Some(conn);
    let (session, mut ends) = session_io(8);
    io.join(
        joining_slot,
        &slot_status(),
        Session {
            alloc: session.alloc,
            inbound: session.inbound,
            joined: session.joined.expect("a pending join"),
            end: session.end.expect("an end"),
        },
    );
    assert_eq!(
        io.conns[joining_slot].as_ref().expect("joining").deadline,
        None
    );
    assert_eq!(io.next_deadline(), None);
    io.expire(Instant::now() + Duration::from_secs(1 << 30));
    assert!(matches!(ends.joined.try_recv(), Ok(None)), "still waiting");
}

// ---------------------------------------------------------------------------------------
// The thread stopping: everyone waiting on it is answered
// ---------------------------------------------------------------------------------------

/// Runs a future to completion on this thread, parking between polls.
///
/// # Arguments
///
/// * `future` - The future.
///
/// # Returns
///
/// Its output.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    /// Unparks the blocked thread.
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        std::thread::park_timeout(Duration::from_secs(5));
    }
}

/// Returns whether an error is the one a stopped IO thread answers with.
///
/// # Arguments
///
/// * `error` - The error.
///
/// # Returns
///
/// `true` if it is [`thread_stopped`]'s.
fn is_thread_stopped(error: &io::Error) -> bool {
    error.to_string() == thread_stopped().to_string()
}

/// A connect handed over but not served yet is answered when the thread stops.
#[test]
fn a_stopped_thread_answers_a_connect_left_in_its_cell() {
    let (io, _probe) = io_thread();
    let driver = Arc::clone(&io.driver);
    let (connection_slot, mut replied, _share) = hand_connect(&io);
    drop(io);
    match replied.try_recv() {
        Ok(Some(Err(e))) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's error, got {other:?}"),
    }
    assert!(driver.cells[connection_slot].take().is_none(), "taken once");
    assert!(driver.stop.is_stopped());
}

/// A connect still waiting for its opening to go out is answered when the thread stops.
#[test]
fn a_stopped_thread_answers_a_connect_in_progress() {
    let (mut io, _probe) = io_thread();
    let (connection_slot, mut replied, _share) = hand_connect(&io);
    io.serve(connection_slot, Request::Connect.to_bitflag());
    assert!(matches!(replied.try_recv(), Ok(None)), "not answered yet");
    drop(io);
    match replied.try_recv() {
        Ok(Some(Err(e))) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's error, got {other:?}"),
    }
}

/// A `Join` pushed on the sender's ring and never taken is answered when the thread
/// stops: its join doesn't wait for good.
#[test]
fn a_stopped_thread_answers_a_join_left_in_the_ring() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (conn, _probe, mut outbound) = open_conn();
    io.conns[connection_slot] = Some(conn);
    let (inbound, _frames) = ring::channel(8);
    let (joined, mut joining) = oneshot::channel();
    let (end, _ended) = oneshot::channel();
    let join = Outgoing::Join {
        subscription: Subscription::new(),
        session: Session {
            alloc: ErasedAlloc::new(HeapAllocator),
            inbound,
            joined,
            end,
        },
    };
    assert!(outbound.push(join).is_ok());
    drop(io);
    match joining.try_recv() {
        Ok(Some(Err(End::Io(e)))) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's error, got {other:?}"),
    }
}

/// A join waiting for `Joined` is answered when the thread stops; the receiver isn't
/// told, since the join is the one waiting.
#[test]
fn a_stopped_thread_answers_a_join_waiting_for_joined() {
    let (mut io, _) = io_thread();
    let connection_slot = io.driver.claim().expect("a free slot") as usize;
    let (mut conn, _probe, _outbound) = open_conn();
    let (session, mut ends) = session_io(8);
    assert!(session.joined.is_some(), "waiting for Joined");
    conn.session = Some(session);
    io.conns[connection_slot] = Some(conn);
    drop(io);
    match ends.joined.try_recv() {
        Ok(Some(Err(End::Io(e)))) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's error, got {other:?}"),
    }
    assert!(
        !matches!(ends.end.try_recv(), Ok(Some(_))),
        "the end isn't sent too"
    );
}

/// A live session's receiver gets its end, and is woken, when the thread stops.
#[test]
fn a_stopped_thread_ends_every_session() {
    let (mut io, _) = io_thread();
    let (_, _probe, mut ends, woken) = placed_session(&mut io, 8);
    drop(io);
    match told_end(&mut ends) {
        Some(End::Io(e)) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's end, got {other:?}"),
    }
    assert_eq!(
        woken.0.load(StdOrdering::Relaxed),
        1,
        "the receiver was woken"
    );
}

/// An end waiting behind a frame the receiver's full ring refused is delivered when the
/// thread stops, the parked frame dropped: no thread is left to deliver it later.
#[test]
fn a_stopped_thread_delivers_an_end_waiting_behind_a_parked_frame() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 1);
    for marker in 0..8 {
        probe.arrive(&account_frame(marker, 20 << 10).0);
    }
    io.read(connection_slot);
    end(
        &io.poll,
        io.conns[connection_slot].as_mut().expect("placed"),
        shutdown(),
        io.driver.counters(),
    );
    assert!(
        told_end(&mut ends).is_none(),
        "the end waits behind the parked frame"
    );
    drop(io);
    let (payloads, _) = pop_all(&mut ends);
    assert_eq!(
        payloads.len(),
        1,
        "the frame in the ring, not the parked one"
    );
    assert!(matches!(told_end(&mut ends), Some(End::Terminated { .. })));
}

/// A handover after the thread stopped sees it, so the handle answers itself.
#[test]
fn a_handover_after_the_stop_is_refused() {
    let (_poll, driver) = driver();
    let (conn, _share) = conn_ref(&driver, 0);
    assert!(conn.hand_over(|_| ()).thread_running);
    driver.stop.stop_then(|| ());
    let handed = conn.hand_over(|_| 7);
    assert_eq!(handed.result, 7);
    assert!(!handed.thread_running);
}

/// A connect made after the thread stopped fails at once, without claiming a slot.
#[test]
fn a_connect_after_the_stop_fails_at_once() {
    let (_poll, driver) = driver();
    driver.stop.stop_then(|| ());
    let handle = Arc::new(DriverHandle {
        driver: Arc::clone(&driver),
    });
    let opening = Arc::new(Zeroizing::new(b"EXC1".to_vec()));
    let result = block_on(connect(
        &handle,
        OwnedTarget::Unix("/nowhere".into()),
        opening,
    ));
    match result {
        Err(ConnectError::Io(e)) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's error, got {:?}", other.map(|_| ())),
    }
    assert_eq!(driver.connection_count(), 0);
}

/// The reported hang: an IO thread that dies (here its connector panics; a failed poll
/// leaves the same way) answers the connect it was serving, and a connect made after
/// fails at once, instead of waiting for good.
#[test]
fn a_connect_never_waits_for_a_dead_thread() {
    let probe = Arc::new(Probe::default());
    probe.connect_panics.store(true, StdOrdering::Relaxed);
    let handle = start(
        TestConnector(Arc::clone(&probe)),
        "exc1-test-io".into(),
        None,
        4,
        ProstEncoder,
        Deadlines {
            connect: DEFAULT_CONNECT_TIMEOUT,
            join: DEFAULT_JOIN_TIMEOUT,
        },
        0,
    )
    .expect("the thread starts");
    let opening = Arc::new(Zeroizing::new(b"EXC1".to_vec()));
    let first = block_on(connect(
        &handle,
        OwnedTarget::Unix("/nowhere".into()),
        Arc::clone(&opening),
    ));
    assert!(
        matches!(first, Err(ConnectError::Io(_))),
        "answered, not hung"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !handle.driver.stop.is_stopped() {
        assert!(
            Instant::now() < deadline,
            "the thread never marked itself stopped"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let second = block_on(connect(
        &handle,
        OwnedTarget::Unix("/nowhere".into()),
        opening,
    ));
    match second {
        Err(ConnectError::Io(e)) => assert!(is_thread_stopped(&e), "{e}"),
        other => panic!("expected the stop's error, got {:?}", other.map(|_| ())),
    }
}

/// A delta pool of size 0, every block on the heap: for sessions and threads the tests
/// build by hand.
///
/// # Returns
///
/// The pool, shared.
fn heap_deltas() -> std::rc::Rc<std::cell::RefCell<DeltaPool>> {
    DeltaPool::new(0, Arc::default())
        .expect("a pool of size 0")
        .shared()
}

// ---------------------------------------------------------------------------------------
// The session's key table
// ---------------------------------------------------------------------------------------

/// A key table frame's payload setting `entries` at `version`.
fn key_table_payload(version: u32, entries: &[(u16, [u8; 32])]) -> Vec<u8> {
    let mut payload = vec![0; excelsior_wire::MAX_KEY_TABLE_PAYLOAD];
    let len = KeyTableFrame::write(
        version,
        entries
            .iter()
            .map(|(key_table_index, key)| (*key_table_index, key)),
        &mut payload,
    )
    .expect("fits");
    payload.truncate(len);
    payload
}

/// A key table frame applies to a joined session's table, version after version.
#[test]
fn a_key_table_frame_applies_to_the_session_table() {
    use excelsior_wire::keys::KeyLookup;
    let (mut session, _ends) = joined_session(0);
    let first = BufPtr::from_box(key_table_payload(4, &[(1, [3; 32])]).into_boxed_slice());
    apply_key_table(Some(&mut session), &first).expect("applies");
    let next = BufPtr::from_box(key_table_payload(5, &[(2, [4; 32])]).into_boxed_slice());
    apply_key_table(Some(&mut session), &next).expect("applies");
    assert_eq!(session.key_table.key(1), Ok(&[3; 32]));
    assert_eq!(session.key_table.key(2), Ok(&[4; 32]));
}

/// A key table frame before `Joined`, or before any session, is out of place.
#[test]
fn a_key_table_frame_before_joined_is_out_of_place() {
    let ptr = BufPtr::from_box(key_table_payload(1, &[(0, [1; 32])]).into_boxed_slice());
    let (mut session, _ends) = session_io(8);
    assert!(matches!(
        apply_key_table(Some(&mut session), &ptr),
        Err(End::Protocol(ProtocolError::BeforeJoined))
    ));
    assert!(matches!(
        apply_key_table(None, &ptr),
        Err(End::Protocol(ProtocolError::BeforeJoined))
    ));
}

/// A malformed key table frame, and one whose version skips, are refused.
#[test]
fn a_malformed_or_skipping_key_table_frame_is_refused() {
    let (mut session, _ends) = joined_session(0);
    let cut = BufPtr::from_box(vec![1, 0, 0, 0, 1].into_boxed_slice());
    assert!(matches!(
        apply_key_table(Some(&mut session), &cut),
        Err(End::Protocol(ProtocolError::KeyTableFrame(_)))
    ));
    let first = BufPtr::from_box(key_table_payload(1, &[]).into_boxed_slice());
    apply_key_table(Some(&mut session), &first).expect("applies");
    let skip = BufPtr::from_box(key_table_payload(3, &[]).into_boxed_slice());
    assert!(matches!(
        apply_key_table(Some(&mut session), &skip),
        Err(End::Protocol(ProtocolError::KeyTable(
            excelsior_proto::key_table::KeyTableApplyError::VersionGap {
                expected: 2,
                got: 3
            }
        )))
    ));
}

/// A read applies a key table frame, counts it, and expands the KEYS frame behind it
/// from the table; a version gap then ends the session.
#[test]
fn a_read_applies_the_key_table_before_the_frames_behind_it() {
    let (mut io, _) = io_thread();
    let (connection_slot, probe, mut ends, _) = placed_session(&mut io, 8);
    let (_, message) = account_frame(9, 40);
    // The account's pubkey, at a multiple of 32 or not, is a run of 32 ones somewhere.
    let at = message
        .windows(32)
        .position(|w| w == [1; 32])
        .expect("the pubkey");
    let mut keys = vec![0; excelsior_wire::keys::max_keys_len(message.len())];
    let mut writer = excelsior_wire::keys::KeysWriter::new(&mut keys, message.len()).expect("fits");
    writer.literal(&message[..at]).expect("fits");
    writer.table_entry(7).expect("fits");
    writer.literal(&message[at + 32..]).expect("fits");
    let keys_len = writer.finish().expect("whole");
    let table = key_table_payload(1, &[(7, [1; 32])]);
    let mut bytes =
        excelsior_wire::frame_header(excelsior_wire::FrameKind::KeyTable, table.len()).to_vec();
    bytes.extend_from_slice(&table);
    bytes.extend_from_slice(&excelsior_wire::keys_header(keys_len));
    bytes.extend_from_slice(&keys[..keys_len]);
    probe.arrive(&bytes);
    io.read(connection_slot);
    assert_eq!(pop_all(&mut ends).0, [message]);
    assert_eq!(io.driver.counters().key_table_frames.get(), 1);

    let gap = key_table_payload(3, &[]);
    let mut bytes =
        excelsior_wire::frame_header(excelsior_wire::FrameKind::KeyTable, gap.len()).to_vec();
    bytes.extend_from_slice(&gap);
    probe.arrive(&bytes);
    io.read(connection_slot);
    assert!(matches!(
        told_end(&mut ends),
        Some(End::Protocol(ProtocolError::KeyTable(_)))
    ));
}

/// A connection slot's next session starts with an empty key table.
#[test]
fn a_new_session_in_a_connection_slot_has_no_key_table() {
    use excelsior_wire::keys::{KeyLookup, TableMiss};
    let memory = KeyTableMemory::new(1).expect("maps");
    let mut table = KeyTable::new(memory.take(0));
    table
        .apply(&KeyTableFrame::parse(&key_table_payload(1, &[(0, [8; 32])])).expect("parses"))
        .expect("applies");
    drop(table);
    let table = KeyTable::new(memory.take(0));
    assert_eq!(table.key(0), Err(TableMiss::NoTable));
}
