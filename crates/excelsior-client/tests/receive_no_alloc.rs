//! A session whose allocator hands out memory allocated up front receives without
//! allocating: [`Receiver::try_recv`], and the batches of [`Receiver::recv_into_slice`] and
//! [`Receiver::recv_into_extend`] into a reserved [`Vec`], read, check and return events off the
//! heap. The point of injecting a pool.

mod support;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    future::Future,
    mem::MaybeUninit,
    ops::Range,
    pin::pin,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
    time::Instant,
};

use excelsior_client::{
    Client, MioRuntime, Receiver, TcpConnector,
    alloc::{
        AllocError, BufPtr, BufVTable, ByteSize, PayloadAllocator, PoolAllocator, PoolConfig,
        SizeClass,
    },
};
use support::{FakeServer, TestRuntime, WAIT, session_on, slot_of};

/// Counts the allocations of threads that opted in, and forwards every call to [`System`].
struct Counting;

thread_local! {
    /// This thread's allocations since it started counting; [`None`] while it doesn't.
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The IO thread's name in [`entries_allocate_nothing_on_the_io_thread`]: its
/// allocations are counted while [`IO_COUNTING`] is set.
const IO_THREAD: &str = "exc1-noalloc-io";

/// Whether the IO thread named [`IO_THREAD`] is counted.
static IO_COUNTING: AtomicBool = AtomicBool::new(false);

/// The allocations of the IO thread named [`IO_THREAD`] while counted.
static IO_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The IO thread whose allocations count while [`KEYS_IO_COUNTING`] is set.
const KEYS_IO_THREAD: &str = "exc1-noalloc-keys";

/// Whether the IO thread named [`KEYS_IO_THREAD`] is counted.
static KEYS_IO_COUNTING: AtomicBool = AtomicBool::new(false);

/// The allocations of the IO thread named [`KEYS_IO_THREAD`] while counted.
static KEYS_IO_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The IO thread whose allocations count while [`DELTAS_IO_COUNTING`] is set.
const DELTAS_IO_THREAD: &str = "exc1-noalloc-deltas";

/// Whether the IO thread named [`DELTAS_IO_THREAD`] is counted.
static DELTAS_IO_COUNTING: AtomicBool = AtomicBool::new(false);

/// The allocations of the IO thread named [`DELTAS_IO_THREAD`] while counted.
static DELTAS_IO_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Counts one allocation on this thread, if it is counting.
fn count() {
    // Relaxed: a flag the test sets before the IO thread's work it measures, and a
    // count it reads after the receiver got that work's result.
    if IO_COUNTING.load(Ordering::Relaxed) && std::thread::current().name() == Some(IO_THREAD) {
        IO_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    if KEYS_IO_COUNTING.load(Ordering::Relaxed)
        && std::thread::current().name() == Some(KEYS_IO_THREAD)
    {
        KEYS_IO_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    if DELTAS_IO_COUNTING.load(Ordering::Relaxed)
        && std::thread::current().name() == Some(DELTAS_IO_THREAD)
    {
        DELTAS_IO_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    // `try_with`: the allocator may run while the thread's locals are torn down.
    let _ = COUNT.try_with(|count| {
        if let Some(n) = count.get() {
            count.set(Some(n + 1));
        }
    });
}

// SAFETY: every method forwards to `System` with the same arguments; counting touches only
// a const-initialized thread-local without a destructor, which never allocates.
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
fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    COUNT.with(|count| count.set(Some(0)));
    let result = f();
    (
        result,
        COUNT.with(|count| count.replace(None)).expect("counting"),
    )
}

/// The bytes of each slot of a [`StaticPool`].
const SLOT: usize = 1024;

/// A pool of slots allocated before measuring, handed out once each: borrowed slices of
/// leaked memory, so neither a buffer nor a frozen one ever touches the heap.
struct StaticPool {
    /// The slots not handed out yet.
    free: Vec<&'static mut [u8]>,
}

impl StaticPool {
    /// Allocates `slots` slots.
    ///
    /// # Arguments
    ///
    /// * `slots` - How many payloads it has room for.
    ///
    /// # Returns
    ///
    /// The pool.
    fn new(slots: usize) -> Self {
        Self {
            free: (0..slots)
                .map(|_| Box::leak(vec![0; SLOT].into_boxed_slice()))
                .collect(),
        }
    }
}

/// A [`StaticPool`] slot is never given back: the pool hands each out once.
static STATIC: BufVTable = BufVTable {
    release: |_, _, _| {},
};

impl PayloadAllocator for StaticPool {
    type Buf = &'static [u8];

    fn name(&self) -> String {
        "static_pool".to_owned()
    }

    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        if len > SLOT {
            return Err(AllocError::new(len));
        }
        let slot = self.free.pop().ok_or(AllocError::new(len))?;
        // SAFETY: the slot is leaked and handed out once: this buffer's alone, forever.
        Ok(unsafe { BufPtr::from_raw_parts(NonNull::from(slot).cast(), len, 0, &STATIC) })
    }

    fn into_buf(ptr: BufPtr, range: Range<usize>) -> &'static [u8] {
        let (ptr, len, _) = ptr.into_raw_parts();
        // SAFETY: a leaked slot of at least `len` bytes, written before this, read only
        // from here on.
        let bytes: &'static [u8] = unsafe { std::slice::from_raw_parts(ptr.as_ptr(), len) };
        &bytes[range]
    }
}

/// Busy-polls the receiver until a message arrives, counting the allocations of every
/// `try_recv`.
///
/// # Arguments
///
/// * `receiver` - The session's receiver.
///
/// # Returns
///
/// The message's slot, and the allocations made.
///
/// # Panics
///
/// If the session ends, or nothing arrives within [`WAIT`].
fn receive_counted<A: PayloadAllocator>(receiver: &mut Receiver<A>) -> (u64, usize) {
    let deadline = Instant::now() + WAIT;
    let mut made = 0;
    loop {
        let (message, n) = allocations(|| receiver.try_recv().expect("the session is running"));
        made += n;
        if let Some(message) = message {
            return (slot_of(message), made);
        }
        assert!(Instant::now() < deadline, "no message within {WAIT:?}");
        std::hint::spin_loop();
    }
}

/// Receiving events into a pool allocates nothing on the receiving thread, while waiting
/// for one or reading it.
fn try_recv_from_a_pool_allocates_nothing<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    // `Joined`, then the events.
    let (_s, mut r, mut e) = session_on(&server, &client, StaticPool::new(4));
    for slot in [7, 8, 9] {
        e.send_slot(slot);
        assert_eq!(receive_counted(&mut r), (slot, 0), "receiving allocated");
    }
}

/// Receiving into a [`PoolAllocator`] allocates nothing on the receiving thread, including
/// dropping each event, which frees its buffer back to the pool, and buffers reused once
/// the pool's class has gone round.
fn try_recv_from_a_pool_allocator_allocates_nothing<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let pool = PoolAllocator::new(PoolConfig::new([SizeClass::new(ByteSize::b(1024), 2)]))
        .expect("a pool");
    let (_s, mut r, mut e) = session_on(&server, &client, pool.clone());
    for slot in 1..=8 {
        e.send_slot(slot);
        assert_eq!(receive_counted(&mut r), (slot, 0), "receiving allocated");
    }
    assert_eq!(pool.heap_fallbacks(), 0, "two buffers, reused");
}

/// Batch receives allocate nothing on the receiving thread: waiting with a waker
/// registered, then taking several events at once.
fn recv_into_slice_batches_from_a_pool_allocate_nothing<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    // `Joined`, then the events.
    let (_s, mut r, mut e) = session_on(&server, &client, StaticPool::new(4));
    let mut messages = [const { MaybeUninit::uninit() }; 4];
    let mut cx = Context::from_waker(Waker::noop());
    let (waiting, made) = allocations(|| {
        pin!(r.recv_into_slice(&mut messages))
            .poll(&mut cx)
            .is_pending()
    });
    assert!(waiting, "nothing was sent");
    assert_eq!(made, 0, "waiting allocated");

    for slot in [7, 8, 9] {
        e.send_slot(slot);
    }
    let deadline = Instant::now() + WAIT;
    let mut slots = Vec::with_capacity(3);
    while slots.len() < 3 {
        let (polled, made) = allocations(|| pin!(r.recv_into_slice(&mut messages)).poll(&mut cx));
        assert_eq!(made, 0, "receiving allocated");
        if let Poll::Ready(taken) = polled {
            let taken = taken.expect("the session is running");
            for message in &mut messages[..taken] {
                // SAFETY: `recv_into_slice` initialized the first `taken` elements; each is read once.
                slots.push(slot_of(unsafe { message.assume_init_read() }));
            }
        }
        assert!(Instant::now() < deadline, "no events within {WAIT:?}");
        std::hint::spin_loop();
    }
    assert_eq!(slots, [7, 8, 9]);
}

/// `recv_into_extend` into a reused [`Vec`] with room for its limit allocates nothing on the
/// receiving thread: waiting with a waker registered, then taking several events at once.
fn recv_into_extend_into_a_reserved_vec_allocates_nothing<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    // `Joined`, then the events.
    let (_s, mut r, mut e) = session_on(&server, &client, StaticPool::new(4));
    let mut messages = Vec::with_capacity(4);
    let mut cx = Context::from_waker(Waker::noop());
    let (waiting, made) = allocations(|| {
        pin!(r.recv_into_extend(&mut messages, 4))
            .poll(&mut cx)
            .is_pending()
    });
    assert!(waiting, "nothing was sent");
    assert_eq!(made, 0, "waiting allocated");

    for slot in [7, 8, 9] {
        e.send_slot(slot);
    }
    let deadline = Instant::now() + WAIT;
    let mut slots = Vec::with_capacity(3);
    while slots.len() < 3 {
        let (polled, made) =
            allocations(|| pin!(r.recv_into_extend(&mut messages, 4)).poll(&mut cx));
        assert_eq!(made, 0, "receiving allocated");
        if let Poll::Ready(taken) = polled {
            taken.expect("the session is running");
            slots.extend(messages.drain(..).map(slot_of));
        }
        assert!(Instant::now() < deadline, "no events within {WAIT:?}");
        std::hint::spin_loop();
    }
    assert_eq!(slots, [7, 8, 9]);
}

/// Receives the next message, busy-polling.
///
/// # Arguments
///
/// * `receiver` - The session's receiver.
///
/// # Returns
///
/// The message's event, decoded.
///
/// # Panics
///
/// If the session ends, or nothing arrives within [`WAIT`].
fn receive_event<A: PayloadAllocator>(receiver: &mut Receiver<A>) -> excelsior_prost::v1::Event {
    use excelsior_client::{Message, ToProst as _};
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(message) = receiver.try_recv().expect("the session is running") {
            let Message::Event(event) = message else {
                panic!("an event");
            };
            return event.to_prost().expect("decodes");
        }
        assert!(Instant::now() < deadline, "no message within {WAIT:?}");
        std::hint::spin_loop();
    }
}

/// With every block in the delta pool and payloads from a pool allocator, applying
/// account entry frames allocates nothing on the IO thread: the entry's block is the
/// pool's, the rebuilt account's buffer the allocator's.
#[test]
fn entries_allocate_nothing_on_the_io_thread() {
    use excelsior_prost::v1::{self, server_message};
    use excelsior_wire::{
        AccountEntryHeader, FrameKind,
        delta::{
            entry::payload_crc,
            patch::{Diff, Patcher},
        },
        frame_header,
    };
    use prost::Message as _;
    const UNIT: usize = 4 << 10;
    let server = FakeServer::bind();
    let runtime = MioRuntime::builder(TcpConnector::new())
        .thread_name(IO_THREAD)
        .delta_pool_size(16 * UNIT)
        .build();
    let client = Client::builder().start(runtime).expect("the client starts");
    let pool =
        PoolAllocator::new(PoolConfig::new([SizeClass::new(ByteSize::kib(8), 8)])).expect("a pool");
    let (_s, mut r, mut e) = session_on(&server, &client, pool.clone());
    // The plain payload of an account write of `data` at `slot`.
    let payload_of = |slot: u64, data: &[u8]| {
        v1::ServerMessage {
            kind: Some(server_message::Kind::Event(v1::Event {
                payload: Some(v1::event::Payload::Account(v1::Account {
                    slot,
                    pubkey: vec![0xA; 32],
                    owner: vec![1; 32],
                    lamports: 1,
                    data: data.to_vec(),
                    ..v1::Account::default()
                })),
            })),
        }
        .encode_to_vec()
    };
    // An account entry frame of entry 0 at `generation` for the plain `payload`, its body
    // `body`: the payload itself, or a patch to it.
    let frame = |patch: bool, generation: u32, payload: &[u8], body: &[u8]| {
        let mut frame_payload = AccountEntryHeader {
            patch,
            entry: 0,
            generation,
            payload_len: payload.len() as u32,
            payload_crc: payload_crc(payload),
        }
        .write()
        .expect("valid fields")
        .to_vec();
        frame_payload.extend_from_slice(body);
        let mut frame = frame_header(FrameKind::AccountEntry, frame_payload.len()).to_vec();
        frame.extend_from_slice(&frame_payload);
        frame
    };
    let base_data: Vec<u8> = (0..4000).map(|i| (i % 251) as u8).collect();
    let mut previous = payload_of(1, &base_data);
    e.send_raw(&frame(false, 1, &previous, &previous));
    receive_event(&mut r);
    IO_COUNTING.store(true, Ordering::Relaxed);
    for generation in 2..10u32 {
        let mut data = base_data.clone();
        data[generation as usize * 10] ^= 0xFF;
        let next = payload_of(u64::from(generation), &data);
        let mut patch = vec![0; 256];
        let Ok(Diff::Patch { patch_len }) = Patcher::new(&mut patch, 256)
            .unwrap()
            .diff(&previous, &next)
        else {
            panic!("a patch");
        };
        e.send_raw(&frame(true, generation, &next, &patch[..patch_len]));
        let Some(v1::event::Payload::Account(rebuilt)) = receive_event(&mut r).payload else {
            panic!("an account");
        };
        assert_eq!(rebuilt.data, data);
        previous = next;
    }
    IO_COUNTING.store(false, Ordering::Relaxed);
    assert_eq!(
        IO_COUNT.load(Ordering::Relaxed),
        0,
        "the IO thread allocated"
    );
    assert_eq!(client.metrics().stats().delta.heap_fallbacks_no_room, 0);
    assert_eq!(pool.heap_fallbacks(), 0);
}

/// With every block in the delta pool and payloads from a pool allocator, expanding
/// account delta frames (patches, a full copy, a growth into a longer block) and applying
/// delta release frames allocate nothing on the IO thread.
#[test]
fn deltas_allocate_nothing_on_the_io_thread() {
    use excelsior_prost::v1::{self, server_message};
    use excelsior_wire::{
        AccountDeltaHeader, DeltaRelease, FrameKind,
        delta::{
            frame::data_crc,
            patch::{Diff, Patcher},
        },
        frame_header,
    };
    use prost::Message as _;
    const UNIT: usize = 4 << 10;
    const ENTRY: u16 = 2;
    let server = FakeServer::bind();
    let runtime = MioRuntime::builder(TcpConnector::new())
        .thread_name(DELTAS_IO_THREAD)
        .delta_pool_size(16 * UNIT)
        .build();
    let client = Client::builder().start(runtime).expect("the client starts");
    let pool = PoolAllocator::new(PoolConfig::new([SizeClass::new(ByteSize::kib(16), 8)]))
        .expect("a pool");
    let (_s, mut r, mut e) = session_on(&server, &client, pool.clone());
    // The plain payload of an account write of `data` at `slot`, and its prefix's length:
    // the data is the message's last field.
    let payload_of = |slot: u64, data: &[u8]| {
        let payload = v1::ServerMessage {
            kind: Some(server_message::Kind::Event(v1::Event {
                payload: Some(v1::event::Payload::Account(v1::Account {
                    slot,
                    pubkey: vec![0xA; 32],
                    owner: vec![1; 32],
                    lamports: 1,
                    data: data.to_vec(),
                    ..v1::Account::default()
                })),
            })),
        }
        .encode_to_vec();
        let prefix_len = payload.len() - data.len();
        (payload, prefix_len)
    };
    // An account delta frame of `ENTRY` at `generation` for `data`, its tail `tail`: the
    // data itself, or a patch to it.
    let frame = |patch: bool, generation: u32, data: &[u8], tail: &[u8]| {
        let (payload, prefix_len) = payload_of(u64::from(generation), data);
        let mut frame_payload = AccountDeltaHeader {
            patch,
            entry: ENTRY,
            generation,
            data_len: data.len() as u32,
            prefix_len: prefix_len as u32,
            data_crc: data_crc(data),
        }
        .write()
        .expect("valid fields")
        .to_vec();
        frame_payload.extend_from_slice(&payload[..prefix_len]);
        frame_payload.extend_from_slice(tail);
        let mut frame = frame_header(FrameKind::AccountDelta, frame_payload.len()).to_vec();
        frame.extend_from_slice(&frame_payload);
        frame
    };
    let release = |entries: &[u16]| {
        let mut payload = [0; 16];
        let len = DeltaRelease::write(entries.iter().copied(), &mut payload).expect("fits");
        let mut frame = frame_header(FrameKind::DeltaRelease, len).to_vec();
        frame.extend_from_slice(&payload[..len]);
        frame
    };
    let receive_data = |r: &mut Receiver<PoolAllocator>| {
        let Some(v1::event::Payload::Account(rebuilt)) = receive_event(r).payload else {
            panic!("an account");
        };
        rebuilt.data
    };
    let base_data: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
    e.send_raw(&frame(false, 1, &base_data, &base_data));
    receive_data(&mut r);
    DELTAS_IO_COUNTING.store(true, Ordering::Relaxed);
    let mut previous = base_data.clone();
    for generation in 2..10u32 {
        let mut data = base_data.clone();
        // Generation 9 grows past the block: a longer one from the pool.
        data.resize(if generation == 9 { 10_000 } else { 6000 }, 7);
        data[generation as usize * 10] ^= 0xFF;
        let mut patch = vec![0; 8192];
        let Ok(Diff::Patch { patch_len }) = Patcher::new(&mut patch, 8192)
            .unwrap()
            .diff(&previous, &data)
        else {
            panic!("a patch");
        };
        e.send_raw(&frame(true, generation, &data, &patch[..patch_len]));
        assert_eq!(receive_data(&mut r), data);
        previous = data;
    }
    // A full copy over the entry, then a release and a full copy refilling it.
    e.send_raw(&frame(false, 10, &base_data, &base_data));
    assert_eq!(receive_data(&mut r), base_data);
    e.send_raw(&release(&[ENTRY, 0]));
    e.send_raw(&frame(false, 11, &base_data, &base_data));
    assert_eq!(receive_data(&mut r), base_data);
    DELTAS_IO_COUNTING.store(false, Ordering::Relaxed);
    assert_eq!(
        DELTAS_IO_COUNT.load(Ordering::Relaxed),
        0,
        "the IO thread allocated"
    );
    let stats = client.metrics().stats();
    assert_eq!((stats.delta_patches, stats.delta_full_copies), (8, 3));
    assert_eq!(stats.delta_releases, 1);
    assert_eq!(stats.delta.heap_fallbacks_no_room, 0);
    assert_eq!(stats.delta.heap_fallbacks_fragmented, 0);
    assert_eq!(pool.heap_fallbacks(), 0);
}

/// With a pool allocator, applying key table frames and expanding KEYS frames allocate
/// nothing on the IO thread.
#[test]
fn keys_frames_allocate_nothing_on_the_io_thread() {
    use excelsior_prost::v1::{self, server_message};
    use excelsior_wire::{keys, keys_header};
    use prost::Message as _;
    let key = [0x7A; 32];
    let server = FakeServer::bind();
    let runtime = MioRuntime::builder(TcpConnector::new())
        .thread_name(KEYS_IO_THREAD)
        .build();
    let client = Client::builder().start(runtime).expect("the client starts");
    let pool =
        PoolAllocator::new(PoolConfig::new([SizeClass::new(ByteSize::kib(8), 8)])).expect("a pool");
    let (_s, mut r, mut e) = session_on(&server, &client, pool.clone());
    // Entry 0 holds the key: each frame sets it again, at the next version.
    let send_table = |e: &mut support::ServerEnd, version: u32| {
        let mut payload = [0; 6 + 34];
        let len =
            excelsior_wire::KeyTableFrame::write(version, [(0u16, &key)].into_iter(), &mut payload)
                .expect("fits");
        let mut frame =
            excelsior_wire::frame_header(excelsior_wire::FrameKind::KeyTable, len).to_vec();
        frame.extend_from_slice(&payload[..len]);
        e.send_raw(&frame);
    };
    // An account whose owner repeats its pubkey: the pubkey goes as table entry 0, the
    // owner as a reference to it.
    let send = |e: &mut support::ServerEnd, write_version: u64| {
        let plain = v1::ServerMessage {
            kind: Some(server_message::Kind::Event(v1::Event {
                payload: Some(v1::event::Payload::Account(v1::Account {
                    pubkey: key.to_vec(),
                    owner: key.to_vec(),
                    lamports: 1,
                    write_version,
                    data: vec![3; 100],
                    ..v1::Account::default()
                })),
            })),
        }
        .encode_to_vec();
        let first = plain
            .windows(32)
            .position(|w| w == key)
            .expect("the pubkey");
        let second = first
            + 32
            + plain[first + 32..]
                .windows(32)
                .position(|w| w == key)
                .expect("the owner");
        let mut payload = vec![0; keys::max_keys_len(plain.len())];
        let mut writer = keys::KeysWriter::new(&mut payload, plain.len()).expect("fits");
        writer.literal(&plain[..first]).expect("fits");
        writer.table_entry(0).expect("within the table");
        writer.literal(&plain[first + 32..second]).expect("fits");
        writer.reference(first).expect("written");
        writer.literal(&plain[second + 32..]).expect("fits");
        let len = writer.finish().expect("whole");
        let mut frame = keys_header(len).to_vec();
        frame.extend_from_slice(&payload[..len]);
        e.send_raw(&frame);
    };
    send_table(&mut e, 1);
    send(&mut e, 1);
    receive_event(&mut r);
    KEYS_IO_COUNTING.store(true, Ordering::Relaxed);
    for write_version in 2..10u64 {
        send_table(&mut e, write_version as u32);
        send(&mut e, write_version);
        let Some(v1::event::Payload::Account(account)) = receive_event(&mut r).payload else {
            panic!("an account");
        };
        assert_eq!(
            (account.pubkey, account.owner, account.write_version),
            (key.to_vec(), key.to_vec(), write_version)
        );
    }
    KEYS_IO_COUNTING.store(false, Ordering::Relaxed);
    assert_eq!(
        KEYS_IO_COUNT.load(Ordering::Relaxed),
        0,
        "the IO thread allocated"
    );
    assert_eq!(pool.heap_fallbacks(), 0);
}

runtime_tests!(
    try_recv_from_a_pool_allocates_nothing,
    try_recv_from_a_pool_allocator_allocates_nothing,
    recv_into_slice_batches_from_a_pool_allocate_nothing,
    recv_into_extend_into_a_reserved_vec_allocates_nothing,
);
