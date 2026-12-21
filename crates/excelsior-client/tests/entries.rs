//! Account entries on the client's IO thread, against a [`FakeServer`]: full copies and
//! patches (kind 6) become ordinary `Account` events, counted by form; each frame the
//! session can't apply ends it with its error; entry blocks come from the delta pool, fall
//! back to the heap, counted, and go back when the session ends.

mod support;

use std::{
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use excelsior_client::{
    Client, JoinError, Kind, Message, MioRuntime, ProtocolError, RecvError, TcpConnector,
    ToProst as _,
    alloc::{AllocError, BoxBuf, BufPtr, HeapAllocator, PayloadAllocator},
    metrics::ClientStats,
};
use excelsior_prost::v1::{self, server_message};
use excelsior_proto::entries::EntryError;
use excelsior_wire::{
    AccountEntryError, AccountEntryHeader, FrameKind, MAX_ENTRIES, MAX_ENTRY_PAYLOAD, ZLE_FLAG,
    delta::{
        entry::payload_crc,
        patch::{Diff, Patcher},
    },
    frame_header, zle,
};
use prost::Message as _;
use support::{
    FakeServer, RecvOne as _, ServerEnd, WAIT, connect, end_of, next, script, session, session_on,
    subscription_of, within,
};

/// A 4 KiB unit of the delta pool.
const UNIT: usize = 4 << 10;

/// The vote account the entries hold.
const VOTE: [u8; 32] = [0xB; 32];

/// The entry the server keeps it in.
const ENTRY: u16 = 3;

/// Starts a client whose IO thread has a delta pool of `units` 4 KiB units.
fn client(units: usize) -> Client {
    let runtime = MioRuntime::builder(TcpConnector::new())
        .delta_pool_size(units * UNIT)
        .build();
    Client::builder().start(runtime).expect("the client starts")
}

/// The vote account's write at `slot` of `data`.
fn account(slot: u64, data: &[u8]) -> v1::Account {
    v1::Account {
        slot,
        bank_id: slot * 10,
        pubkey: VOTE.to_vec(),
        owner: [7; 32].to_vec(),
        lamports: 10,
        rent_epoch: 1,
        executable: false,
        write_version: slot,
        txn_signature: None,
        data: data.to_vec(),
    }
}

/// The plain data frame payload of `account`: what an entry holds.
fn payload(account: &v1::Account) -> Vec<u8> {
    v1::ServerMessage {
        kind: Some(server_message::Kind::Event(v1::Event {
            payload: Some(v1::event::Payload::Account(account.clone())),
        })),
    }
    .encode_to_vec()
}

/// The fixed fields of a frame for [`ENTRY`] at `generation`, for the plain `payload`.
fn header(patch: bool, generation: u32, payload: &[u8]) -> [u8; 16] {
    AccountEntryHeader {
        patch,
        entry: ENTRY,
        generation,
        payload_len: payload.len() as u32,
        payload_crc: payload_crc(payload),
    }
    .write()
    .expect("valid fields")
}

/// An account entry frame of `fixed` then `body`, header included, ZLE-compressed if
/// `zle`.
fn framed(fixed: &[u8], body: &[u8], zle: bool) -> Vec<u8> {
    let mut payload = fixed.to_vec();
    payload.extend_from_slice(body);
    if !zle {
        let mut frame = frame_header(FrameKind::AccountEntry, payload.len()).to_vec();
        frame.extend_from_slice(&payload);
        return frame;
    }
    let mut compressed = vec![0; zle::max_compressed_len(payload.len())];
    let compressed_len = zle::compress(&payload, &mut compressed).expect("compresses");
    let header =
        u64::from_le_bytes(frame_header(FrameKind::AccountEntry, compressed_len)) | ZLE_FLAG;
    let mut frame = header.to_le_bytes().to_vec();
    frame.extend_from_slice(&compressed[..compressed_len]);
    frame
}

/// A full copy of `payload` at `generation`, ZLE-compressed as the server sends it.
fn full(generation: u32, payload: &[u8]) -> Vec<u8> {
    framed(&header(false, generation, payload), payload, true)
}

/// A patch from `base` to `next` at `generation`.
fn patch(generation: u32, base: &[u8], next: &[u8]) -> Vec<u8> {
    let max = next.len() * 2 + 64;
    let mut out = vec![0; max];
    let Ok(Diff::Patch { patch_len }) = Patcher::new(&mut out, max).unwrap().diff(base, next)
    else {
        panic!("a patch");
    };
    framed(&header(true, generation, next), &out[..patch_len], false)
}

/// Some account data.
fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Receives the next message, which must be an `Account` event.
fn next_account(receiver: &mut excelsior_client::Receiver) -> v1::Account {
    let Message::Event(event) = next(receiver) else {
        panic!("an event");
    };
    match event.to_prost().expect("decodes").payload {
        Some(v1::event::Payload::Account(account)) => account,
        other => panic!("an account, got {other:?}"),
    }
}

/// Waits until the client's metrics satisfy `done`; returns the stats that did.
fn wait_for(client: &Client, done: impl Fn(&ClientStats) -> bool) -> ClientStats {
    let deadline = Instant::now() + WAIT;
    loop {
        let stats = client.metrics().stats();
        if done(&stats) {
            return stats;
        }
        assert!(Instant::now() < deadline, "never reached: {stats:?}");
        std::thread::yield_now();
    }
}

/// Opens a session, sends it `frames`, and returns how it ended.
fn ended_by(frames: &[Vec<u8>]) -> RecvError {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    for frame in frames {
        end.send_raw(frame);
    }
    loop {
        match within(r.recv_one()) {
            Ok(_) => {}
            Err(error) => return error,
        }
    }
}

/// The entry error a session ended with.
fn entry_error(error: RecvError) -> EntryError {
    match error {
        RecvError::Protocol(ProtocolError::AccountEntry(error)) => error,
        other => panic!("an account entry error, got {other:?}"),
    }
}

#[test]
fn a_full_copy_then_a_patch_become_the_accounts_the_server_wrote() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(3000));
    let mut second = account(8, &data(3000));
    second.data[100] ^= 0xFF;
    end.send_raw(&full(1, &payload(&first)));
    end.send_raw(&patch(2, &payload(&first), &payload(&second)));
    assert_eq!(next_account(&mut r), first);
    assert_eq!(next_account(&mut r), second);
    let stats = client.metrics().stats();
    assert_eq!((stats.entry_full_copies, stats.entry_patches), (1, 1));
    // One block of the payload's length, rounded up to the unit.
    assert_eq!(stats.delta.pool_bytes, UNIT as u64);
    assert_eq!(stats.delta.heap_fallbacks_no_room, 0);
}

/// Each entry frame counts as sent (a ZLE full copy or a patch), not as the account it rebuilds.
#[test]
fn an_account_entry_counts_its_frame_not_the_account_it_rebuilds() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(3000));
    let mut second = account(8, &data(3000));
    second.data[100] ^= 0xFF;
    let frames = [
        full(1, &payload(&first)),
        patch(2, &payload(&first), &payload(&second)),
    ];
    for frame in &frames {
        end.send_raw(frame);
    }
    for frame in &frames {
        let before = r.stats().event_wire_bytes;
        assert!(matches!(next(&mut r), Message::Event(_)));
        assert_eq!(r.stats().event_wire_bytes - before, frame.len() as u64);
    }
    assert_eq!(r.stats().events, frames.len() as u64);
    // The patch is far shorter than the account it rebuilds.
    assert!(frames[1].len() < 200);
}

#[test]
fn a_longer_full_copy_replaces_the_entry_block() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let short = account(7, &data(100));
    let long = account(8, &data(5000));
    end.send_raw(&full(1, &payload(&short)));
    end.send_raw(&full(2, &payload(&long)));
    assert_eq!(next_account(&mut r), short);
    assert_eq!(next_account(&mut r), long);
    let stats = client.metrics().stats();
    assert_eq!(stats.entry_full_copies, 2);
    assert_eq!(
        stats.delta.pool_bytes,
        2 * UNIT as u64,
        "the short block given back"
    );
}

#[test]
fn a_full_copy_exactly_at_the_longest_entry_payload_is_kept() {
    // The account whose payload is exactly `MAX_ENTRY_PAYLOAD` bytes.
    let at_limit = (MAX_ENTRY_PAYLOAD - 200..MAX_ENTRY_PAYLOAD)
        .map(|len| account(7, &vec![0; len]))
        .find(|account| payload(account).len() == MAX_ENTRY_PAYLOAD)
        .expect("a data length that fits exactly");
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    end.send_raw(&full(1, &payload(&at_limit)));
    assert_eq!(next_account(&mut r), at_limit);
    assert_eq!(
        client.metrics().stats().delta.pool_bytes,
        MAX_ENTRY_PAYLOAD as u64
    );
}

#[test]
fn a_full_copy_one_byte_past_the_longest_entry_payload_ends_the_session() {
    // Zeros: a few bytes on the wire, which a client must not keep.
    let payload = vec![0; MAX_ENTRY_PAYLOAD + 1];
    let mut fixed = header(false, 1, &payload[..MAX_ENTRY_PAYLOAD]);
    fixed[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let error = ended_by(&[framed(&fixed, &payload, true)]);
    assert_eq!(
        entry_error(error),
        EntryError::Frame(AccountEntryError::PayloadTooLong(
            MAX_ENTRY_PAYLOAD as u32 + 1
        ))
    );
}

#[test]
fn an_entry_past_the_table_ends_the_session() {
    let payload = payload(&account(7, &[1]));
    let mut fixed = header(false, 1, &payload);
    fixed[2..4].copy_from_slice(&(MAX_ENTRIES as u16).to_le_bytes());
    let error = ended_by(&[framed(&fixed, &payload, false)]);
    assert_eq!(
        entry_error(error),
        EntryError::Frame(AccountEntryError::EntryIndex(MAX_ENTRIES as u16))
    );
}

#[test]
fn a_patch_for_an_empty_entry_ends_the_session() {
    let base = payload(&account(7, &data(300)));
    let next = payload(&account(8, &data(300)));
    let error = ended_by(&[patch(2, &base, &next)]);
    assert_eq!(entry_error(error), EntryError::Empty(ENTRY));
}

#[test]
fn a_patch_past_a_generation_gap_ends_the_session() {
    let base = payload(&account(7, &data(300)));
    let next = payload(&account(8, &data(300)));
    let error = ended_by(&[full(1, &base), patch(3, &base, &next)]);
    assert_eq!(
        entry_error(error),
        EntryError::Generation {
            entry: ENTRY,
            generation: 3,
            held: 1
        }
    );
}

#[test]
fn a_full_copy_with_a_wrong_crc_ends_the_session() {
    let payload = payload(&account(7, &data(300)));
    let mut fixed = header(false, 1, &payload);
    fixed[12] ^= 1;
    let error = ended_by(&[framed(&fixed, &payload, false)]);
    assert!(matches!(
        entry_error(error),
        EntryError::Crc { entry: ENTRY, .. }
    ));
}

#[test]
fn a_malformed_patch_ends_the_session() {
    let base = payload(&account(7, &data(300)));
    let next = payload(&account(8, &data(300)));
    let fixed = header(true, 2, &next);
    let error = ended_by(&[full(1, &base), framed(&fixed, &[0xFF; 7], false)]);
    assert!(matches!(entry_error(error), EntryError::Patch(_)));
}

#[test]
fn an_entry_frame_before_joined_fails_the_join() {
    let server = FakeServer::bind();
    let client = client(64);
    let connection = connect(&client, &server);
    let frame = full(1, &payload(&account(7, &[1])));
    let server_side = script(server.accept(), move |end: &mut ServerEnd| {
        end.read_opening();
        end.read_join();
        end.send_raw(&frame);
        assert!(end.client_closed());
    });
    let result = within(connection.join(subscription_of([Kind::BlockMeta]))).map(drop);
    server_side.join().expect("the server's side");
    assert!(
        matches!(
            result,
            Err(JoinError::Protocol(ProtocolError::BeforeJoined))
        ),
        "{result:?}"
    );
}

/// An allocator with room for `payloads` payloads.
#[derive(Clone)]
struct BoundedAllocator {
    room: Arc<AtomicUsize>,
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

#[test]
fn an_allocator_refusing_the_rebuilt_payload_ends_the_session_and_keeps_nothing() {
    let client = client(64);
    let server = FakeServer::bind();
    // Room for `Joined` and the frame as read, not for the payload it rebuilds.
    let allocator = BoundedAllocator {
        room: Arc::new(AtomicUsize::new(2)),
    };
    let (_s, mut r, mut end) = session_on(&server, &client, allocator);
    let payload = payload(&account(7, &data(300)));
    end.send_raw(&framed(&header(false, 1, &payload), &payload, false));
    match end_of(&mut r) {
        RecvError::Alloc(error) => assert_eq!(error, AllocError::new(payload.len())),
        other => panic!("expected the allocator's error, got {other:?}"),
    }
    let stats = client.metrics().stats();
    assert_eq!(stats.entry_full_copies, 0, "nothing applied");
    assert_eq!(stats.delta.pool_bytes, 0, "no block taken");
}

#[test]
fn a_session_ending_gives_its_entry_blocks_back() {
    let client = client(64);
    let server = FakeServer::bind();
    let (s, mut r, mut end) = session(&server, &client);
    for (entry_offset, len) in [(0u16, 100), (1, 5000)] {
        let payload = payload(&account(7, &data(len)));
        let mut fixed = header(false, 1, &payload);
        fixed[2..4].copy_from_slice(&(ENTRY + entry_offset).to_le_bytes());
        end.send_raw(&framed(&fixed, &payload, false));
        next_account(&mut r);
    }
    assert_eq!(client.metrics().stats().delta.pool_bytes, 3 * UNIT as u64);
    end.send_terminal(excelsior_client::ErrorCode::Shutdown, "bye");
    let _ = end_of(&mut r);
    drop((r, s));
    wait_for(&client, |stats| stats.delta.pool_bytes == 0);
}

#[test]
fn entry_blocks_past_the_pool_go_on_the_heap_counted() {
    let client = client(0);
    let server = FakeServer::bind();
    let (s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(300));
    let mut second = account(8, &data(300));
    second.data[0] ^= 1;
    end.send_raw(&full(1, &payload(&first)));
    end.send_raw(&patch(2, &payload(&first), &payload(&second)));
    assert_eq!(next_account(&mut r), first);
    assert_eq!(next_account(&mut r), second);
    let stats = client.metrics().stats();
    assert_eq!(
        stats.delta.heap_fallbacks_no_room, 1,
        "the full copy's block only"
    );
    // A heap block is the payload's length, unrounded.
    assert_eq!(stats.delta.heap_bytes, payload(&first).len() as u64);
    end.send_terminal(excelsior_client::ErrorCode::Shutdown, "bye");
    let _ = end_of(&mut r);
    drop((r, s));
    wait_for(&client, |stats| stats.delta.heap_bytes == 0);
}

#[test]
fn two_sessions_share_the_pool_and_one_ending_frees_only_its_blocks() {
    let client = client(64);
    let server = FakeServer::bind();
    let (s1, mut r1, mut end1) = session(&server, &client);
    let (_s2, mut r2, mut end2) = session(&server, &client);
    let first = account(7, &data(5000));
    let second = account(7, &data(300));
    end1.send_raw(&full(1, &payload(&first)));
    end2.send_raw(&full(1, &payload(&second)));
    assert_eq!(next_account(&mut r1), first);
    assert_eq!(next_account(&mut r2), second);
    // Two units for the first session's block, one for the second's.
    assert_eq!(client.metrics().stats().delta.pool_bytes, 3 * UNIT as u64);
    end1.send_terminal(excelsior_client::ErrorCode::Shutdown, "bye");
    let _ = end_of(&mut r1);
    // The session's handles gone, its connection is released, and its blocks with it.
    drop((r1, s1));
    let stats = wait_for(&client, |stats| stats.delta.pool_bytes == UNIT as u64);
    assert_eq!(stats.delta.heap_fallbacks_no_room, 0);
}
