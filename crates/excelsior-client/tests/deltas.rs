//! Account deltas on the client's IO thread, against a [`FakeServer`]: full copies and
//! patches (kind 4) become ordinary `Account` events, counted by form; delta release
//! frames (kind 3) free delta entries; each frame the session can't apply ends it with
//! its error; delta entry blocks come from the delta pool, fall back to the heap,
//! counted, and go back when released or when the session ends.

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
use excelsior_proto::delta::DeltaError;
use excelsior_wire::{
    AccountDeltaError, AccountDeltaHeader, DELTA_FIXED_LEN, DeltaRelease, DeltaReleaseError,
    FrameKind, MAX_DELTA_DATA_LEN, MAX_ENTRIES, ZLE_FLAG,
    delta::{
        frame::data_crc,
        patch::{Diff, Patcher},
        release::delta_release_len,
    },
    frame_header, zle,
};
use prost::Message as _;
use support::{
    FakeServer, RecvOne as _, ServerEnd, TestMeter, WAIT, connect, end_of, next, script, session,
    session_on, subscription_of, within,
};

/// A 4 KiB unit of the delta pool.
const UNIT: usize = 4 << 10;

/// The account the entries hold.
const PUBKEY: [u8; 32] = [0xD; 32];

/// The delta entry the server keeps it in.
const ENTRY: u16 = 11;

/// Starts a client whose IO thread has a delta pool of `units` 4 KiB units.
fn client(units: usize) -> Client {
    let runtime = MioRuntime::builder(TcpConnector::new())
        .delta_pool_size(units * UNIT)
        .build();
    Client::builder().start(runtime).expect("the client starts")
}

/// The account's write at `slot` of `data`, which isn't empty.
fn account(slot: u64, data: &[u8]) -> v1::Account {
    v1::Account {
        slot,
        bank_id: slot * 10,
        pubkey: PUBKEY.to_vec(),
        owner: [7; 32].to_vec(),
        lamports: 10,
        rent_epoch: 1,
        executable: false,
        write_version: slot,
        txn_signature: None,
        data: data.to_vec(),
    }
}

/// The plain data frame payload of `account`: its prefix, then its data, the message's
/// last field.
fn payload(account: &v1::Account) -> Vec<u8> {
    let payload = v1::ServerMessage {
        kind: Some(server_message::Kind::Event(v1::Event {
            payload: Some(v1::event::Payload::Account(account.clone())),
        })),
    }
    .encode_to_vec();
    assert!(
        payload.ends_with(&account.data),
        "the data ends the message"
    );
    payload
}

/// The prefix of `account`'s plain payload: every byte before its data.
fn prefix(account: &v1::Account) -> Vec<u8> {
    let payload = payload(account);
    payload[..payload.len() - account.data.len()].to_vec()
}

/// The fixed fields of a frame for `entry` at `generation`, for `account`.
fn fixed(patch: bool, entry: u16, generation: u32, account: &v1::Account) -> [u8; DELTA_FIXED_LEN] {
    AccountDeltaHeader {
        patch,
        entry,
        generation,
        data_len: account.data.len() as u32,
        prefix_len: prefix(account).len() as u32,
        data_crc: data_crc(&account.data),
    }
    .write()
    .expect("valid fields")
}

/// An account delta frame of `fixed`, `prefix` then `tail`, header included,
/// ZLE-compressed if `zle`.
fn framed(fixed: &[u8], prefix: &[u8], tail: &[u8], zle: bool) -> Vec<u8> {
    let payload = [fixed, prefix, tail].concat();
    if !zle {
        let mut frame = frame_header(FrameKind::AccountDelta, payload.len()).to_vec();
        frame.extend_from_slice(&payload);
        return frame;
    }
    let mut compressed = vec![0; zle::max_compressed_len(payload.len())];
    let compressed_len = zle::compress(&payload, &mut compressed).expect("compresses");
    let header =
        u64::from_le_bytes(frame_header(FrameKind::AccountDelta, compressed_len)) | ZLE_FLAG;
    let mut frame = header.to_le_bytes().to_vec();
    frame.extend_from_slice(&compressed[..compressed_len]);
    frame
}

/// A full copy of `account` into `entry` at `generation`, ZLE-compressed as the server
/// sends one.
fn full_in(entry: u16, generation: u32, account: &v1::Account) -> Vec<u8> {
    framed(
        &fixed(false, entry, generation, account),
        &prefix(account),
        &account.data,
        true,
    )
}

/// A full copy of `account` into [`ENTRY`] at `generation`.
fn full(generation: u32, account: &v1::Account) -> Vec<u8> {
    full_in(ENTRY, generation, account)
}

/// A patch of [`ENTRY`] from `base`'s data to `next`'s at `generation`, plain: a patch is
/// never ZLE-compressed.
fn patch(generation: u32, base: &v1::Account, next: &v1::Account) -> Vec<u8> {
    let max = next.data.len() * 2 + 64;
    let mut out = vec![0; max];
    let Ok(Diff::Patch { patch_len }) = Patcher::new(&mut out, max)
        .unwrap()
        .diff(&base.data, &next.data)
    else {
        panic!("a patch");
    };
    framed(
        &fixed(true, ENTRY, generation, next),
        &prefix(next),
        &out[..patch_len],
        false,
    )
}

/// A delta release frame of `entries`, header included.
fn release(entries: &[u16]) -> Vec<u8> {
    let mut payload = vec![0; delta_release_len(entries.len())];
    let len = DeltaRelease::write(entries.iter().copied(), &mut payload).expect("valid");
    let mut frame = frame_header(FrameKind::DeltaRelease, len).to_vec();
    frame.extend_from_slice(&payload);
    frame
}

/// Some account data of `data_len` bytes, changed at `changed` from the base pattern.
fn data(data_len: usize, changed: &[usize]) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..data_len).map(|at| (at % 251) as u8).collect();
    for &at in changed {
        bytes[at] ^= 0xFF;
    }
    bytes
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

/// The account delta error a session ended with.
fn delta_error(error: RecvError) -> DeltaError {
    match error {
        RecvError::Protocol(ProtocolError::AccountDelta(error)) => error,
        other => panic!("an account delta error, got {other:?}"),
    }
}

#[test]
fn a_full_copy_then_a_patch_become_the_accounts_the_server_wrote() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(6000, &[]));
    let second = account(8, &data(6000, &[100, 5000]));
    end.send_raw(&full(1, &first));
    end.send_raw(&patch(2, &first, &second));
    assert_eq!(next_account(&mut r), first);
    assert_eq!(next_account(&mut r), second);
    let stats = client.metrics().stats();
    assert_eq!((stats.delta_full_copies, stats.delta_patches), (1, 1));
    // One block of the data's length, rounded up to the unit: the prefix isn't kept.
    assert_eq!(stats.delta.pool_bytes, 2 * UNIT as u64);
    assert_eq!(stats.delta.heap_fallbacks_no_room, 0);
}

#[test]
fn a_plain_full_copy_is_expanded_as_a_zle_one() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(5000, &[]));
    end.send_raw(&framed(
        &fixed(false, ENTRY, 1, &first),
        &prefix(&first),
        &first.data,
        false,
    ));
    assert_eq!(next_account(&mut r), first);
    let second = account(8, &data(5000, &[9]));
    end.send_raw(&patch(2, &first, &second));
    assert_eq!(next_account(&mut r), second);
}

/// Each delta frame counts as sent (a ZLE full copy or a patch), not as the account it
/// expands to.
#[test]
fn an_account_delta_counts_its_frame_not_the_account_it_expands_to() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(6000, &[]));
    let second = account(8, &data(6000, &[100]));
    let frames = [full(1, &first), patch(2, &first, &second)];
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
    assert!(frames[1].len() < 250);
}

#[test]
fn a_growing_and_shrinking_entry() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let short = account(7, &data(5000, &[]));
    let grown = account(8, &data(9000, &[10]));
    let shrunk = account(9, &data(4500, &[20]));
    let regrown = account(10, &data(8000, &[30]));
    end.send_raw(&full(1, &short));
    end.send_raw(&patch(2, &short, &grown));
    end.send_raw(&patch(3, &grown, &shrunk));
    end.send_raw(&patch(4, &shrunk, &regrown));
    for expected in [&short, &grown, &shrunk, &regrown] {
        assert_eq!(&next_account(&mut r), expected);
    }
    let stats = client.metrics().stats();
    assert_eq!((stats.delta_full_copies, stats.delta_patches), (1, 3));
    // Each change of length took a block of the new length: the entry holds 8,000 bytes,
    // in two units, the shrink's longer block given back.
    assert_eq!(stats.delta.pool_bytes, 2 * UNIT as u64);
}

#[test]
fn generations_wrap_from_max_to_one() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(5000, &[]));
    let second = account(8, &data(5000, &[1]));
    let third = account(9, &data(5000, &[2]));
    end.send_raw(&full(u32::MAX, &first));
    end.send_raw(&patch(1, &first, &second));
    end.send_raw(&patch(2, &second, &third));
    for expected in [&first, &second, &third] {
        assert_eq!(&next_account(&mut r), expected);
    }
}

#[test]
fn a_release_frees_the_entry_and_a_full_copy_refills_it() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(6000, &[]));
    end.send_raw(&full(1, &first));
    assert_eq!(next_account(&mut r), first);
    end.send_raw(&release(&[ENTRY]));
    // The release delivers nothing: the account that refills the entry comes next.
    let refill = account(8, &data(7000, &[3]));
    end.send_raw(&full(5, &refill));
    assert_eq!(next_account(&mut r), refill);
    let next_write = account(9, &data(7000, &[3, 4000]));
    end.send_raw(&patch(6, &refill, &next_write));
    assert_eq!(next_account(&mut r), next_write);
    let stats = client.metrics().stats();
    assert_eq!(stats.delta_releases, 1);
    assert_eq!((stats.delta_full_copies, stats.delta_patches), (2, 1));
    assert_eq!(stats.delta.pool_bytes, 2 * UNIT as u64, "one block held");
}

#[test]
fn a_release_gives_the_block_back_to_the_pool() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(6000, &[]));
    end.send_raw(&full(1, &first));
    assert_eq!(next_account(&mut r), first);
    assert_eq!(client.metrics().stats().delta.pool_bytes, 2 * UNIT as u64);
    end.send_raw(&release(&[ENTRY]));
    let stats = wait_for(&client, |stats| stats.delta_releases == 1);
    assert_eq!(stats.delta.pool_bytes, 0);
}

#[test]
fn a_patch_to_a_released_entry_ends_the_session() {
    let first = account(7, &data(5000, &[]));
    let second = account(8, &data(5000, &[1]));
    let error = ended_by(&[
        full(1, &first),
        release(&[ENTRY]),
        patch(2, &first, &second),
    ]);
    assert_eq!(delta_error(error), DeltaError::NotHeld(ENTRY));
}

#[test]
fn a_release_of_entries_not_held_is_skipped() {
    let client = client(64);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(5000, &[]));
    end.send_raw(&full(1, &first));
    assert_eq!(next_account(&mut r), first);
    // Entries never filled, and no entry at all: the session goes on, the entry kept.
    end.send_raw(&release(&[0, (MAX_ENTRIES - 1) as u16]));
    end.send_raw(&release(&[]));
    let second = account(8, &data(5000, &[1]));
    end.send_raw(&patch(2, &first, &second));
    assert_eq!(next_account(&mut r), second);
    assert_eq!(client.metrics().stats().delta_releases, 2);
}

#[test]
fn a_patch_for_an_empty_entry_ends_the_session() {
    let base = account(7, &data(5000, &[]));
    let next = account(8, &data(5000, &[1]));
    let error = ended_by(&[patch(2, &base, &next)]);
    assert_eq!(delta_error(error), DeltaError::NotHeld(ENTRY));
}

#[test]
fn a_patch_past_a_generation_gap_ends_the_session() {
    let base = account(7, &data(5000, &[]));
    let next = account(8, &data(5000, &[1]));
    let error = ended_by(&[full(1, &base), patch(3, &base, &next)]);
    assert_eq!(
        delta_error(error),
        DeltaError::Generation {
            entry: ENTRY,
            generation: 3,
            held: 1
        }
    );
}

#[test]
fn a_full_copy_with_a_wrong_crc_ends_the_session() {
    let first = account(7, &data(5000, &[]));
    let mut fixed = fixed(false, ENTRY, 1, &first);
    fixed[16] ^= 1;
    let error = ended_by(&[framed(&fixed, &prefix(&first), &first.data, false)]);
    assert!(matches!(
        delta_error(error),
        DeltaError::Crc { entry: ENTRY, .. }
    ));
}

#[test]
fn a_patch_with_a_wrong_crc_ends_the_session() {
    let base = account(7, &data(5000, &[]));
    let next = account(8, &data(5000, &[1]));
    let mut bad = patch(2, &base, &next);
    // The CRC field, at offset 16 of the payload.
    bad[excelsior_wire::HEADER_LEN + 16] ^= 1;
    let error = ended_by(&[full(1, &base), bad]);
    assert!(matches!(
        delta_error(error),
        DeltaError::Crc { entry: ENTRY, .. }
    ));
}

#[test]
fn a_malformed_patch_ends_the_session() {
    let base = account(7, &data(5000, &[]));
    let next = account(8, &data(5000, &[1]));
    let fixed = fixed(true, ENTRY, 2, &next);
    let error = ended_by(&[
        full(1, &base),
        framed(&fixed, &prefix(&next), &[0xFF; 7], false),
    ]);
    assert!(matches!(delta_error(error), DeltaError::Patch(_)));
}

#[test]
fn an_entry_past_the_table_ends_the_session() {
    let first = account(7, &[1]);
    let mut fixed = fixed(false, ENTRY, 1, &first);
    fixed[2..4].copy_from_slice(&(MAX_ENTRIES as u16).to_le_bytes());
    let error = ended_by(&[framed(&fixed, &prefix(&first), &first.data, false)]);
    assert_eq!(
        delta_error(error),
        DeltaError::Frame(AccountDeltaError::EntryIndex(MAX_ENTRIES as u16))
    );
}

#[test]
fn data_past_the_longest_ends_the_session() {
    // A patch claiming one byte past 10 MiB: refused before anything is rebuilt.
    let first = account(7, &[1]);
    let past = MAX_DELTA_DATA_LEN as u32 + 1;
    let mut fixed = fixed(true, ENTRY, 2, &first);
    fixed[8..12].copy_from_slice(&past.to_le_bytes());
    let error = ended_by(&[full(1, &first), framed(&fixed, &prefix(&first), &[], false)]);
    assert_eq!(
        delta_error(error),
        DeltaError::Frame(AccountDeltaError::DataTooLong(past))
    );
}

#[test]
fn a_malformed_release_ends_the_session() {
    // A count of 2 with one entry.
    let mut frame = frame_header(FrameKind::DeltaRelease, 4).to_vec();
    frame.extend_from_slice(&[2, 0, 1, 0]);
    assert!(matches!(
        ended_by(&[frame]),
        RecvError::Protocol(ProtocolError::DeltaRelease(
            DeltaReleaseError::LengthMismatch {
                expected: 6,
                got: 4
            }
        ))
    ));
    let mut frame = frame_header(FrameKind::DeltaRelease, 4).to_vec();
    frame.extend_from_slice(&[1, 0, 0x00, 0x10]);
    assert!(matches!(
        ended_by(&[frame]),
        RecvError::Protocol(ProtocolError::DeltaRelease(DeltaReleaseError::EntryIndex(
            4096
        )))
    ));
}

#[test]
fn a_delta_frame_before_joined_fails_the_join() {
    for frame in [full(1, &account(7, &[1])), release(&[1])] {
        let server = FakeServer::bind();
        let client = client(64);
        let connection = connect(&client, &server);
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
}

/// An allocator with room for `room` payloads.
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
fn an_allocator_refusing_the_expanded_payload_ends_the_session_and_keeps_nothing() {
    let client = client(64);
    let server = FakeServer::bind();
    // Room for `Joined` and the frame as read, not for the payload it expands to.
    let allocator = BoundedAllocator {
        room: Arc::new(AtomicUsize::new(2)),
    };
    let (_s, mut r, mut end) = session_on(&server, &client, allocator);
    let first = account(7, &data(5000, &[]));
    end.send_raw(&framed(
        &fixed(false, ENTRY, 1, &first),
        &prefix(&first),
        &first.data,
        false,
    ));
    match end_of(&mut r) {
        RecvError::Alloc(error) => assert_eq!(error, AllocError::new(payload(&first).len())),
        other => panic!("expected the allocator's error, got {other:?}"),
    }
    let stats = client.metrics().stats();
    assert_eq!(stats.delta_full_copies, 0, "nothing applied");
    assert_eq!(stats.delta.pool_bytes, 0, "no block taken");
}

#[test]
fn a_session_ending_gives_its_delta_blocks_back() {
    let client = client(64);
    let server = FakeServer::bind();
    let (s, mut r, mut end) = session(&server, &client);
    for (entry, len) in [(0u16, 5000), (4095, 9000)] {
        let written = account(7, &data(len, &[]));
        end.send_raw(&full_in(entry, 1, &written));
        assert_eq!(next_account(&mut r), written);
    }
    assert_eq!(client.metrics().stats().delta.pool_bytes, 5 * UNIT as u64);
    end.send_terminal(excelsior_client::ErrorCode::Shutdown, "bye");
    let _ = end_of(&mut r);
    drop((r, s));
    wait_for(&client, |stats| stats.delta.pool_bytes == 0);
}

#[test]
fn delta_blocks_past_the_pool_go_on_the_heap_counted() {
    let client = client(0);
    let server = FakeServer::bind();
    let (s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(5000, &[]));
    let second = account(8, &data(5000, &[1]));
    end.send_raw(&full(1, &first));
    end.send_raw(&patch(2, &first, &second));
    assert_eq!(next_account(&mut r), first);
    assert_eq!(next_account(&mut r), second);
    let stats = client.metrics().stats();
    assert_eq!(
        stats.delta.heap_fallbacks_no_room, 1,
        "the full copy's block only"
    );
    // A heap block is the data's length, unrounded.
    assert_eq!(stats.delta.heap_bytes, 5000);
    end.send_terminal(excelsior_client::ErrorCode::Shutdown, "bye");
    let _ = end_of(&mut r);
    drop((r, s));
    wait_for(&client, |stats| stats.delta.heap_bytes == 0);
}

#[test]
fn the_delta_instruments_reach_the_sdk() {
    let meter = TestMeter::new();
    let client = client(64);
    client.metrics().register(&meter.meter());
    let runtime = format!("runtime_idx={}", client.metrics().stats().runtime_idx);
    let server = FakeServer::bind();
    let (_s, mut r, mut end) = session(&server, &client);
    let first = account(7, &data(5000, &[]));
    let second = account(8, &data(5000, &[1]));
    end.send_raw(&full(1, &first));
    end.send_raw(&patch(2, &first, &second));
    end.send_raw(&release(&[ENTRY]));
    end.send_raw(&full(3, &first));
    for _ in 0..3 {
        next_account(&mut r);
    }
    let value = |name: &str, labels: &[&str]| meter.value(name, labels);
    let form = |form: &str| format!("exc1.client.deltas.form={form}");
    assert_eq!(
        value("exc1.client.deltas.frames", &[&runtime, &form("full")]),
        Some(2)
    );
    assert_eq!(
        value("exc1.client.deltas.frames", &[&runtime, &form("patch")]),
        Some(1)
    );
    assert_eq!(value("exc1.client.deltas.releases", &[&runtime]), Some(1));
}
