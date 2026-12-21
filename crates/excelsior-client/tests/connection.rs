//! A joined session's halves: receiving, changing the filter, how a session ends, and
//! what dropping each half does.

mod support;

use std::{
    collections::VecDeque,
    future::Future,
    io,
    mem::MaybeUninit,
    ops::Range,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Instant,
};

use excelsior_client::{
    Client, ErrorCode, Event, Message, ProtocolError, Receiver, ReceiverStats, RecvError,
    RequestId, UpdateError, filter,
    views::{SlotStatusKind, event::Payload},
};
use excelsior_prost::v1::{self, rule_change::Change};
use excelsior_wire::{FrameError, FrameKind, HEADER_LEN, MAX_SERVER_FRAME};
use support::{
    FakeServer, ServerEnd, TestRuntime, WAIT, end_of, next, next_slot, session, slot_of, within,
};

const A: [u8; 32] = [0xa; 32];
const B: [u8; 32] = [0xb; 32];

/// Opens a joined slot-status session on a fresh server and client.
///
/// # Returns
///
/// The session's halves and the server's end; the server and client live on in the
/// session.
fn joined<R: TestRuntime>() -> (excelsior_client::Sender, Receiver, ServerEnd) {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    session(&server, &client)
}

// ---------------------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------------------

/// Events arrive in the order the server sent them.
fn events_arrive_in_order<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    for slot in 1..=3 {
        e.send_slot(slot);
    }
    for slot in 1..=3 {
        assert_eq!(next_slot(&mut r), slot);
    }
}

/// `recv_into_slice` waits for a message sent later, from another thread.
fn recv_into_slice_waits_for_the_next_message<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let sender = thread::spawn(move || {
        e.send_slot(9);
        e
    });
    assert_eq!(next_slot(&mut r), 9);
    drop(sender.join());
}

/// `try_recv` never waits: `None` while nothing has arrived, the message once it has.
fn try_recv_never_waits<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    assert!(r.try_recv().expect("running").is_none());

    e.send_slot(4);
    let deadline = std::time::Instant::now() + WAIT;
    let message = loop {
        if let Some(message) = r.try_recv().expect("running") {
            break message;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the event never arrived"
        );
        thread::yield_now();
    };
    assert_eq!(slot_of(message), 4);
    assert!(r.try_recv().expect("running").is_none());
}

/// `recv_into_slice` and `try_recv` share one stream: a message is returned once, by either.
fn recv_into_slice_and_try_recv_share_one_stream<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_slot(1);
    e.send_slot(2);
    assert_eq!(next_slot(&mut r), 1);
    let deadline = std::time::Instant::now() + WAIT;
    let second = loop {
        if let Some(message) = r.try_recv().expect("running") {
            break message;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the event never arrived"
        );
        thread::yield_now();
    };
    assert_eq!(slot_of(second), 2);
}

/// Messages a test reads back from a batch's elements past what it returned.
const UNTOUCHED: u64 = 0xdead;

/// Opens a session whose server sent `slots`, then a terminal frame, and waits until the
/// runtime holds all of them for the receiver.
fn ready<R: TestRuntime>(
    slots: Range<u64>,
) -> (Client, excelsior_client::Sender, Receiver, ServerEnd) {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (sender, receiver, mut end) = session(&server, &client);
    for slot in slots {
        end.send_slot(slot);
    }
    end.send_terminal(ErrorCode::Shutdown, "");
    wait_until_ended(&client);
    (client, sender, receiver, end)
}

/// Waits until the runtime counts a session's end: it delivered every frame before it.
fn wait_until_ended(client: &Client) {
    let deadline = Instant::now() + WAIT;
    while client.metrics().stats().sessions_ended.terminated() == 0 {
        assert!(Instant::now() < deadline, "the session never ended");
        thread::yield_now();
    }
}

/// A batch of `N` elements, each holding a `FilterUpdated` of [`UNTOUCHED`].
fn batch_of<const N: usize>() -> [MaybeUninit<Message>; N] {
    [const { MaybeUninit::new(Message::FilterUpdated(RequestId::new(UNTOUCHED))) }; N]
}

/// Reads the slots of `messages`, which must all be initialized slot-status events.
fn slots_of(messages: &mut [MaybeUninit<Message>]) -> Vec<u64> {
    messages
        .iter_mut()
        // SAFETY: the caller passes only elements `recv_into_slice` initialized; each is read once.
        .map(|message| slot_of(unsafe { message.assume_init_read() }))
        .collect()
}

/// Asserts that every element of `messages` still holds [`batch_of`]'s message.
fn assert_untouched(messages: &mut [MaybeUninit<Message>]) {
    for message in messages {
        // SAFETY: `batch_of` initialized every element, and `recv_into_slice` wrote none of these.
        let message = unsafe { message.assume_init_read() };
        assert!(
            matches!(message, Message::FilterUpdated(id) if id == RequestId::new(UNTOUCHED)),
            "recv wrote past what it returned: {message:?}"
        );
    }
}

/// A batch shorter than what is ready takes its length, and the next takes the rest.
fn a_batch_shorter_than_what_is_ready_takes_its_length<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(0..5);
    let mut messages = batch_of::<3>();
    assert_eq!(
        within(r.recv_into_slice(&mut messages)).expect("running"),
        3
    );
    assert_eq!(slots_of(&mut messages), [0, 1, 2]);
    let mut messages = batch_of::<3>();
    assert_eq!(
        within(r.recv_into_slice(&mut messages)).expect("running"),
        2
    );
    assert_eq!(slots_of(&mut messages[..2]), [3, 4]);
    assert_untouched(&mut messages[2..]);
    assert!(matches!(end_of(&mut r), RecvError::Terminated { .. }));
}

/// A batch as long as what is ready takes all of it; the end comes on the next receive.
fn a_batch_as_long_as_what_is_ready_takes_it_all<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(0..4);
    let mut messages = batch_of::<4>();
    assert_eq!(
        within(r.recv_into_slice(&mut messages)).expect("running"),
        4
    );
    assert_eq!(slots_of(&mut messages), [0, 1, 2, 3]);
    assert!(matches!(end_of(&mut r), RecvError::Terminated { .. }));
}

/// A batch longer than what is ready returns what is, leaves the rest of the slice as it
/// was, and the end comes once, on the next receive, then `Closed`.
fn a_batch_longer_than_what_is_ready_returns_it_then_the_end<R: TestRuntime>() {
    let (_client, mut s, mut r, _e) = ready::<R>(0..3);
    let mut messages = batch_of::<8>();
    assert_eq!(
        within(r.recv_into_slice(&mut messages)).expect("running"),
        3
    );
    assert_eq!(slots_of(&mut messages[..3]), [0, 1, 2]);
    assert_untouched(&mut messages[3..]);

    let mut messages = batch_of::<8>();
    assert!(matches!(
        within(r.recv_into_slice(&mut messages)),
        Err(RecvError::Terminated {
            code: ErrorCode::Shutdown,
            ..
        })
    ));
    assert_untouched(&mut messages);
    let mut messages = batch_of::<8>();
    assert!(matches!(
        within(r.recv_into_slice(&mut messages)),
        Err(RecvError::Closed)
    ));
    assert_untouched(&mut messages);
    assert!(matches!(r.try_recv(), Err(RecvError::Closed)));
    assert!(matches!(s.change_filter().send(), Err(UpdateError::Closed)));
}

/// An empty batch returns 0 at once, whether messages are ready or the session ended, and
/// takes nothing.
fn an_empty_batch_returns_zero_at_once<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(5..6);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        pin!(r.recv_into_slice(&mut [])).poll(&mut cx),
        Poll::Ready(Ok(0))
    ));
    assert_eq!(next_slot(&mut r), 5);
    assert!(matches!(
        pin!(r.recv_into_slice(&mut [])).poll(&mut cx),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(end_of(&mut r), RecvError::Terminated { .. }));
    assert!(matches!(
        pin!(r.recv_into_slice(&mut [])).poll(&mut cx),
        Poll::Ready(Ok(0))
    ));
}

/// An event that doesn't parse, in the middle of a batch: the batch returns the messages
/// before it, the next receive the protocol error, and nothing after it is delivered.
fn a_malformed_event_mid_batch_keeps_the_messages_before_it<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session(&server, &client);
    e.send_slot(1);
    e.send_slot(2);
    // A good envelope around an event whose `slot_status` (field 6) is a varint: its
    // fields scan, so the runtime delivers it, and the receiver's parse refuses it.
    e.send_data(&[0x0a, 0x02, 0x30, 0x01]);
    e.send_slot(3);
    e.send_terminal(ErrorCode::Shutdown, "");
    wait_until_ended(&client);

    let mut messages = batch_of::<8>();
    assert_eq!(
        within(r.recv_into_slice(&mut messages)).expect("running"),
        2
    );
    assert_eq!(slots_of(&mut messages[..2]), [1, 2]);
    assert_untouched(&mut messages[2..]);
    assert!(matches!(
        end_of(&mut r),
        RecvError::Protocol(ProtocolError::Malformed(_))
    ));
    assert!(matches!(end_of(&mut r), RecvError::Closed));
    assert_eq!(client.metrics().stats().sessions_ended.protocol, 1);
}

/// Sets its flag when woken.
struct Flag(AtomicBool);

impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        // Relaxed: the test polls the receiver again after seeing it, which the ring's own
        // ordering covers.
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A batch waits while nothing is ready, and the next frame wakes it.
fn a_batch_waits_for_the_next_frame_and_wakes_on_it<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let flag = Arc::new(Flag(AtomicBool::new(false)));
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    let mut messages = batch_of::<4>();
    // In a block: the future borrows `messages` until it is dropped.
    {
        let mut receiving = pin!(r.recv_into_slice(&mut messages));
        assert!(receiving.as_mut().poll(&mut cx).is_pending());

        e.send_slot(9);
        let deadline = Instant::now() + WAIT;
        while !flag.0.load(Ordering::Relaxed) {
            assert!(
                Instant::now() < deadline,
                "the frame never woke the receiver"
            );
            thread::yield_now();
        }
        assert!(matches!(receiving.poll(&mut cx), Poll::Ready(Ok(1))));
    }
    assert_eq!(slots_of(&mut messages[..1]), [9]);
    assert_untouched(&mut messages[1..]);
}

/// Reads the slots of `messages`, which must all be slot-status events.
fn slots_in(messages: impl IntoIterator<Item = Message>) -> Vec<u64> {
    messages.into_iter().map(slot_of).collect()
}

/// `recv_into_extend` takes every ready message up to its limit: a limit shorter than what is
/// ready, then one equal to the rest.
fn recv_into_extend_takes_every_ready_message_up_to_its_limit<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(0..5);
    let mut messages = Vec::new();
    assert_eq!(
        within(r.recv_into_extend(&mut messages, 2)).expect("running"),
        2
    );
    assert_eq!(slots_in(messages.drain(..)), [0, 1]);
    assert_eq!(
        within(r.recv_into_extend(&mut messages, 3)).expect("running"),
        3
    );
    assert_eq!(slots_in(messages.drain(..)), [2, 3, 4]);
    assert!(matches!(end_of(&mut r), RecvError::Terminated { .. }));
}

/// A limit longer than what is ready returns what is; the end comes once, on the next
/// receive, then `Closed`, and neither touches the container.
fn recv_into_extend_past_what_is_ready_returns_it_then_the_end<R: TestRuntime>() {
    let (_client, mut s, mut r, _e) = ready::<R>(0..3);
    let mut messages = Vec::new();
    assert_eq!(
        within(r.recv_into_extend(&mut messages, 8)).expect("running"),
        3
    );
    assert_eq!(slots_in(messages.drain(..)), [0, 1, 2]);
    assert!(matches!(
        within(r.recv_into_extend(&mut messages, 8)),
        Err(RecvError::Terminated {
            code: ErrorCode::Shutdown,
            ..
        })
    ));
    assert!(matches!(
        within(r.recv_into_extend(&mut messages, 8)),
        Err(RecvError::Closed)
    ));
    assert!(messages.is_empty());
    assert!(matches!(s.change_filter().send(), Err(UpdateError::Closed)));
}

/// A limit of 0 returns 0 at once, whether messages are ready or the session ended, and
/// takes nothing.
fn recv_into_extend_with_a_limit_of_zero_returns_zero_at_once<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(5..6);
    let mut messages = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        pin!(r.recv_into_extend(&mut messages, 0)).poll(&mut cx),
        Poll::Ready(Ok(0))
    ));
    assert_eq!(next_slot(&mut r), 5);
    assert!(matches!(end_of(&mut r), RecvError::Terminated { .. }));
    assert!(matches!(
        pin!(r.recv_into_extend(&mut messages, 0)).poll(&mut cx),
        Poll::Ready(Ok(0))
    ));
    assert!(messages.is_empty());
}

/// An event that doesn't parse, in the middle of a `recv_into_extend`: it returns the messages
/// before it, the next receive the protocol error, and nothing after it is delivered.
fn a_malformed_event_mid_recv_into_extend_keeps_the_messages_before_it<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, mut r, mut e) = session(&server, &client);
    e.send_slot(1);
    e.send_slot(2);
    // As in `a_malformed_event_mid_batch_keeps_the_messages_before_it`: only the
    // receiver refuses it.
    e.send_data(&[0x0a, 0x02, 0x30, 0x01]);
    e.send_slot(3);
    e.send_terminal(ErrorCode::Shutdown, "");
    wait_until_ended(&client);

    let mut messages = Vec::new();
    assert_eq!(
        within(r.recv_into_extend(&mut messages, 8)).expect("running"),
        2
    );
    assert_eq!(slots_in(messages.drain(..)), [1, 2]);
    assert!(matches!(
        within(r.recv_into_extend(&mut messages, 8)),
        Err(RecvError::Protocol(ProtocolError::Malformed(_)))
    ));
    assert!(matches!(end_of(&mut r), RecvError::Closed));
    assert!(messages.is_empty());
}

/// `recv_into_extend` waits while nothing is ready, and the next frame wakes it.
fn recv_into_extend_waits_for_the_next_frame_and_wakes_on_it<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let flag = Arc::new(Flag(AtomicBool::new(false)));
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    let mut messages = Vec::new();
    // In a block: the future borrows `messages` until it is dropped.
    {
        let mut receiving = pin!(r.recv_into_extend(&mut messages, 4));
        assert!(receiving.as_mut().poll(&mut cx).is_pending());

        e.send_slot(9);
        let deadline = Instant::now() + WAIT;
        while !flag.0.load(Ordering::Relaxed) {
            assert!(
                Instant::now() < deadline,
                "the frame never woke the receiver"
            );
            thread::yield_now();
        }
        assert!(matches!(receiving.poll(&mut cx), Poll::Ready(Ok(1))));
    }
    assert_eq!(slots_in(messages), [9]);
}

/// `recv_into_extend` appends: what the container held stays, before the new messages.
fn recv_into_extend_appends_to_what_the_container_holds<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(0..2);
    let mut messages = vec![Message::FilterUpdated(RequestId::new(UNTOUCHED))];
    assert_eq!(
        within(r.recv_into_extend(&mut messages, 8)).expect("running"),
        2
    );
    let mut messages = messages.into_iter();
    assert!(matches!(
        messages.next(),
        Some(Message::FilterUpdated(id)) if id == RequestId::new(UNTOUCHED)
    ));
    assert_eq!(slots_in(messages), [0, 1]);
}

/// An [`Extend`] of the test's own: keeps each slot-status event's slot.
#[derive(Default)]
struct Slots(Vec<u64>);

impl Extend<Message> for Slots {
    fn extend<I: IntoIterator<Item = Message>>(&mut self, messages: I) {
        self.0.extend(messages.into_iter().map(slot_of));
    }
}

/// `recv_into_extend` fills any [`Extend`]: a [`VecDeque`], and a type of the caller's own.
fn recv_into_extend_fills_a_vec_deque_and_a_type_of_the_callers_own<R: TestRuntime>() {
    let (_client, _s, mut r, _e) = ready::<R>(0..4);
    let mut deque = VecDeque::new();
    assert_eq!(
        within(r.recv_into_extend(&mut deque, 2)).expect("running"),
        2
    );
    assert_eq!(slots_in(deque), [0, 1]);
    let mut slots = Slots::default();
    assert_eq!(
        within(r.recv_into_extend(&mut slots, 8)).expect("running"),
        2
    );
    assert_eq!(slots.0, [2, 3]);
}

/// An event's view reads its fields in place.
fn an_event_reads_its_fields<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send(v1::server_message::Kind::Event(v1::Event {
        payload: Some(v1::event::Payload::SlotStatus(v1::SlotStatus {
            slot: 77,
            parent: 76,
            status: v1::SlotStatusKind::Finalized as i32,
            bank_id: 12,
        })),
    }));

    let Message::Event(event) = next(&mut r) else {
        panic!("expected an event");
    };
    match event.payload() {
        Some(Payload::SlotStatus(status)) => {
            assert_eq!(status.slot(), 77);
            assert_eq!(status.parent(), 76);
            assert_eq!(status.status(), SlotStatusKind::Finalized);
            assert_eq!(status.bank_id(), 12);
        }
        other => panic!("expected a slot status, got {other:?}"),
    }
}

/// A 10 MiB event, far past any read-ahead buffer, arrives whole, and the stream goes on
/// after it.
fn a_large_event_arrives_whole<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let data = (0..10 << 20).map(|i| i as u8).collect::<Vec<_>>();
    let sent = data.clone();
    let server_side = thread::spawn(move || {
        e.send(v1::server_message::Kind::Event(v1::Event {
            payload: Some(v1::event::Payload::Account(v1::Account {
                slot: 1,
                data: sent,
                pubkey: vec![1; 32],
                owner: vec![2; 32],
                ..v1::Account::default()
            })),
        }));
        e.send_slot(2);
        e
    });

    let Message::Event(event) = next(&mut r) else {
        panic!("expected an event");
    };
    match event.payload() {
        Some(Payload::Account(account)) => assert!(account.data() == data.as_slice()),
        other => panic!("expected an account, got {other:?}"),
    }
    assert_eq!(next_slot(&mut r), 2);
    drop(server_side.join());
}

/// An account event whose `ServerMessage` encodes to exactly `len` bytes.
///
/// # Arguments
///
/// * `len` - The encoded length wanted.
///
/// # Returns
///
/// The message's kind.
fn account_of_encoded_len(len: usize) -> v1::server_message::Kind {
    let message = |data_len: usize| v1::ServerMessage {
        kind: Some(v1::server_message::Kind::Event(v1::Event {
            payload: Some(v1::event::Payload::Account(v1::Account {
                data: vec![7; data_len],
                pubkey: vec![1; 32],
                owner: vec![2; 32],
                ..v1::Account::default()
            })),
        })),
    };
    let mut data_len = len - 64;
    loop {
        let encoded = prost::Message::encoded_len(&message(data_len));
        if encoded == len {
            return message(data_len).kind.expect("a kind");
        }
        data_len = data_len + len - encoded;
    }
}

/// A frame of exactly the server's limit is accepted.
fn a_frame_at_the_limit_is_accepted<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let message = account_of_encoded_len(MAX_SERVER_FRAME);
    let server_side = thread::spawn(move || {
        assert_eq!(e.send(message), MAX_SERVER_FRAME);
        e
    });

    assert!(matches!(next(&mut r), Message::Event(_)));
    drop(server_side.join());
}

// ---------------------------------------------------------------------------------------
// Changing the filter
// ---------------------------------------------------------------------------------------

/// A change sends its list deltas at once; its `FilterUpdated` is received in stream
/// order, between the events matched before and after it.
fn a_change_sends_its_deltas_and_its_filter_updated_keeps_stream_order<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    let mut change = s.change_filter();
    let list = change.address_list([B]);
    change.account_rule(filter::account().address_is_one_of(&list));
    change.add_addresses(&list, [A]);
    change.remove_addresses(&list, [B]);
    let request = change.send().expect("a change");

    let update = e.read_update();
    assert_eq!(update.request_id, request.get());
    let sent = update.change.expect("a change");
    assert_eq!(
        sent.add_address_lists,
        [v1::AddressList {
            address_list_id: 1,
            addresses: vec![B.to_vec()],
        }]
    );
    assert_eq!(
        sent.address_list_deltas,
        [v1::AddressListDelta {
            address_list_id: 1,
            add: vec![A.to_vec()],
            remove: vec![B.to_vec()],
        }]
    );

    e.send_slot(1);
    e.send_filter_updated(request.get());
    e.send_slot(2);
    assert_eq!(next_slot(&mut r), 1);
    assert!(matches!(next(&mut r), Message::FilterUpdated(id) if id == request));
    assert_eq!(next_slot(&mut r), 2);
}

/// A change sends the rules it puts and removes, in the order given, each with its id.
fn a_change_sends_its_rule_changes<R: TestRuntime>() {
    let (mut s, _r, mut e) = joined::<R>();
    let mut change = s.change_filter();
    let rule_id = change.transaction_rule(filter::transaction().writes_one_of([A]));
    change.remove_rule(rule_id);
    let request = change.send().expect("a change");

    let update = e.read_update();
    assert_eq!(update.request_id, request.get());
    let changes = update.change.expect("a change").changes;
    assert_eq!(changes.len(), 2);
    let Some(Change::PutTransaction(rule)) = &changes[0].change else {
        panic!("expected a put, got {:?}", changes[0]);
    };
    assert_eq!(rule.rule_id, rule_id.get());
    assert_eq!(changes[1].change, Some(Change::Remove(rule_id.get())));
}

/// An empty change is sent too: it changes nothing, and its `FilterUpdated` still comes.
fn an_empty_change_is_sent<R: TestRuntime>() {
    let (mut s, _r, mut e) = joined::<R>();
    let request = s.change_filter().send().expect("a change");

    let update = e.read_update();
    assert_eq!(update.request_id, request.get());
    assert_eq!(
        update.change.unwrap_or_default(),
        v1::FilterChange::default()
    );
}

/// Every update gets its own request id, increasing, and each is answered in turn.
fn request_ids_increase_and_each_is_answered<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    let first = s.change_filter().send().expect("update");
    let second = s.change_filter().send().expect("replace");
    assert!(first < second);

    assert_eq!(e.read_update().request_id, first.get());
    assert_eq!(e.read_update().request_id, second.get());
    e.send_filter_updated(first.get());
    e.send_filter_updated(second.get());
    assert!(matches!(next(&mut r), Message::FilterUpdated(id) if id == first));
    assert!(matches!(next(&mut r), Message::FilterUpdated(id) if id == second));
}

/// The sender works from another thread while the receiver waits.
fn the_filter_changes_from_another_thread_while_the_receiver_waits<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    let updater = thread::spawn(move || {
        let request = s.change_filter().send().expect("update");
        (s, request)
    });
    let (_s, request) = updater.join().expect("the updater");
    e.read_update();
    e.send_filter_updated(request.get());
    assert!(matches!(next(&mut r), Message::FilterUpdated(id) if id == request));
}

// ---------------------------------------------------------------------------------------
// The end of a session
// ---------------------------------------------------------------------------------------

/// A terminal frame ends the session with its code and message, after every message sent
/// before it; every receive afterwards returns `Closed`, and the sender refuses updates.
fn a_terminal_frame_ends_the_session_after_the_messages_before_it<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    e.send_slot(1);
    e.send_terminal(ErrorCode::SlowConsumer, "fell behind");

    assert_eq!(next_slot(&mut r), 1);
    match end_of(&mut r) {
        RecvError::Terminated { code, message } => {
            assert_eq!(code, ErrorCode::SlowConsumer);
            assert_eq!(message, "fell behind");
        }
        other => panic!("expected the terminal frame, got {other:?}"),
    }
    assert!(matches!(end_of(&mut r), RecvError::Closed));
    assert!(matches!(r.try_recv(), Err(RecvError::Closed)));
    assert!(matches!(s.change_filter().send(), Err(UpdateError::Closed)));
    assert!(matches!(s.change_filter().send(), Err(UpdateError::Closed)));
}

/// `try_recv` reports the end like `recv`: the cause once, then `Closed`.
fn try_recv_reports_the_end_once_then_closed<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_terminal(ErrorCode::Shutdown, "");
    let deadline = std::time::Instant::now() + WAIT;
    let end = loop {
        match r.try_recv() {
            Ok(None) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the end never arrived"
                );
                thread::yield_now();
            }
            Ok(Some(message)) => panic!("expected the end, got {message:?}"),
            Err(e) => break e,
        }
    };
    assert!(matches!(
        end,
        RecvError::Terminated {
            code: ErrorCode::Shutdown,
            ..
        }
    ));
    assert!(matches!(r.try_recv(), Err(RecvError::Closed)));
}

/// A code this client doesn't know is kept as sent.
fn an_unknown_code_is_kept<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_terminal(ErrorCode::Unknown(999), "");
    assert!(matches!(
        end_of(&mut r),
        RecvError::Terminated {
            code: ErrorCode::Unknown(999),
            ..
        }
    ));
}

/// The end of the stream without a terminal frame is a connection failure, after every
/// message sent before it.
fn the_end_of_the_stream_without_a_terminal_frame_is_an_io_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_slot(1);
    drop(e);

    assert_eq!(next_slot(&mut r), 1);
    match end_of(&mut r) {
        RecvError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected an IO error, got {other:?}"),
    }
    assert!(matches!(end_of(&mut r), RecvError::Closed));
}

/// A connection cut in the middle of a frame is a connection failure too.
fn a_connection_cut_mid_frame_is_an_io_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::Data, 100);
    e.send_raw(&[0; 10]);
    drop(e);

    match end_of(&mut r) {
        RecvError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected an IO error, got {other:?}"),
    }
}

/// Dropping the receiver ends the session: the connection closes, and the sender refuses
/// updates.
fn dropping_the_receiver_ends_the_session<R: TestRuntime>() {
    let (mut s, r, mut e) = joined::<R>();
    drop(r);
    assert!(e.client_closed());
    assert!(matches!(s.change_filter().send(), Err(UpdateError::Closed)));
}

/// Dropping the sender shuts down only the sending side: the server sees the end of the
/// client's stream, and the receiver keeps receiving.
fn dropping_the_sender_keeps_the_receiver<R: TestRuntime>() {
    let (s, mut r, mut e) = joined::<R>();
    drop(s);
    assert!(e.client_closed());

    e.send_slot(8);
    assert_eq!(next_slot(&mut r), 8);
}

/// Dropping both halves closes the connection.
fn dropping_both_halves_closes_the_connection<R: TestRuntime>() {
    let (s, r, mut e) = joined::<R>();
    drop(s);
    drop(r);
    assert!(e.client_closed());
}

// ---------------------------------------------------------------------------------------
// Protocol violations: each ends the session with a protocol error and closes the
// connection
// ---------------------------------------------------------------------------------------

/// Asserts that the session ends with a protocol error, and that the client closes the
/// connection.
///
/// # Arguments
///
/// * `receiver` - The session's receiver.
/// * `end` - The server's end.
///
/// # Returns
///
/// The protocol error.
fn ends_with_protocol_error(receiver: &mut Receiver, end: &mut ServerEnd) -> ProtocolError {
    let error = match end_of(receiver) {
        RecvError::Protocol(e) => e,
        other => panic!("expected a protocol error, got {other:?}"),
    };
    assert!(end.client_closed());
    assert!(matches!(receiver.try_recv(), Err(RecvError::Closed)));
    error
}

/// A second `Joined` is a protocol error.
fn a_second_joined_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_joined();
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::JoinedTwice
    ));
}

/// A `FilterUpdated` for no update in flight is a protocol error.
fn filter_updated_for_no_update_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_filter_updated(77);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::UnknownRequest(id) if id == RequestId::new(77)
    ));
}

/// A `FilterUpdated` answering an update twice is a protocol error.
fn filter_updated_twice_is_a_protocol_error<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    let request = s.change_filter().send().expect("update");
    e.read_update();
    e.send_filter_updated(request.get());
    e.send_filter_updated(request.get());
    assert!(matches!(next(&mut r), Message::FilterUpdated(_)));
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::UnknownRequest(id) if id == request
    ));
}

/// Updates are answered in the order they were sent; an answer out of order is a
/// protocol error.
fn filter_updated_out_of_order_is_a_protocol_error<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    let _first = s.change_filter().send().expect("update");
    let second = s.change_filter().send().expect("update");
    e.read_update();
    e.read_update();
    e.send_filter_updated(second.get());
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::UnknownRequest(id) if id == second
    ));
}

/// A data frame that isn't a `ServerMessage` is a protocol error.
fn a_malformed_message_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_data(&[0xff, 0xff, 0xff]);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Malformed(_)
    ));
}

/// A `ServerMessage` with none of the kinds this client knows, empty or of a kind a
/// newer server sends, is ignored: the stream goes on (PROTOCOL.md, Compatibility).
fn an_empty_or_unknown_message_is_ignored<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_data(&[]);
    // Field 9, length-delimited: a kind a newer server may send.
    e.send_data(&[0x4a, 0x01, 0x00]);
    e.send_slot(7);
    assert_eq!(next_slot(&mut r), 7);
}

/// A frame announcing more than the server's limit is refused before anything is
/// allocated for it.
fn a_frame_past_the_limit_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::Data, MAX_SERVER_FRAME + 1);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Frame(FrameError::TooLong { len, max })
            if len == MAX_SERVER_FRAME + 1 && max == MAX_SERVER_FRAME
    ));
}

/// A frame of a kind a server never sends (a hello) is a protocol error.
fn a_hello_frame_from_the_server_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::Hello, 0);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Frame(FrameError::UnexpectedKind(FrameKind::Hello))
    ));
}

/// An empty delta release or account delta frame is malformed: a protocol error.
fn an_empty_delta_frame_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::DeltaRelease, 0);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::DeltaRelease(excelsior_wire::DeltaReleaseError::Truncated(0))
    ));
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::AccountDelta, 0);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::AccountDelta(excelsior_proto::delta::DeltaError::Frame(
            excelsior_wire::AccountDeltaError::Truncated(0)
        ))
    ));
}

/// A frame of an unknown kind is a protocol error.
fn an_unknown_frame_kind_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    // Kind 7 is the first the protocol doesn't define: 6 is the account entry frame.
    e.send_raw(&(7u64 << 48).to_le_bytes());
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Frame(FrameError::UnknownKind(7))
    ));
}

/// A terminal frame that doesn't parse is a protocol error.
fn a_malformed_terminal_frame_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::Terminal, 1);
    e.send_raw(&[0]);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Terminal(_)
    ));
}

/// The receive future can be spawned on a multi-threaded executor.
fn the_receive_future_is_send<R: TestRuntime>() {
    fn send<T: Send>(_: &T) {}
    let (_s, mut r, _e) = joined::<R>();
    let mut messages = [const { std::mem::MaybeUninit::uninit() }; 4];
    send(&r.recv_into_slice(&mut messages));
    let mut messages = Vec::new();
    send(&r.recv_into_extend(&mut messages, 4));
}

/// Sends a key table frame of `version` setting `entries`.
fn send_key_table(e: &mut ServerEnd, version: u32, entries: &[(u16, [u8; 32])]) {
    let mut payload = vec![0; excelsior_wire::MAX_KEY_TABLE_PAYLOAD];
    let len = excelsior_wire::KeyTableFrame::write(
        version,
        entries
            .iter()
            .map(|(key_table_index, key)| (*key_table_index, key)),
        &mut payload,
    )
    .expect("fits");
    e.send_header(FrameKind::KeyTable, len);
    e.send_raw(&payload[..len]);
}

/// Sends an account event as a KEYS frame whose pubkey, `pubkey`, is table entry
/// `key_table_index`; returns the frame's length, header included.
fn send_account_by_entry(e: &mut ServerEnd, pubkey: [u8; 32], key_table_index: u32) -> usize {
    use excelsior_wire::keys;
    use prost::Message as _;
    let plain = v1::ServerMessage {
        kind: Some(v1::server_message::Kind::Event(v1::Event {
            payload: Some(v1::event::Payload::Account(v1::Account {
                slot: 1,
                pubkey: pubkey.to_vec(),
                owner: vec![2; 32],
                ..v1::Account::default()
            })),
        })),
    }
    .encode_to_vec();
    let at = plain
        .windows(32)
        .position(|w| w == pubkey)
        .expect("the pubkey");
    let mut payload = vec![0; keys::max_keys_len(plain.len())];
    let mut writer = keys::KeysWriter::new(&mut payload, plain.len()).expect("fits");
    writer.literal(&plain[..at]).expect("fits");
    writer
        .table_entry(key_table_index)
        .expect("within the table");
    writer.literal(&plain[at + 32..]).expect("fits");
    let len = writer.finish().expect("whole");
    let mut frame = excelsior_wire::keys_header(len).to_vec();
    frame.extend_from_slice(&payload[..len]);
    e.send_raw(&frame);
    frame.len()
}

/// The pubkey of the account event `r` receives next.
fn next_pubkey(r: &mut Receiver) -> Vec<u8> {
    let Message::Event(event) = next(r) else {
        panic!("expected an event");
    };
    match event.payload() {
        Some(Payload::Account(account)) => account.pubkey().to_vec(),
        other => panic!("expected an account, got {other:?}"),
    }
}

/// A key table frame sets the entries later KEYS frames name; an update changes them.
fn key_table_frames_name_the_keys_of_later_frames<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    send_key_table(&mut e, 7, &[(3, A), (4095, B)]);
    send_account_by_entry(&mut e, A, 3);
    send_account_by_entry(&mut e, B, 4095);
    assert_eq!(next_pubkey(&mut r), A);
    assert_eq!(next_pubkey(&mut r), B);
    send_key_table(&mut e, 8, &[(3, B)]);
    send_account_by_entry(&mut e, B, 3);
    e.send_slot(9);
    assert_eq!(next_pubkey(&mut r), B);
    assert_eq!(next_slot(&mut r), 9);
}

/// A key table frame whose version skips one is a protocol error.
fn a_key_table_version_gap_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    send_key_table(&mut e, 1, &[(0, A)]);
    send_key_table(&mut e, 3, &[(1, B)]);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::KeyTable(excelsior_proto::key_table::KeyTableApplyError::VersionGap {
            expected: 2,
            got: 3
        })
    ));
}

/// An empty key table frame is malformed: a protocol error.
fn a_malformed_key_table_frame_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    e.send_header(FrameKind::KeyTable, 0);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::KeyTableFrame(excelsior_wire::KeyTableError::Truncated(0))
    ));
}

/// A KEYS frame naming a table entry before any key table frame is a protocol error.
fn a_table_reference_with_no_table_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    send_account_by_entry(&mut e, A, 0);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Keys(excelsior_wire::keys::ExpandError::TableEntry {
            key_table_index: 0,
            miss: excelsior_wire::keys::TableMiss::NoTable
        })
    ));
}

/// A table reference to an entry the session's table never set ends the session.
fn a_table_reference_to_an_unset_entry_is_a_protocol_error<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    send_key_table(&mut e, 3, &[(1, B)]);
    send_account_by_entry(&mut e, A, 0);
    assert!(matches!(
        ends_with_protocol_error(&mut r, &mut e),
        ProtocolError::Keys(excelsior_wire::keys::ExpandError::TableEntry {
            key_table_index: 0,
            miss: excelsior_wire::keys::TableMiss::Unset
        })
    ));
}

// ---------------------------------------------------------------------------------------
// Receiver stats
// ---------------------------------------------------------------------------------------

/// The next message, an event, and the wire bytes counted for it: one event, no update.
fn next_event(r: &mut Receiver) -> (Event, usize) {
    let before = r.stats();
    let Message::Event(event) = next(r) else {
        panic!("expected an event");
    };
    let after = r.stats();
    assert_eq!(after.events, before.events + 1);
    assert_eq!(after.filter_updates, before.filter_updates);
    let wire_bytes = after.event_wire_bytes - before.event_wire_bytes;
    (event, usize::try_from(wire_bytes).expect("fits"))
}

/// A receiver that has returned nothing has counted nothing.
fn a_new_receiver_has_counted_nothing<R: TestRuntime>() {
    let (_s, r, _e) = joined::<R>();
    assert_eq!(r.stats(), ReceiverStats::default());
}

/// A plain data frame's event counts its header and payload.
fn a_plain_event_counts_its_header_and_payload<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let payload_len = e.send_slot(7);
    let (event, wire_bytes) = next_event(&mut r);
    assert_eq!(wire_bytes, HEADER_LEN + payload_len);
    assert!(matches!(event.payload(), Some(Payload::SlotStatus(_))));
}

/// A ZLE frame's event counts the compressed frame, not the message it decompresses to.
fn a_zle_event_counts_its_compressed_frame<R: TestRuntime>() {
    use excelsior_wire::zle::{compress, max_compressed_len};
    use prost::Message as _;
    let (_s, mut r, mut e) = joined::<R>();
    let message = v1::ServerMessage {
        kind: Some(v1::server_message::Kind::Event(v1::Event {
            payload: Some(v1::event::Payload::Account(v1::Account {
                slot: 1,
                pubkey: A.to_vec(),
                owner: B.to_vec(),
                data: vec![0; 4096],
                ..v1::Account::default()
            })),
        })),
    }
    .encode_to_vec();
    let mut compressed = vec![0; max_compressed_len(message.len())];
    let compressed_len = compress(&message, &mut compressed).expect("compresses");
    let mut frame = excelsior_wire::zle_header(compressed_len).to_vec();
    frame.extend_from_slice(&compressed[..compressed_len]);
    assert!(frame.len() < message.len() / 4, "the zeros were left out");
    e.send_raw(&frame);
    let (event, wire_bytes) = next_event(&mut r);
    assert_eq!(wire_bytes, frame.len());
    match event.payload() {
        Some(Payload::Account(account)) => assert_eq!(account.data(), &[0; 4096][..]),
        other => panic!("expected an account, got {other:?}"),
    }
}

/// A KEYS frame's event counts the frame with its references, not the expanded message.
fn a_keys_event_counts_its_frame_with_references<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    send_key_table(&mut e, 1, &[(5, A)]);
    let frame_len = send_account_by_entry(&mut e, A, 5);
    let (event, wire_bytes) = next_event(&mut r);
    assert_eq!(wire_bytes, frame_len);
    match event.payload() {
        Some(Payload::Account(account)) => assert_eq!(account.pubkey(), A),
        other => panic!("expected an account, got {other:?}"),
    }
}

/// A key table frame between two events counts in neither.
fn a_key_table_frame_counts_in_no_event<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let first_len = e.send_slot(1);
    send_key_table(&mut e, 1, &[(0, A), (1, B)]);
    let second_len = e.send_slot(2);
    for payload_len in [first_len, second_len] {
        assert_eq!(next_event(&mut r).1, HEADER_LEN + payload_len);
    }
    let total = (2 * HEADER_LEN + first_len + second_len) as u64;
    assert_eq!(
        r.stats(),
        ReceiverStats {
            events: 2,
            event_wire_bytes: total,
            filter_updates: 0,
        }
    );
}

/// A `FilterUpdated` counts as a filter update, and adds no event and no wire bytes.
fn a_filter_update_counts_as_one_and_no_event<R: TestRuntime>() {
    let (mut s, mut r, mut e) = joined::<R>();
    let request = s.change_filter().send().expect("a change");
    e.read_update();
    e.send_filter_updated(request.get());
    assert!(matches!(next(&mut r), Message::FilterUpdated(id) if id == request));
    assert_eq!(
        r.stats(),
        ReceiverStats {
            filter_updates: 1,
            ..ReceiverStats::default()
        }
    );
}

/// An event that doesn't parse is not returned, so it counts in nothing.
fn a_malformed_event_counts_in_nothing<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let payload_len = e.send_slot(1);
    // An event whose `slot_status` (field 6) is a varint: the receiver's parse refuses it.
    e.send_data(&[0x0a, 0x02, 0x30, 0x01]);
    next_event(&mut r);
    assert!(matches!(
        end_of(&mut r),
        RecvError::Protocol(ProtocolError::Malformed(_))
    ));
    assert_eq!(
        r.stats(),
        ReceiverStats {
            events: 1,
            event_wire_bytes: (HEADER_LEN + payload_len) as u64,
            filter_updates: 0,
        }
    );
}

/// A batch receive counts every message it returns.
fn a_batch_counts_every_message_it_returns<R: TestRuntime>() {
    let (_s, mut r, mut e) = joined::<R>();
    let payload_lens = [e.send_slot(1), e.send_slot(2), e.send_slot(3)];
    let mut messages = Vec::with_capacity(8);
    while messages.len() < 3 {
        within(r.recv_into_extend(&mut messages, 8)).expect("running");
    }
    let total: usize = payload_lens.iter().map(|len| HEADER_LEN + len).sum();
    assert_eq!(
        r.stats(),
        ReceiverStats {
            events: 3,
            event_wire_bytes: total as u64,
            filter_updates: 0,
        }
    );
}

runtime_tests!(
    events_arrive_in_order,
    recv_into_slice_waits_for_the_next_message,
    try_recv_never_waits,
    recv_into_slice_and_try_recv_share_one_stream,
    a_batch_shorter_than_what_is_ready_takes_its_length,
    a_batch_as_long_as_what_is_ready_takes_it_all,
    a_batch_longer_than_what_is_ready_returns_it_then_the_end,
    an_empty_batch_returns_zero_at_once,
    a_malformed_event_mid_batch_keeps_the_messages_before_it,
    a_batch_waits_for_the_next_frame_and_wakes_on_it,
    recv_into_extend_takes_every_ready_message_up_to_its_limit,
    recv_into_extend_past_what_is_ready_returns_it_then_the_end,
    recv_into_extend_with_a_limit_of_zero_returns_zero_at_once,
    a_malformed_event_mid_recv_into_extend_keeps_the_messages_before_it,
    recv_into_extend_waits_for_the_next_frame_and_wakes_on_it,
    recv_into_extend_appends_to_what_the_container_holds,
    recv_into_extend_fills_a_vec_deque_and_a_type_of_the_callers_own,
    an_event_reads_its_fields,
    a_large_event_arrives_whole,
    a_frame_at_the_limit_is_accepted,
    a_change_sends_its_deltas_and_its_filter_updated_keeps_stream_order,
    a_change_sends_its_rule_changes,
    an_empty_change_is_sent,
    request_ids_increase_and_each_is_answered,
    the_filter_changes_from_another_thread_while_the_receiver_waits,
    a_terminal_frame_ends_the_session_after_the_messages_before_it,
    try_recv_reports_the_end_once_then_closed,
    an_unknown_code_is_kept,
    the_end_of_the_stream_without_a_terminal_frame_is_an_io_error,
    a_connection_cut_mid_frame_is_an_io_error,
    dropping_the_receiver_ends_the_session,
    dropping_the_sender_keeps_the_receiver,
    dropping_both_halves_closes_the_connection,
    a_second_joined_is_a_protocol_error,
    filter_updated_for_no_update_is_a_protocol_error,
    filter_updated_twice_is_a_protocol_error,
    filter_updated_out_of_order_is_a_protocol_error,
    a_malformed_message_is_a_protocol_error,
    an_empty_or_unknown_message_is_ignored,
    a_frame_past_the_limit_is_a_protocol_error,
    a_hello_frame_from_the_server_is_a_protocol_error,
    an_empty_delta_frame_is_a_protocol_error,
    an_unknown_frame_kind_is_a_protocol_error,
    a_malformed_terminal_frame_is_a_protocol_error,
    key_table_frames_name_the_keys_of_later_frames,
    a_key_table_version_gap_is_a_protocol_error,
    a_malformed_key_table_frame_is_a_protocol_error,
    a_table_reference_with_no_table_is_a_protocol_error,
    a_table_reference_to_an_unset_entry_is_a_protocol_error,
    the_receive_future_is_send,
    a_new_receiver_has_counted_nothing,
    a_plain_event_counts_its_header_and_payload,
    a_zle_event_counts_its_compressed_frame,
    a_keys_event_counts_its_frame_with_references,
    a_key_table_frame_counts_in_no_event,
    a_filter_update_counts_as_one_and_no_event,
    a_malformed_event_counts_in_nothing,
    a_batch_counts_every_message_it_returns,
);
