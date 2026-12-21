//! Backpressure, end to end: a receiver that stops reading stops the runtime reading its
//! socket, so the server's writes block; nothing is lost or reordered when it reads again;
//! and a server that stops reading holds up neither the receiver nor the sender's queue.

mod support;

use std::{num::NonZeroUsize, thread, time::Duration};

use excelsior_client::{Client, Message, UpdateError, filter};
use excelsior_prost::v1;
use support::{FakeServer, TestRuntime, WAIT, next, next_slot, script, session};

/// A client whose receivers queue at most `queue` frames.
///
/// # Arguments
///
/// * `queue` - The receive queue's capacity.
///
/// # Returns
///
/// The builder's settings, to start on a runtime.
fn with_queue(queue: usize) -> excelsior_client::ClientBuilder {
    Client::builder().receive_queue(NonZeroUsize::new(queue).expect("non-zero"))
}

/// A receiver that stops reading makes the server's writes block once the kernel's
/// buffers fill; reading again, it gets every event in order, and the server can carry on.
fn a_receiver_that_stops_reading_pushes_back_on_the_server<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start_stalling(with_queue(4)).expect("start");
    let (_sender, mut receiver, mut server_end) = session(&server, &client);

    let started = server_end.send_until_full(0);
    assert!(started > 4, "the socket filled past the receive queue");
    let finishing = script(server_end, |end| {
        end.send_pending();
        for slot in 0..100 {
            end.send_slot(1_000_000 + slot);
        }
    });
    for slot in 0..started {
        assert_eq!(next_slot(&mut receiver), slot);
    }
    for slot in 0..100 {
        assert_eq!(next_slot(&mut receiver), 1_000_000 + slot);
    }
    finishing.join().expect("the server's side");
}

/// A frame too large for the read-ahead, parked behind a full queue, resumes whole: large
/// events held back arrive intact and in order.
fn large_frames_held_back_arrive_whole<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(with_queue(1)).expect("start");
    let (_sender, mut receiver, server_end) = session(&server, &client);
    let sizes = [1 << 20, 3 << 20, 200 << 10, 64 << 10];
    let sending = script(server_end, move |end| {
        for (marker, size) in sizes.into_iter().enumerate() {
            end.send(account(marker as u8, size));
        }
    });
    // Let the queue fill and the runtime park before receiving anything.
    thread::sleep(Duration::from_millis(20));
    for (marker, size) in sizes.into_iter().enumerate() {
        assert_eq!(data_of(&next(&mut receiver)), vec![marker as u8; size]);
    }
    sending.join().expect("the server's side");
}

/// While the receiver is held back, its sender still sends: a change reaches the server,
/// and its `FilterUpdated` arrives after every event sent before it.
fn a_held_back_receiver_doesnt_hold_up_its_sender<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start_stalling(with_queue(2)).expect("start");
    let (mut sender, mut receiver, mut server_end) = session(&server, &client);
    let started = server_end.send_until_full(0);
    let request = sender.change_filter().send().expect("a change");
    let answering = script(server_end, move |end| {
        let update = end.read_update();
        assert_eq!(update.request_id, request.get());
        end.send_pending();
        end.send_filter_updated(update.request_id);
    });
    for slot in 0..started {
        assert_eq!(next_slot(&mut receiver), slot);
    }
    assert!(matches!(next(&mut receiver), Message::FilterUpdated(id) if id == request));
    answering.join().expect("the server's side");
}

/// A server that stops reading holds up the receiver nowhere, which still gets events,
/// and pushes back on the sender: its changes queue only until the runtime holds its
/// bound, then `UpdateError::Full`, rather than growing the client's memory. Once the
/// server reads again, every change accepted reaches it, in order, and the sender queues
/// again.
fn a_server_that_stops_reading_holds_up_nothing<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (mut sender, mut receiver, mut server_end) = session(&server, &client);
    // Changes of 6,000 addresses, about 200 KiB each, until the runtime refuses more
    // for a while: the kernel's buffers and the runtime's bound are full.
    let mut requests = Vec::new();
    let mut refused_since = None;
    while refused_since.is_none_or(|since: std::time::Instant| since.elapsed() < WAIT / 10) {
        let change = requests.len() as u64;
        let keys = (0..6_000u64).map(|n| key(change, n));
        let mut filter_change = sender.change_filter();
        filter_change.account_rule(filter::account().address_is_one_of(keys.collect::<Vec<_>>()));
        match filter_change.send() {
            Ok(request) => {
                requests.push(request);
                refused_since = None;
            }
            Err(UpdateError::Full { .. }) => {
                refused_since.get_or_insert_with(std::time::Instant::now);
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("change {change}: {e}"),
        }
        assert!(
            requests.len() < 1_000,
            "no backpressure: {} changes taken",
            requests.len()
        );
    }
    assert!(
        requests.len() >= 16,
        "the queue's worth at least: {}",
        requests.len()
    );
    for slot in 0..50 {
        server_end.send_slot(slot);
        assert_eq!(
            next_slot(&mut receiver),
            slot,
            "events while the server reads nothing"
        );
    }
    for (change, request) in requests.iter().enumerate() {
        let update = server_end.read_update();
        assert_eq!(update.request_id, request.get());
        let addresses = rule_addresses(update);
        assert_eq!(addresses.len(), 6_000);
        assert_eq!(addresses[0], key(change as u64, 0));
    }
    // Room again.
    let next = sender.change_filter().send().expect("the queue drained");
    assert_eq!(server_end.read_update().request_id, next.get());
}

/// Returns the addresses of the one account rule a change puts.
///
/// # Arguments
///
/// * `update` - The `UpdateFilter` read.
///
/// # Returns
///
/// The addresses its one condition lists.
fn rule_addresses(update: v1::UpdateFilter) -> Vec<Vec<u8>> {
    let changes = update.change.expect("a change").changes;
    let Some(v1::rule_change::Change::PutAccount(rule)) = &changes[0].change else {
        panic!("expected an account rule");
    };
    let Some(v1::account_condition::Condition::AddressIsOneOf(addresses)) =
        &rule.all_of[0].condition
    else {
        panic!("expected an address condition");
    };
    addresses.addresses.clone()
}

/// An address made of a change's number and an index, distinct for each.
///
/// # Arguments
///
/// * `change` - The change.
/// * `index` - The address's place in it.
///
/// # Returns
///
/// The address.
fn key(change: u64, index: u64) -> [u8; 32] {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&change.to_le_bytes());
    key[8..16].copy_from_slice(&index.to_le_bytes());
    key
}

/// An account event whose data is `size` bytes of `marker`.
///
/// # Arguments
///
/// * `marker` - Every byte of the data.
/// * `size` - The data's length.
///
/// # Returns
///
/// The message's kind, to send.
fn account(marker: u8, size: usize) -> v1::server_message::Kind {
    v1::server_message::Kind::Event(v1::Event {
        payload: Some(v1::event::Payload::Account(v1::Account {
            slot: 1,
            data: vec![marker; size],
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            ..v1::Account::default()
        })),
    })
}

/// The data of the account event a message must be.
///
/// # Arguments
///
/// * `message` - The message.
///
/// # Returns
///
/// The account's data.
fn data_of<B: AsRef<[u8]>>(message: &Message<B>) -> Vec<u8> {
    use excelsior_client::views::event::Payload;
    let Message::Event(event) = message else {
        panic!("expected an event, got {message:?}");
    };
    match event.payload() {
        Some(Payload::Account(account)) => account.data().to_vec(),
        other => panic!("expected an account, got {other:?}"),
    }
}

runtime_tests!(
    a_receiver_that_stops_reading_pushes_back_on_the_server,
    large_frames_held_back_arrive_whole,
    a_held_back_receiver_doesnt_hold_up_its_sender,
    a_server_that_stops_reading_holds_up_nothing,
);
