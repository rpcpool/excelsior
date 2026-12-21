//! [`PoolAllocator`] through real sessions: parts of events kept past their event, one
//! pool shared by several connections, payloads past every class, and a pool held full
//! by its receiver.

mod support;

use excelsior_client::{
    Message,
    alloc::{ByteSize, PoolAllocator, PoolConfig, SizeClass},
    views::event::{Payload, PayloadOwned},
};
use excelsior_prost::v1;
use support::{FakeServer, TestRuntime, next, session_on};

/// A pool of one class of `buffer_count` buffers of `buffer_size` bytes.
///
/// # Arguments
///
/// * `buffer_size` - Each buffer's bytes.
/// * `buffer_count` - The buffers.
///
/// # Returns
///
/// The pool.
fn pool(buffer_size: usize, buffer_count: usize) -> PoolAllocator {
    PoolAllocator::new(PoolConfig::new([SizeClass::new(
        ByteSize::b(buffer_size as u64),
        buffer_count,
    )]))
    .expect("a pool")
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
fn account(data: &[u8]) -> v1::server_message::Kind {
    v1::server_message::Kind::Event(v1::Event {
        payload: Some(v1::event::Payload::Account(v1::Account {
            slot: 9,
            data: data.to_vec(),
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
    let Message::Event(event) = message else {
        panic!("expected an event, got {message:?}");
    };
    match event.payload() {
        Some(Payload::Account(account)) => account.data().to_vec(),
        other => panic!("expected an account, got {other:?}"),
    }
}

/// An account kept with `payload_owned` outlives its event, the receiver and the pool's
/// handles, reading the same bytes.
fn an_owned_part_outlives_its_event_and_the_pool<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let pool = pool(1024, 4);
    let (sender, mut receiver, mut server_end) = session_on(&server, &client, pool.clone());
    server_end.send(account(b"kept past the event"));

    let Message::Event(event) = next(&mut receiver) else {
        panic!("expected an event");
    };
    let Some(PayloadOwned::Account(kept)) = event.payload_owned() else {
        panic!("expected an account");
    };
    drop(event);
    drop((sender, receiver, pool));
    assert_eq!(kept.data(), b"kept past the event");
}

/// One pool serves two connections at once: each receives its own events into the
/// shared classes, and no payload falls back to the heap while there is room.
fn one_pool_serves_two_connections<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let pool = pool(1024, 8);
    let (_first_sender, mut first, mut first_server) = session_on(&server, &client, pool.clone());
    let (_second_sender, mut second, mut second_server) =
        session_on(&server, &client, pool.clone());
    for round in 0..20u8 {
        first_server.send(account(&[round; 16]));
        second_server.send(account(&[round + 100; 16]));
        assert_eq!(data_of(&next(&mut first)), [round; 16]);
        assert_eq!(data_of(&next(&mut second)), [round + 100; 16]);
    }
    assert_eq!(pool.heap_fallbacks(), 0);
}

/// A payload larger than every class arrives whole, through the heap, counted.
fn a_payload_past_every_class_arrives_through_the_heap<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let pool = pool(256, 4);
    let (_sender, mut receiver, mut server_end) = session_on(&server, &client, pool.clone());
    let large = vec![7u8; 100_000];
    server_end.send(account(&large));
    assert_eq!(data_of(&next(&mut receiver)), large);
    assert_eq!(pool.heap_fallbacks(), 1);
}

/// A receiver holding every buffer doesn't end its session: the next payloads take heap
/// buffers, and once the held events go, the pool's buffers are used again.
fn a_pool_held_full_falls_back_and_recovers<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    // `Joined` takes a buffer too, and frees it once read.
    let pool = pool(1024, 2);
    let (_sender, mut receiver, mut server_end) = session_on(&server, &client, pool.clone());
    let mut held = Vec::new();
    for round in 0..4u8 {
        server_end.send(account(&[round; 8]));
        let message = next(&mut receiver);
        assert_eq!(data_of(&message), [round; 8]);
        held.push(message);
    }
    assert_eq!(pool.heap_fallbacks(), 2, "two in the pool, two on the heap");

    drop(held);
    for round in 4..8u8 {
        server_end.send(account(&[round; 8]));
        assert_eq!(data_of(&next(&mut receiver)), [round; 8]);
    }
    assert_eq!(
        pool.heap_fallbacks(),
        2,
        "the pool's buffers, freed, are used again"
    );
}

runtime_tests!(
    an_owned_part_outlives_its_event_and_the_pool,
    one_pool_serves_two_connections,
    a_payload_past_every_class_arrives_through_the_heap,
    a_pool_held_full_falls_back_and_recovers,
);
