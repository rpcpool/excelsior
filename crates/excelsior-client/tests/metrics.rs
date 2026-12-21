//! The client's metrics over real sessions: what a session's traffic counts, connect
//! failures and session ends by cause, backpressure, and the instruments an
//! OpenTelemetry SDK collects, the pool's included.

mod support;
use support::subscription_of;

use std::{num::NonZeroUsize, time::Instant};

use excelsior_client::{
    Client, ConnectError, ErrorCode, Kind, MioRuntime, RecvError, TcpConnector,
    alloc::{ByteSize, PayloadAllocator as _, PoolAllocator, PoolConfig, SizeClass},
    metrics::ClientStats,
};
use support::{
    FakeServer, TestMeter, TestRuntime, WAIT, connect, end_of, next, next_slot, script, session,
    session_on, within,
};

/// Waits until the client's metrics satisfy `done`.
///
/// # Arguments
///
/// * `client` - The client.
/// * `done` - What to wait for.
///
/// # Returns
///
/// The stats that satisfied it.
///
/// # Panics
///
/// If they don't within [`WAIT`].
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

/// A session's traffic is counted: the connection opened and held, the bytes read and
/// written, and each event.
fn a_sessions_traffic_is_counted<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (mut sender, mut receiver, mut server_end) = session(&server, &client);
    let joined = client.metrics().stats();
    assert_eq!(joined.connections_opened, 1);
    assert_eq!(joined.connection_count, 1);
    assert_eq!(
        joined.connection_limit,
        excelsior_client::DEFAULT_MAX_CONNECTIONS
    );
    assert!(joined.sent_bytes > 0, "the opening and the join");
    assert!(joined.received_bytes > 0, "Joined");
    assert_eq!(joined.events_received, 0, "Joined isn't an event");

    let mut sent = 0;
    for slot in 0..5 {
        sent += (server_end.send_slot(slot) + excelsior_wire::HEADER_LEN) as u64;
    }
    for slot in 0..5 {
        assert_eq!(next_slot(&mut receiver), slot);
    }
    let after = client.metrics().stats();
    assert_eq!(after.events_received, 5);
    assert_eq!(
        after.received_bytes - joined.received_bytes,
        sent,
        "headers included"
    );

    sender.change_filter().send().expect("a change");
    server_end.read_update();
    // Waited for, not read once: the IO thread counts a write once the kernel took it,
    // so the server may read the change first. A probe sleeping the IO thread 20 ms
    // between its write and its count failed a single read every time.
    wait_for(&client, |changed| changed.sent_bytes > after.sent_bytes);
}

/// A connection is no longer held once it closed and its handles are gone.
fn the_connection_count_falls_when_a_connection_goes<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_first_sender, _first, _first_end) = session(&server, &client);
    let (second_sender, second, _second_end) = session(&server, &client);
    assert_eq!(client.metrics().stats().connection_count, 2);
    drop((second_sender, second));
    wait_for(&client, |stats| stats.connection_count == 1);
}

/// Each failed connect counts once, by its cause.
fn failed_connects_are_counted_by_cause<R: TestRuntime>() {
    let client = R::start(Client::builder()).expect("start");
    assert!(within(client.connect("127.0.0.1")).is_err());
    assert!(within(client.connect("excelsior.invalid:7700")).is_err());
    let closed = FakeServer::bind().addr();
    assert!(within(client.connect(closed)).is_err());
    let stats = client.metrics().stats();
    assert_eq!(stats.connections_failed.invalid_address, 1);
    assert_eq!(stats.connections_failed.resolve, 1);
    assert_eq!(stats.connections_failed.io, 1);
    assert_eq!(stats.connections_failed.too_many_connections, 0);
    assert_eq!(stats.connections_opened, 0);
}

/// A connect past the runtime's limit counts as `too_many_connections`.
#[test]
fn a_connect_past_the_limit_is_counted() {
    let server = FakeServer::bind();
    let runtime = MioRuntime::builder(TcpConnector::new())
        .max_connections(NonZeroUsize::MIN)
        .build();
    let client = Client::builder().start(runtime).expect("start");
    let _held = connect(&client, &server);
    assert!(matches!(
        within(client.connect(server.addr())),
        Err(ConnectError::TooManyConnections { max: 1 })
    ));
    let stats = client.metrics().stats();
    assert_eq!(stats.connections_failed.too_many_connections, 1);
    assert_eq!(stats.connection_limit, 1);
}

/// Each session the server or a failure ends counts once, by its cause; one the
/// application closes doesn't count.
fn session_ends_are_counted_by_cause<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");

    let (_s, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_terminal(ErrorCode::Shutdown, "bye");
    assert!(matches!(
        end_of(&mut receiver),
        RecvError::Terminated { .. }
    ));

    let (_s, mut receiver, server_end) = session(&server, &client);
    server_end.reset();
    assert!(matches!(end_of(&mut receiver), RecvError::Io(_)));

    // A malformed envelope, which the runtime finds.
    let (_s, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_data(&[0xff, 0xff, 0xff]);
    assert!(matches!(end_of(&mut receiver), RecvError::Protocol(_)));

    // A malformed event inside a good envelope, which the receiver finds.
    let (_s, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_data(&[0x0a, 0x02, 0xff, 0xff]);
    assert!(matches!(end_of(&mut receiver), RecvError::Protocol(_)));

    // Closed by the application: not counted.
    let (sender, receiver, _server_end) = session(&server, &client);
    drop((sender, receiver));

    let ended = client.metrics().stats().sessions_ended;
    assert_eq!(ended.terminated_with(ErrorCode::Shutdown), 1);
    assert_eq!(ended.terminated(), 1);
    assert_eq!(ended.io, 1);
    assert_eq!(ended.protocol, 2);
    assert_eq!(ended.alloc, 0);
}

/// A join the server refuses counts as a session ended by its terminal code.
fn a_refused_join_is_counted<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let connection = connect(&client, &server);
    let refusing = script(server.accept(), |end| {
        end.read_opening();
        end.read_join();
        end.send_terminal(ErrorCode::ServerFull, "full");
    });
    assert!(within(connection.join(subscription_of([Kind::BlockMeta]))).is_err());
    refusing.join().expect("the server's side");
    let ended = client.metrics().stats().sessions_ended;
    assert_eq!(ended.terminated_with(ErrorCode::ServerFull), 1);
}

/// A receiver that falls behind is counted as parks.
fn backpressure_is_counted_as_parks<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client =
        R::start_stalling(Client::builder().receive_queue(NonZeroUsize::MIN)).expect("start");
    let (_s, mut receiver, mut server_end) = session(&server, &client);
    let started = server_end.send_until_full(0);
    let parked = wait_for(&client, |stats| stats.parks >= 1);
    assert!(parked.parks >= 1);
    let finishing = script(server_end, |end| end.send_pending());
    for slot in 0..started {
        assert_eq!(next_slot(&mut receiver), slot);
    }
    finishing.join().expect("the server's side");
    assert_eq!(client.metrics().stats().events_received, started);
}

/// The metrics outlive the client: once it and its sessions are gone, they still read
/// their last values.
fn the_metrics_outlive_the_client<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let metrics = client.metrics();
    let (sender, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_slot(1);
    next(&mut receiver);
    drop((sender, receiver, client));
    let stats = metrics.stats();
    assert_eq!(stats.events_received, 1);
    assert_eq!(stats.connections_opened, 1);
}

/// The instruments reach an OpenTelemetry SDK with their names, units' values and
/// attributes, the runtime's index on each.
fn the_instruments_reach_the_sdk<R: TestRuntime>() {
    let meter = TestMeter::new();
    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    client.metrics().register(&meter.meter());
    let runtime = format!("runtime_idx={}", client.metrics().stats().runtime_idx);
    let runtime = runtime.as_str();

    let (_s, mut receiver, mut server_end) = session(&server, &client);
    for slot in 0..3 {
        server_end.send_slot(slot);
        next_slot(&mut receiver);
    }
    server_end.send_terminal(ErrorCode::Shutdown, "bye");
    end_of(&mut receiver);
    assert!(within(client.connect("127.0.0.1")).is_err());

    let value = |name: &str, labels: &[&str]| meter.value(name, labels);
    assert_eq!(value("exc1.client.connections.opened", &[runtime]), Some(1));
    assert_eq!(value("exc1.client.events.received", &[runtime]), Some(3));
    assert_eq!(value("exc1.client.connection.limit", &[runtime]), Some(8));
    assert_eq!(value("exc1.client.parks", &[runtime]), Some(0));
    assert!(value("exc1.client.received", &[runtime]).is_some_and(|bytes| bytes > 0));
    assert!(value("exc1.client.sent", &[runtime]).is_some_and(|bytes| bytes > 0));
    assert!(value("exc1.client.connection.count", &[runtime]).is_some());
    assert_eq!(
        value(
            "exc1.client.connections.failed",
            &[runtime, "error.type=invalid_address"]
        ),
        Some(1)
    );
    assert_eq!(
        value(
            "exc1.client.connections.failed",
            &[runtime, "error.type=too_many_connections"]
        ),
        Some(0)
    );
    assert_eq!(
        value(
            "exc1.client.sessions.ended",
            &[
                runtime,
                "error.type=terminated",
                "exc1.client.terminal.code=shutdown"
            ]
        ),
        Some(1)
    );
    assert_eq!(
        value("exc1.client.sessions.ended", &[runtime, "error.type=io"]),
        Some(0)
    );
    // Every point carries the runtime's index.
    for point in meter.collect() {
        assert!(
            point.labels.iter().any(|label| label == runtime),
            "{point:?}"
        );
    }
}

/// The pool's instruments reach the SDK: its buffers in use and its limit per class, and
/// its fallbacks, each with the pool's name.
fn the_pools_instruments_reach_the_sdk<R: TestRuntime>() {
    let meter = TestMeter::new();
    let pool = PoolAllocator::new(
        PoolConfig::new([
            SizeClass::new(ByteSize::b(1024), 4),
            SizeClass::new(ByteSize::b(4096), 2),
        ])
        .with_name("accounts"),
    )
    .expect("a pool");
    pool.register_metrics(&meter.meter());
    let labels = |size: usize| {
        [
            "exc1.client.allocator.name=accounts".to_owned(),
            format!("exc1.client.pool.buffer.size={size}"),
        ]
    };
    let value = |name: &str, labels: &[String]| {
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        meter.value(name, &labels)
    };

    let server = FakeServer::bind();
    let client = R::start(Client::builder()).expect("start");
    let (_s, mut receiver, mut server_end) = session_on(&server, &client, pool.clone());
    server_end.send_slot(1);
    let held = next(&mut receiver);
    assert_eq!(
        value("exc1.client.pool.buffer.usage", &labels(1024)),
        Some(1)
    );
    assert_eq!(
        value("exc1.client.pool.buffer.usage", &labels(4096)),
        Some(0)
    );
    assert_eq!(
        value("exc1.client.pool.buffer.limit", &labels(1024)),
        Some(4)
    );
    assert_eq!(
        value("exc1.client.pool.buffer.limit", &labels(4096)),
        Some(2)
    );
    drop(held);
    assert_eq!(
        value("exc1.client.pool.buffer.usage", &labels(1024)),
        Some(0)
    );

    server_end.send(support::account_of_size(10_000));
    next(&mut receiver);
    let pool_label = ["exc1.client.allocator.name=accounts".to_owned()];
    assert_eq!(
        value("exc1.client.pool.heap_fallbacks", &pool_label),
        Some(1)
    );
}

/// Two pools on one meter report apart, each under its own name: one's use never shows
/// in the other's series.
#[test]
fn pools_on_one_meter_report_under_their_names() {
    let meter = TestMeter::new();
    let named = |name: &str| {
        PoolAllocator::new(PoolConfig::new([SizeClass::new(ByteSize::b(1024), 4)]).with_name(name))
            .expect("a pool")
    };
    let (mut accounts, transactions) = (named("accounts"), named("transactions"));
    accounts.register_metrics(&meter.meter());
    transactions.register_metrics(&meter.meter());
    let held = accounts.alloc(100).expect("a buffer");
    let usage = |name: &str| {
        let label = format!("exc1.client.allocator.name={name}");
        meter.value(
            "exc1.client.pool.buffer.usage",
            &[label.as_str(), "exc1.client.pool.buffer.size=1024"],
        )
    };
    assert_eq!(usage("accounts"), Some(1));
    assert_eq!(usage("transactions"), Some(0));
    drop(held);
    assert_eq!(usage("accounts"), Some(0));
}

runtime_tests!(
    a_sessions_traffic_is_counted,
    the_connection_count_falls_when_a_connection_goes,
    failed_connects_are_counted_by_cause,
    session_ends_are_counted_by_cause,
    a_refused_join_is_counted,
    backpressure_is_counted_as_parks,
    the_metrics_outlive_the_client,
    the_instruments_reach_the_sdk,
    the_pools_instruments_reach_the_sdk,
);
