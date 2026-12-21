//! `MioRuntime`'s own behavior: opening its connections through the connector it's given,
//! and pinning its IO thread. Every API test also runs on it, through `runtime_tests!`.

mod support;
use support::subscription_of;

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use excelsior_client::{
    Client, DEFAULT_THREAD_NAME, Kind, MioRuntime, StartError, TcpConnector,
    rt::{
        Target,
        mio::{Connector, MioStream},
    },
};
use support::{FakeServer, RecvOne, next_slot, session, slot_of};

/// The default connector, counting the connections it opens.
#[derive(Clone, Default)]
struct CountingConnector {
    /// Connections opened.
    opened: Arc<AtomicUsize>,
}

impl Connector for CountingConnector {
    type IO = MioStream;

    fn connect(&mut self, target: Target<'_>) -> io::Result<MioStream> {
        self.opened.fetch_add(1, Ordering::Relaxed);
        TcpConnector::new().connect(target)
    }
}

/// A custom connector opens every connection of the client, each to the address given to
/// `connect`.
#[test]
fn a_custom_connector_opens_every_connection() {
    let connector = CountingConnector::default();
    let (first, second) = (FakeServer::bind(), FakeServer::bind());
    let client = Client::builder()
        .start(MioRuntime::new(connector.clone()))
        .expect("start");

    let (_s1, mut r1, mut e1) = session(&first, &client);
    let (_s2, mut r2, mut e2) = session(&second, &client);
    assert_eq!(connector.opened.load(Ordering::Relaxed), 2);
    e1.send_slot(1);
    e2.send_slot(2);
    assert_eq!(next_slot(&mut r1), 1);
    assert_eq!(next_slot(&mut r2), 2);
}

/// An IO thread pinned to a core runs the connections as an unpinned one does.
#[test]
fn a_pinned_io_thread_runs_the_connections() {
    let runtime = MioRuntime::builder(TcpConnector::new()).core(1).build();
    let server = FakeServer::bind();
    let client = Client::builder().start(runtime).expect("start");

    let (_s, mut r, mut e) = session(&server, &client);
    e.send_slot(3);
    assert_eq!(next_slot(&mut r), 3);
}

/// What a [`ThreadProbe`] saw on the thread that opened a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenedOn {
    /// The thread's name.
    name: Option<String>,
    /// Whether a tokio runtime was entered on it.
    in_tokio: bool,
}

/// The default connector, recording the thread each connection is opened on: the
/// runtime's IO thread, since a connector runs there.
#[derive(Clone, Default)]
struct ThreadProbe {
    /// One entry per connection opened.
    opened_on: Arc<std::sync::Mutex<Vec<OpenedOn>>>,
}

impl Connector for ThreadProbe {
    type IO = MioStream;

    fn connect(&mut self, target: Target<'_>) -> io::Result<MioStream> {
        let thread = std::thread::current();
        self.opened_on.lock().unwrap().push(OpenedOn {
            name: thread.name().map(str::to_owned),
            in_tokio: tokio::runtime::Handle::try_current().is_ok(),
        });
        TcpConnector::new().connect(target)
    }
}

/// A client started from a tokio task runs its connections on its own IO thread, not on
/// any of tokio's: the thread is the runtime's, [`DEFAULT_THREAD_NAME`], and no tokio runtime is
/// entered on it, while the session's handles are awaited from a tokio worker.
#[test]
fn the_io_thread_is_its_own_not_tokios() {
    let probe = ThreadProbe::default();
    let server = FakeServer::bind();
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("test-tokio-worker")
        .enable_all()
        .build()
        .expect("a tokio runtime");
    let (task_thread, slot) = std::thread::scope(|scope| {
        // The server's side: the join, then one event.
        scope.spawn(|| {
            let mut end = server.accept();
            end.accept_join();
            end.send_slot(5);
            end
        });
        let (probe, server_addr) = (probe.clone(), server.server_addr());
        tokio.block_on(async move {
            tokio::spawn(async move {
                let client = Client::builder()
                    .start(MioRuntime::new(probe))
                    .expect("start");
                let connection = client.connect(server_addr).await.expect("connect");
                let (_sender, mut receiver) = connection
                    .join(subscription_of([Kind::BlockMeta]))
                    .await
                    .expect("join");
                let message = receiver.recv_one().await.expect("an event");
                (
                    std::thread::current().name().map(str::to_owned),
                    slot_of(message),
                )
            })
            .await
            .expect("the task")
        })
    });
    assert_eq!(slot, 5);
    assert_eq!(
        task_thread.as_deref(),
        Some("test-tokio-worker"),
        "the handles ran on tokio"
    );
    assert_eq!(
        *probe.opened_on.lock().unwrap(),
        [OpenedOn {
            name: Some(DEFAULT_THREAD_NAME.to_owned()),
            in_tokio: false,
        }],
        "the connection was opened on the client's own thread"
    );
}

/// A client started inside a tokio runtime outlives it: its IO thread doesn't stop when
/// the tokio runtime shuts down, and its sessions carry on, awaited without tokio.
#[test]
fn the_client_outlives_the_tokio_runtime_it_started_in() {
    let server = FakeServer::bind();
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a tokio runtime");
    let client = tokio.block_on(async {
        Client::builder()
            .start(MioRuntime::default())
            .expect("start")
    });
    drop(tokio);

    let (_sender, mut receiver, mut server_end) = session(&server, &client);
    server_end.send_slot(7);
    assert_eq!(next_slot(&mut receiver), 7);
}

/// The IO thread is named [`DEFAULT_THREAD_NAME`], `exc1-client-mio-rt`, unless the
/// builder names it: the connector, which runs on it, sees the name.
#[test]
fn the_io_thread_takes_the_name_given() {
    assert_eq!(DEFAULT_THREAD_NAME, "exc1-client-mio-rt");
    for (named, expected) in [
        (None, DEFAULT_THREAD_NAME),
        (Some("indexer-mio"), "indexer-mio"),
    ] {
        let probe = ThreadProbe::default();
        let mut builder = MioRuntime::builder(probe.clone());
        if let Some(name) = named {
            builder = builder.thread_name(name);
        }
        let client = Client::builder().start(builder.build()).expect("start");
        let server = FakeServer::bind();
        let _session = session(&server, &client);
        let opened_on = probe.opened_on.lock().unwrap().clone();
        assert_eq!(opened_on.len(), 1);
        assert_eq!(opened_on[0].name.as_deref(), Some(expected));
    }
}

/// The name the OS keeps is the name's first 15 bytes, Linux's limit, as `ps` and `top`
/// show it, so the default shows as `exc1-client-mio`. A name of this test's own, so no
/// other test's thread can match.
#[test]
fn the_os_shows_the_names_first_15_bytes() {
    let client = Client::builder()
        .start(
            MioRuntime::builder(TcpConnector::new())
                .thread_name("trunc-check-thread")
                .build(),
        )
        .expect("start");
    let server = FakeServer::bind();
    let _session = session(&server, &client);
    let names: Vec<String> = std::fs::read_dir("/proc/self/task")
        .expect("this process's threads")
        .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
        .map(|comm| comm.trim_end().to_owned())
        .collect();
    assert!(
        names.iter().any(|name| name == "trunc-check-thr"),
        "{names:?}"
    );
    assert_eq!(&DEFAULT_THREAD_NAME[..15], "exc1-client-mio");
}

/// A thread name holding a NUL byte fails the client's start, rather than panicking.
#[test]
fn a_thread_name_with_a_nul_byte_fails_the_start() {
    let runtime = MioRuntime::builder(TcpConnector::new())
        .thread_name("bad\0name")
        .build();
    match Client::builder().start(runtime) {
        Err(StartError::Spawn(error)) => assert_eq!(error.kind(), io::ErrorKind::InvalidInput),
        other => panic!("expected the start to fail, got {other:?}"),
    }
}
