//! The client's metrics, as OpenTelemetry instruments: [`ClientMetrics`].
//!
//! The client is the library side of OpenTelemetry: it depends on the API alone
//! (`opentelemetry`), and registers its instruments with whatever [`Meter`] the
//! application gives it ([`ClientMetrics::register`]). Which SDK collects them, and how
//! they are exported, is the application's choice.
//!
//! - **Nothing on the data path calls OpenTelemetry.** Recording through an SDK takes a
//!   lock and may allocate. The runtime only adds to its own counters: the IO thread's
//!   with a relaxed load and store, as their one writer; the few counted on other
//!   threads, on cold paths (a connect, a session's end), with one `fetch_add`.
//! - **Every instrument is observable.** Its callback reads the counters when the
//!   application's SDK collects, on the SDK's thread. A level that the runtime's state
//!   already holds, such as the connections open, is computed then, from that state,
//!   and costs the runtime nothing.
//! - **Names follow OpenTelemetry's conventions:** `exc1.client.` then the metric, no
//!   unit in the name, plural only for counts of discrete things. Every instrument
//!   carries [`RUNTIME_IDX`], the runtime's index in the process, since a process may run
//!   several clients.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use excelsior_wire::ErrorCode;

use crate::alloc::delta::DeltaPoolCounters;
use opentelemetry::{KeyValue, metrics::Meter};

use crate::{error::ConnectError, rt::mio::io_thread::Driver, session::End};

/// The attribute naming the runtime an instrument is about: its index among the
/// process's runtimes, in the order they started.
pub const RUNTIME_IDX: &str = "runtime_idx";

/// The standard attribute classifying a failure.
const ERROR_TYPE: &str = "error.type";

/// The attribute naming why an account entry's or a delta entry's block went on the heap.
const DELTA_FALLBACK_REASON: &str = "exc1.client.delta.fallback.reason";

/// The attribute naming how an account entry frame carried its payload: `patch` or
/// `full`.
const ENTRY_FORM: &str = "exc1.client.entries.form";

/// The attribute naming how an account delta frame carried the account's data: `patch`
/// or `full`.
const DELTA_FORM: &str = "exc1.client.deltas.form";

/// The attribute naming where entries' blocks are: the pool or the heap.
const DELTA_MEMORY_LOCATION: &str = "exc1.client.delta.memory.location";

/// The attribute naming the terminal frame's code that ended a session.
const TERMINAL_CODE: &str = "exc1.client.terminal.code";

/// A count with one writer, the IO thread: a relaxed load and store, the cost of a plain
/// field, read by whoever collects.
#[derive(Debug, Default)]
pub(crate) struct OwnedCounter(AtomicU64);

impl OwnedCounter {
    /// Adds to the count; only its one writer may.
    ///
    /// # Arguments
    ///
    /// * `n` - What to add.
    pub(crate) fn add(&self, n: u64) {
        // Relaxed, and no read-modify-write: one writer, and readers need only a recent
        // value, ordered with nothing else.
        self.0.store(
            self.0.load(Ordering::Relaxed).wrapping_add(n),
            Ordering::Relaxed,
        );
    }

    /// Returns the count.
    ///
    /// # Returns
    ///
    /// A recent value.
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A level with one writer, the IO thread: a relaxed store, read by whoever collects.
#[derive(Debug, Default)]
pub(crate) struct OwnedGauge(GaugeAtomic);

impl OwnedGauge {
    /// Sets the level; only its one writer may.
    ///
    /// # Arguments
    ///
    /// * `value` - The level.
    pub(crate) fn set(&self, value: u64) {
        // Relaxed: one writer, and readers need only a recent value, ordered with
        // nothing else; a reader's loads never go back in the writer's order.
        self.0.store(value, GaugeOrdering::Relaxed);
    }

    /// Returns the level.
    ///
    /// # Returns
    ///
    /// A recent value.
    pub(crate) fn get(&self) -> u64 {
        self.0.load(GaugeOrdering::Relaxed)
    }
}

/// [`OwnedGauge`]'s atomic: loom's under `--cfg client_loom`, so its model checks the
/// real type.
#[cfg(client_loom)]
use loom::sync::atomic::{AtomicU64 as GaugeAtomic, Ordering as GaugeOrdering};
/// [`OwnedGauge`]'s atomic.
#[cfg(not(client_loom))]
use std::sync::atomic::{AtomicU64 as GaugeAtomic, Ordering as GaugeOrdering};

/// A count any thread adds to, on a cold path: one `fetch_add`.
#[derive(Debug, Default)]
pub(crate) struct SharedCounter(AtomicU64);

impl SharedCounter {
    /// Adds one.
    pub(crate) fn increment(&self) {
        // Relaxed: a count, ordered with nothing else.
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the count.
    ///
    /// # Returns
    ///
    /// A recent value.
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Every terminal code a session can end with, in [`terminal_code_index`]'s order, and
/// its name as [`TERMINAL_CODE`]'s value. A code this version doesn't know is `_OTHER`,
/// as OpenTelemetry names a value outside a known set.
const TERMINAL_CODES: [(Option<ErrorCode>, &str); 17] = [
    (Some(ErrorCode::UnsupportedVersion), "unsupported_version"),
    (Some(ErrorCode::Unauthenticated), "unauthenticated"),
    (Some(ErrorCode::NoKinds), "no_kinds"),
    (Some(ErrorCode::InvalidFilter), "invalid_filter"),
    (Some(ErrorCode::TooManyKeys), "too_many_keys"),
    (Some(ErrorCode::ServerFull), "server_full"),
    (Some(ErrorCode::JoinTimeout), "join_timeout"),
    (Some(ErrorCode::SlowConsumer), "slow_consumer"),
    (Some(ErrorCode::ProtocolError), "protocol_error"),
    (Some(ErrorCode::Shutdown), "shutdown"),
    (Some(ErrorCode::TooManyUpdates), "too_many_updates"),
    (Some(ErrorCode::AuthUnavailable), "auth_unavailable"),
    (Some(ErrorCode::TooManyRules), "too_many_rules"),
    (Some(ErrorCode::TooManyConditions), "too_many_conditions"),
    (
        Some(ErrorCode::TooManyDiscriminators),
        "too_many_discriminators",
    ),
    (Some(ErrorCode::TooManyOffsets), "too_many_offsets"),
    (None, "_OTHER"),
];

/// Returns a terminal code's place in [`TERMINAL_CODES`].
///
/// # Arguments
///
/// * `code` - The code.
///
/// # Returns
///
/// Its index.
fn terminal_code_index(code: ErrorCode) -> usize {
    TERMINAL_CODES
        .iter()
        .position(|(known, _)| *known == Some(code))
        .unwrap_or(TERMINAL_CODES.len() - 1)
}

/// What a runtime counts, shared by its IO thread, its handles, and the instruments.
///
/// On a cache-line pair of its own: the IO thread writes it on every read, and nothing
/// else the handles touch should share its lines.
#[derive(Debug, Default)]
#[repr(align(128))]
pub(crate) struct RuntimeCounters {
    /// Bytes read from the runtime's streams: over TLS, plaintext, out of the session.
    pub(crate) received: OwnedCounter,
    /// Bytes written to them: over TLS, plaintext handed to the session, which seals and
    /// sends it as the socket takes it.
    pub(crate) sent: OwnedCounter,
    /// Events handed to receivers.
    pub(crate) events_received: OwnedCounter,
    /// Times a full receive queue stopped a socket's reading.
    pub(crate) parks: OwnedCounter,
    /// Key table frames applied to sessions' tables.
    pub(crate) key_table_frames: OwnedCounter,
    /// Account entry frames rebuilt, as patches.
    pub(crate) entry_patches: OwnedCounter,
    /// Account entry frames rebuilt, as full copies.
    pub(crate) entry_full_copies: OwnedCounter,
    /// Account delta frames expanded, as patches.
    pub(crate) delta_patches: OwnedCounter,
    /// Account delta frames expanded, as full copies.
    pub(crate) delta_full_copies: OwnedCounter,
    /// Delta release frames applied.
    pub(crate) delta_releases: OwnedCounter,
    /// Connects that succeeded.
    connections_opened: SharedCounter,
    /// Connects that failed, by [`ConnectFailure`].
    connections_failed: [SharedCounter; 4],
    /// Sessions ended by a terminal frame, by its code, in [`TERMINAL_CODES`]' order.
    sessions_terminated: [SharedCounter; TERMINAL_CODES.len()],
    /// Sessions ended by an IO error.
    sessions_io: SharedCounter,
    /// Sessions ended by the server breaking the protocol.
    sessions_protocol: SharedCounter,
    /// Sessions ended by an allocator with no room.
    sessions_alloc: SharedCounter,
    /// The IO thread's delta pool: its heap fallbacks and its bytes.
    pub(crate) delta: Arc<DeltaPoolCounters>,
}

/// Why a connect failed, as [`RuntimeCounters`] counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectFailure {
    /// The address named nothing.
    InvalidAddress,
    /// The name didn't resolve.
    Resolve,
    /// The runtime held its limit of connections.
    TooManyConnections,
    /// No address connected.
    Io,
}

impl ConnectFailure {
    /// Every failure, in [`RuntimeCounters::connections_failed`]' order, with its
    /// `error.type`.
    const ALL: [(Self, &'static str); 4] = [
        (Self::InvalidAddress, "invalid_address"),
        (Self::Resolve, "resolve"),
        (Self::TooManyConnections, "too_many_connections"),
        (Self::Io, "io"),
    ];

    /// Classifies a connect's error.
    ///
    /// # Arguments
    ///
    /// * `error` - The error.
    ///
    /// # Returns
    ///
    /// Its failure.
    fn of(error: &ConnectError) -> Self {
        match error {
            ConnectError::InvalidAddress(_) => Self::InvalidAddress,
            ConnectError::Resolve(_) => Self::Resolve,
            ConnectError::TooManyConnections { .. } => Self::TooManyConnections,
            ConnectError::Io(_) => Self::Io,
        }
    }
}

impl RuntimeCounters {
    /// Counts a connect's outcome: the connection opened, or why it didn't.
    ///
    /// # Arguments
    ///
    /// * `outcome` - The connect's result.
    pub(crate) fn count_connect<T>(&self, outcome: &Result<T, ConnectError>) {
        match outcome {
            Ok(_) => self.connections_opened.increment(),
            Err(error) => self.connections_failed[ConnectFailure::of(error) as usize].increment(),
        }
    }

    /// Counts a session's end, by its cause.
    ///
    /// # Arguments
    ///
    /// * `end` - Why the session ended.
    pub(crate) fn count_session_end(&self, end: &End) {
        match end {
            End::Terminated { code, .. } => {
                self.sessions_terminated[terminal_code_index(*code)].increment();
            }
            End::Io(_) => self.sessions_io.increment(),
            End::Protocol(_) => self.sessions_protocol.increment(),
            End::Alloc(_) => self.sessions_alloc.increment(),
        }
    }
}

/// A client's metrics: what its runtime counts, registered as OpenTelemetry instruments
/// with [`ClientMetrics::register`], or read at once with [`ClientMetrics::stats`].
///
/// Cheap to clone, and independent of the client's life: once the client and its
/// sessions are gone, the instruments keep reporting their last values.
///
/// | Instrument | Kind, unit | Attributes | What |
/// |---|---|---|---|
/// | `exc1.client.connections.opened` | counter, `{connection}` | | connects that succeeded |
/// | `exc1.client.connections.failed` | counter, `{connection}` | `error.type`: `invalid_address`, `resolve`, `too_many_connections`, `io` | connects that failed |
/// | `exc1.client.connection.count` | gauge, `{connection}` | | connections the runtime holds now |
/// | `exc1.client.connection.limit` | gauge, `{connection}` | | the most it holds at once |
/// | `exc1.client.sessions.ended` | counter, `{session}` | `error.type`: `terminated`, `io`, `protocol`, `alloc`; `exc1.client.terminal.code` for `terminated` | sessions the server or a failure ended, joins refused included |
/// | `exc1.client.received` | counter, `By` | | bytes read from the sockets |
/// | `exc1.client.sent` | counter, `By` | | bytes written to them |
/// | `exc1.client.events.received` | counter, `{event}` | | events handed to receivers |
/// | `exc1.client.parks` | counter, `{park}` | | times a full receive queue stopped a socket's reading: the receiver fell behind |
///
/// Every instrument also carries [`RUNTIME_IDX`]. A session the application closes
/// itself, by dropping its receiver, isn't counted as ended.
///
/// # Examples
///
/// ```ignore
/// let client = Client::builder().start(MioRuntime::default())?;
/// client.metrics().register(&meter_provider.meter("my-indexer"));
/// // Or without OpenTelemetry:
/// let stats = client.metrics().stats();
/// log::info!("{} events, {} parks", stats.events_received, stats.parks);
/// ```
#[derive(Clone)]
pub struct ClientMetrics {
    /// The runtime's shared state: its counters and its connection slots.
    driver: Arc<Driver>,
}

/// What a client's runtime has counted, read at once: [`ClientMetrics::stats`].
///
/// # Examples
///
/// ```ignore
/// let stats = client.metrics().stats();
/// assert!(stats.connection_count <= stats.connection_limit);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientStats {
    /// The runtime's index in the process, as [`RUNTIME_IDX`] reports it.
    pub runtime_idx: usize,
    /// Connects that succeeded.
    pub connections_opened: u64,
    /// Connects that failed, by why.
    pub connections_failed: ConnectFailures,
    /// Connections the runtime holds now: open, or closed with a handle still on them.
    pub connection_count: usize,
    /// The most it holds at once.
    pub connection_limit: usize,
    /// Sessions the server or a failure ended, by why.
    pub sessions_ended: SessionEnds,
    /// Bytes read from the runtime's streams: over TLS, plaintext, out of the session.
    pub received_bytes: u64,
    /// Bytes written to them: over TLS, plaintext handed to the session, which seals and
    /// sends it as the socket takes it.
    pub sent_bytes: u64,
    /// Events handed to receivers.
    pub events_received: u64,
    /// Times a full receive queue stopped a socket's reading.
    pub parks: u64,
    /// Key table frames applied to sessions' key tables.
    pub key_table_frames: u64,
    /// Account entry frames rebuilt from a patch of the session's entry.
    pub entry_patches: u64,
    /// Account entry frames rebuilt from a full copy.
    pub entry_full_copies: u64,
    /// Account delta frames expanded from a patch of the session's delta entry.
    pub delta_patches: u64,
    /// Account delta frames expanded from a full copy.
    pub delta_full_copies: u64,
    /// Delta release frames applied: delta entries the server told the session to free.
    pub delta_releases: u64,
    /// The IO thread's delta pool.
    pub delta: DeltaPoolStats,
}

/// The IO thread's delta pool, where its sessions keep their account and delta entries:
/// [`ClientStats::delta`].
///
/// # Examples
///
/// ```ignore
/// let delta = client.metrics().stats().delta;
/// if delta.heap_fallbacks_no_room > 0 { /* raise the runtime's delta_pool_size */ }
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeltaPoolStats {
    /// Entry blocks that went on the heap: the pool had less free than they need.
    pub heap_fallbacks_no_room: u64,
    /// Entry blocks that went on the heap: enough was free, in gaps too small.
    pub heap_fallbacks_fragmented: u64,
    /// Bytes of entry blocks in the pool.
    pub pool_bytes: u64,
    /// Bytes of entry blocks on the heap.
    pub heap_bytes: u64,
    /// The pool's size.
    pub limit: u64,
}

/// Connects that failed, by why: [`ClientStats::connections_failed`].
///
/// # Examples
///
/// ```ignore
/// let failed = client.metrics().stats().connections_failed;
/// if failed.too_many_connections > 0 { /* raise the runtime's max_connections */ }
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectFailures {
    /// The address named nothing.
    pub invalid_address: u64,
    /// The name didn't resolve.
    pub resolve: u64,
    /// The runtime held its limit of connections.
    pub too_many_connections: u64,
    /// No address connected.
    pub io: u64,
}

/// Sessions the server or a failure ended, by why: [`ClientStats::sessions_ended`].
///
/// # Examples
///
/// ```ignore
/// let ended = client.metrics().stats().sessions_ended;
/// let slow = ended.terminated_with(ErrorCode::SlowConsumer);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnds {
    /// Ended by a terminal frame, per code, in [`TERMINAL_CODES`]' order.
    terminated: [u64; TERMINAL_CODES.len()],
    /// Ended by an IO error.
    pub io: u64,
    /// Ended by the server breaking the protocol.
    pub protocol: u64,
    /// Ended by an allocator with no room.
    pub alloc: u64,
}

impl SessionEnds {
    /// Returns the sessions a terminal frame of `code` ended.
    ///
    /// # Arguments
    ///
    /// * `code` - The terminal frame's code; every code this version doesn't know counts
    ///   as one.
    ///
    /// # Returns
    ///
    /// The count.
    pub fn terminated_with(&self, code: ErrorCode) -> u64 {
        self.terminated[terminal_code_index(code)]
    }

    /// Returns the sessions a terminal frame ended, whatever its code.
    ///
    /// # Returns
    ///
    /// The count.
    pub fn terminated(&self) -> u64 {
        self.terminated.iter().sum()
    }
}

impl ClientMetrics {
    /// Wraps a runtime's shared state.
    ///
    /// # Arguments
    ///
    /// * `driver` - The runtime's shared state.
    ///
    /// # Returns
    ///
    /// The [`ClientMetrics`].
    pub(crate) fn new(driver: Arc<Driver>) -> Self {
        Self { driver }
    }

    /// Reads every count at once, without OpenTelemetry.
    ///
    /// # Returns
    ///
    /// The [`ClientStats`]: each value recent, not all from one instant.
    pub fn stats(&self) -> ClientStats {
        let counters = self.driver.counters();
        ClientStats {
            runtime_idx: self.driver.runtime_idx(),
            connections_opened: counters.connections_opened.get(),
            connections_failed: ConnectFailures {
                invalid_address: counters.connections_failed[0].get(),
                resolve: counters.connections_failed[1].get(),
                too_many_connections: counters.connections_failed[2].get(),
                io: counters.connections_failed[3].get(),
            },
            connection_count: self.driver.connection_count(),
            connection_limit: self.driver.max_connections(),
            sessions_ended: SessionEnds {
                terminated: std::array::from_fn(|index| counters.sessions_terminated[index].get()),
                io: counters.sessions_io.get(),
                protocol: counters.sessions_protocol.get(),
                alloc: counters.sessions_alloc.get(),
            },
            received_bytes: counters.received.get(),
            sent_bytes: counters.sent.get(),
            events_received: counters.events_received.get(),
            parks: counters.parks.get(),
            key_table_frames: counters.key_table_frames.get(),
            entry_patches: counters.entry_patches.get(),
            entry_full_copies: counters.entry_full_copies.get(),
            delta_patches: counters.delta_patches.get(),
            delta_full_copies: counters.delta_full_copies.get(),
            delta_releases: counters.delta_releases.get(),
            delta: DeltaPoolStats {
                heap_fallbacks_no_room: counters.delta.heap_no_room.get(),
                heap_fallbacks_fragmented: counters.delta.heap_fragmented.get(),
                pool_bytes: counters.delta.pool_bytes.get(),
                heap_bytes: counters.delta.heap_bytes.get(),
                limit: counters.delta.limit.get(),
            },
        }
    }

    /// Registers the client's instruments with `meter`: each observes the runtime's
    /// counts whenever the meter's SDK collects.
    ///
    /// Register once per meter: registering twice reports every value twice.
    ///
    /// # Arguments
    ///
    /// * `meter` - The application's meter.
    pub fn register(&self, meter: &Meter) {
        let runtime = KeyValue::new(RUNTIME_IDX, self.driver.runtime_idx() as i64);
        let counter = |name: &'static str,
                       unit: &'static str,
                       description: &'static str,
                       read: fn(&Driver) -> u64| {
            let (driver, labels) = (Arc::clone(&self.driver), [runtime.clone()]);
            meter
                .u64_observable_counter(name)
                .with_unit(unit)
                .with_description(description)
                .with_callback(move |observer| observer.observe(read(&driver), &labels))
                .build();
        };
        counter(
            "exc1.client.connections.opened",
            "{connection}",
            "Connects that succeeded",
            |driver| driver.counters().connections_opened.get(),
        );
        counter(
            "exc1.client.received",
            "By",
            "Bytes read from the runtime's streams (over TLS, plaintext)",
            |driver| driver.counters().received.get(),
        );
        counter(
            "exc1.client.sent",
            "By",
            "Bytes written to the runtime's streams (over TLS, plaintext)",
            |driver| driver.counters().sent.get(),
        );
        counter(
            "exc1.client.events.received",
            "{event}",
            "Events handed to receivers",
            |driver| driver.counters().events_received.get(),
        );
        counter(
            "exc1.client.parks",
            "{park}",
            "Times a full receive queue stopped a socket's reading",
            |driver| driver.counters().parks.get(),
        );

        let gauge = |name: &'static str, description: &'static str, read: fn(&Driver) -> u64| {
            let (driver, labels) = (Arc::clone(&self.driver), [runtime.clone()]);
            meter
                .u64_observable_gauge(name)
                .with_unit("{connection}")
                .with_description(description)
                .with_callback(move |observer| observer.observe(read(&driver), &labels))
                .build();
        };
        gauge(
            "exc1.client.connection.count",
            "Connections the runtime holds now",
            |driver| driver.connection_count() as u64,
        );
        gauge(
            "exc1.client.connection.limit",
            "The most connections the runtime holds at once",
            |driver| driver.max_connections() as u64,
        );

        let failed: Vec<[KeyValue; 2]> = ConnectFailure::ALL
            .iter()
            .map(|(_, error_type)| [runtime.clone(), KeyValue::new(ERROR_TYPE, *error_type)])
            .collect();
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_counter("exc1.client.connections.failed")
            .with_unit("{connection}")
            .with_description("Connects that failed")
            .with_callback(move |observer| {
                for (failure, labels) in driver.counters().connections_failed.iter().zip(&failed) {
                    observer.observe(failure.get(), labels);
                }
            })
            .build();

        let (driver, labels) = (Arc::clone(&self.driver), [runtime.clone()]);
        meter
            .u64_observable_counter("exc1.client.key_table.frames")
            .with_unit("{frame}")
            .with_description("Key table frames applied to sessions' key tables")
            .with_callback(move |observer| {
                observer.observe(driver.counters().key_table_frames.get(), &labels)
            })
            .build();

        let forms =
            ["patch", "full"].map(|form| [runtime.clone(), KeyValue::new(ENTRY_FORM, form)]);
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_counter("exc1.client.entries.frames")
            .with_unit("{frame}")
            .with_description("Account entry frames rebuilt into events, by form")
            .with_callback(move |observer| {
                let counters = driver.counters();
                observer.observe(counters.entry_patches.get(), &forms[0]);
                observer.observe(counters.entry_full_copies.get(), &forms[1]);
            })
            .build();

        let forms =
            ["patch", "full"].map(|form| [runtime.clone(), KeyValue::new(DELTA_FORM, form)]);
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_counter("exc1.client.deltas.frames")
            .with_unit("{frame}")
            .with_description("Account delta frames expanded into events, by form")
            .with_callback(move |observer| {
                let counters = driver.counters();
                observer.observe(counters.delta_patches.get(), &forms[0]);
                observer.observe(counters.delta_full_copies.get(), &forms[1]);
            })
            .build();

        let labels = [runtime.clone()];
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_counter("exc1.client.deltas.releases")
            .with_unit("{frame}")
            .with_description("Delta release frames applied to sessions' delta entries")
            .with_callback(move |observer| {
                observer.observe(driver.counters().delta_releases.get(), &labels)
            })
            .build();

        let fallbacks = ["no_room", "fragmented"].map(|reason| {
            [
                runtime.clone(),
                KeyValue::new(DELTA_FALLBACK_REASON, reason),
            ]
        });
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_counter("exc1.client.delta.heap_fallbacks")
            .with_unit("{block}")
            .with_description(
                "Account entry blocks that went on the heap: the delta pool had no gap for \
                 them",
            )
            .with_callback(move |observer| {
                let delta = &driver.counters().delta;
                let [no_room, fragmented] = &fallbacks;
                observer.observe(delta.heap_no_room.get(), no_room);
                observer.observe(delta.heap_fragmented.get(), fragmented);
            })
            .build();
        let locations = ["pool", "heap"].map(|location| {
            [
                runtime.clone(),
                KeyValue::new(DELTA_MEMORY_LOCATION, location),
            ]
        });
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_gauge("exc1.client.delta.memory.usage")
            .with_unit("By")
            .with_description(
                "Bytes of account and delta entry blocks, in the delta pool and on the heap",
            )
            .with_callback(move |observer| {
                let delta = &driver.counters().delta;
                let [pool, heap] = &locations;
                observer.observe(delta.pool_bytes.get(), pool);
                observer.observe(delta.heap_bytes.get(), heap);
            })
            .build();
        let (driver, labels) = (Arc::clone(&self.driver), [runtime.clone()]);
        meter
            .u64_observable_gauge("exc1.client.delta.memory.limit")
            .with_unit("By")
            .with_description("The delta pool's size")
            .with_callback(move |observer| {
                observer.observe(driver.counters().delta.limit.get(), &labels)
            })
            .build();

        let terminated: Vec<[KeyValue; 3]> = TERMINAL_CODES
            .iter()
            .map(|(_, code)| {
                [
                    runtime.clone(),
                    KeyValue::new(ERROR_TYPE, "terminated"),
                    KeyValue::new(TERMINAL_CODE, *code),
                ]
            })
            .collect();
        let others = ["io", "protocol", "alloc"]
            .map(|error_type| [runtime.clone(), KeyValue::new(ERROR_TYPE, error_type)]);
        let driver = Arc::clone(&self.driver);
        meter
            .u64_observable_counter("exc1.client.sessions.ended")
            .with_unit("{session}")
            .with_description("Sessions the server or a failure ended, joins refused included")
            .with_callback(move |observer| {
                let counters = driver.counters();
                for (count, labels) in counters.sessions_terminated.iter().zip(&terminated) {
                    observer.observe(count.get(), labels);
                }
                let [io, protocol, alloc] = &others;
                observer.observe(counters.sessions_io.get(), io);
                observer.observe(counters.sessions_protocol.get(), protocol);
                observer.observe(counters.sessions_alloc.get(), alloc);
            })
            .build();
    }
}

impl std::fmt::Debug for ClientMetrics {
    /// Prints the counts.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ClientMetrics").field(&self.stats()).finish()
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests {
    use loom::{sync::Arc, thread};

    use super::OwnedGauge;

    /// A reader of a gauge its writer sets twice sees a level the writer set, and never
    /// an older one after a newer.
    #[test]
    fn a_gauge_reads_back_in_the_writers_order() {
        loom::model(|| {
            let gauge = Arc::new(OwnedGauge::default());
            let writer = {
                let gauge = Arc::clone(&gauge);
                thread::spawn(move || {
                    gauge.set(1);
                    gauge.set(2);
                })
            };
            let first = gauge.get();
            let second = gauge.get();
            assert!(first <= 2 && second <= 2);
            assert!(second >= first, "{first} then {second}");
            writer.join().unwrap();
            assert_eq!(gauge.get(), 2);
        });
    }
}
