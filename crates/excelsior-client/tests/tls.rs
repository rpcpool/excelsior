//! `TlsConnector` against a TLS server: the handshake before the connect is answered,
//! the server name sent and checked, a session's frames both ways, and how each side's
//! end of the stream reads.

mod support;
use support::subscription_of;

use std::{
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};

use excelsior_client::{
    Client, ConnectError, ErrorCode, Kind, MioRuntime, RecvError, TlsConnector,
};
use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use support::{FakeServer, RecvOne, ServerEnd, next_slot, within};

/// A certificate authority, and a server certificate it signed.
struct Pki {
    /// The authority's certificate, PEM, in a file a client trusts.
    ca_file: PathBuf,
    /// The server's TLS configuration.
    server: Arc<ServerConfig>,
}

impl Pki {
    /// Makes an authority, and a server certificate for `names`.
    ///
    /// # Arguments
    ///
    /// * `names` - The server certificate's names: DNS names or IP addresses.
    ///
    /// # Returns
    ///
    /// The authority's file and the server's configuration.
    fn new(names: &[&str]) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca: Certificate = ca_params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let cert = CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        let server = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
        Self {
            ca_file: temp_file(&ca.pem()),
            server: Arc::new(server),
        }
    }

    /// Starts a client trusting this authority alone.
    ///
    /// # Returns
    ///
    /// The client.
    fn client(&self) -> Client {
        let connector = TlsConnector::builder()
            .ca_file(&self.ca_file)
            .build()
            .unwrap();
        Client::builder().start(MioRuntime::new(connector)).unwrap()
    }

    /// Starts a client trusting this authority alone, checking every certificate against
    /// `server_name` whatever address it dials.
    ///
    /// # Arguments
    ///
    /// * `server_name` - The name to check, and send as SNI.
    ///
    /// # Returns
    ///
    /// The client.
    fn client_with_server_name(&self, server_name: &str) -> Client {
        let connector = TlsConnector::builder()
            .ca_file(&self.ca_file)
            .server_name(server_name)
            .build()
            .unwrap();
        Client::builder().start(MioRuntime::new(connector)).unwrap()
    }
}

/// Writes a file under the system's temporary directory, named uniquely.
///
/// # Arguments
///
/// * `contents` - What it holds.
///
/// # Returns
///
/// Its path.
fn temp_file(contents: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "excelsior-client-tls-{}-{}.pem",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, contents).unwrap();
    path
}

/// Connects to `addr` and joins for slot statuses, while the server, on a thread of its
/// own, completes the handshake and accepts the join. Over TLS the connect is answered
/// only once the handshake is over, so the server's side must run first.
///
/// # Arguments
///
/// * `server` - The server.
/// * `client` - The client.
/// * `addr` - What the client connects to: a name sends it as SNI.
///
/// # Returns
///
/// The session's halves and the server's end.
fn tls_session(
    server: &FakeServer,
    client: &Client,
    addr: &str,
) -> (
    excelsior_client::Sender,
    excelsior_client::Receiver,
    ServerEnd,
) {
    thread::scope(|scope| {
        let server_side = scope.spawn(|| {
            let mut end = server.accept();
            end.accept_join();
            end
        });
        let connection = within(client.connect(addr)).expect("connect");
        let (sender, receiver) =
            within(connection.join(subscription_of([Kind::BlockMeta]))).expect("join");
        (sender, receiver, server_side.join().unwrap())
    })
}

#[test]
fn a_session_runs_over_tls() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (_sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    for slot in 1..=3 {
        end.send_slot(slot);
    }
    for slot in 1..=3 {
        assert_eq!(next_slot(&mut receiver), slot);
    }
}

#[test]
fn a_name_is_sent_as_the_server_name_and_checked() {
    let pki = Pki::new(&["localhost"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let addr = format!("localhost:{}", server.addr().port());
    let (_sender, _receiver, end) = tls_session(&server, &client, &addr);
    assert_eq!(end.server_name().as_deref(), Some("localhost"));
}

#[test]
fn an_ip_address_sends_no_server_name() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (_sender, _receiver, end) = tls_session(&server, &client, &server.addr().to_string());
    assert_eq!(end.server_name(), None);
}

/// A fixed server name is sent and checked, though the client dials an IP address the
/// certificate doesn't name.
#[test]
fn a_fixed_server_name_is_sent_and_checked_whatever_is_dialed() {
    let pki = Pki::new(&["excelsior.test"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client_with_server_name("excelsior.test");
    let (_sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    assert_eq!(end.server_name().as_deref(), Some("excelsior.test"));
    end.send_slot(5);
    assert_eq!(next_slot(&mut receiver), 5);
}

/// A fixed server name replaces the dialed address's: a certificate naming only the
/// dialed IP address fails the connect.
#[test]
fn a_fixed_server_name_the_certificate_lacks_fails_the_connect() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client_with_server_name("excelsior.test");
    let err = thread::scope(|scope| {
        scope.spawn(|| {
            let mut end = server.accept();
            let _ = end.client_closed_or_failed();
        });
        within(client.connect(server.addr())).unwrap_err()
    });
    assert!(
        matches!(&err, ConnectError::Io(e) if e.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );
}

#[test]
fn large_frames_span_many_records() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (_sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    // Many TLS records (16 KiB each at most) per frame.
    let message = excelsior_prost::v1::ServerMessage {
        kind: Some(excelsior_prost::v1::server_message::Kind::Event(
            excelsior_prost::v1::Event {
                payload: Some(excelsior_prost::v1::event::Payload::Account(
                    excelsior_prost::v1::Account {
                        data: vec![9; 300_000],
                        pubkey: vec![1; 32],
                        owner: vec![2; 32],
                        ..Default::default()
                    },
                )),
            },
        )),
    };
    end.send_data(&prost::Message::encode_to_vec(&message));
    end.send_slot(7);
    let excelsior_client::Message::Event(_) = within(receiver.recv_one()).unwrap() else {
        panic!("expected an event");
    };
    assert_eq!(next_slot(&mut receiver), 7);
}

#[test]
fn an_untrusted_certificate_fails_the_connect() {
    let pki = Pki::new(&["127.0.0.1"]);
    let other = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    // Trusts another authority.
    let client = other.client();
    let (err, server_saw) = thread::scope(|scope| {
        let server_end = scope.spawn(|| {
            let mut end = server.accept();
            // The handshake fails on the server's side too, once the client's alert comes.
            end.client_closed_or_failed()
        });
        let err = within(client.connect(server.addr())).unwrap_err();
        (err, server_end.join().unwrap())
    });
    let ConnectError::Io(err) = err else {
        panic!("expected an IO error, got {err:?}");
    };
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("certificate"), "{err}");
    // The server learns why: the client's alert, written before its close.
    let server_err = server_saw.expect_err("the client's alert, not a bare close");
    assert!(
        server_err.to_string().contains("received fatal alert"),
        "{server_err}"
    );
}

#[test]
fn a_name_the_certificate_lacks_fails_the_connect() {
    let pki = Pki::new(&["other.test"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let err = thread::scope(|scope| {
        scope.spawn(|| {
            let mut end = server.accept();
            let _ = end.client_closed_or_failed();
        });
        within(client.connect(format!("localhost:{}", server.addr().port()))).unwrap_err()
    });
    assert!(
        matches!(&err, ConnectError::Io(e) if e.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );
}

#[test]
fn a_plain_server_fails_the_connect() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind();
    let client = pki.client();
    let err = thread::scope(|scope| {
        scope.spawn(|| {
            let mut end = server.accept();
            // A plain server answers the client's hello with bytes that aren't TLS.
            end.send_terminal(ErrorCode::ProtocolError, "not TLS");
        });
        within(client.connect(server.addr())).unwrap_err()
    });
    assert!(matches!(&err, ConnectError::Io(_)), "{err:?}");
}

#[test]
fn a_terminal_frame_then_close_notify_ends_the_session() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (_sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    end.send_slot(1);
    end.send_terminal(ErrorCode::Shutdown, "bye");
    end.close();
    assert_eq!(next_slot(&mut receiver), 1);
    let err = within(receiver.recv_one()).unwrap_err();
    assert!(
        matches!(
            &err,
            RecvError::Terminated {
                code: ErrorCode::Shutdown,
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn a_tls_stream_cut_without_close_notify_is_an_error() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (_sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    end.close_without_notify();
    let err = within(receiver.recv_one()).unwrap_err();
    assert!(
        matches!(&err, RecvError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof),
        "{err:?}"
    );
}

#[test]
fn dropping_the_sender_sends_close_notify() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (sender, mut receiver, mut end) = tls_session(&server, &client, &server.addr().to_string());
    drop(sender);
    // The server's TLS reads a clean end, which needs the client's close_notify: a bare
    // FIN would read as `UnexpectedEof`.
    assert!(end.client_closed());
    // The receiver keeps receiving.
    end.send_slot(5);
    assert_eq!(next_slot(&mut receiver), 5);
}

#[test]
fn the_servers_key_updates_are_followed_and_answered() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (mut sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    for round in 0..16u64 {
        end.send_slot(round * 2);
        // rustls asks the client to update its key too.
        end.update_tls_key();
        end.send_slot(round * 2 + 1);
        assert_eq!(next_slot(&mut receiver), round * 2);
        assert_eq!(next_slot(&mut receiver), round * 2 + 1);
        // The client's KeyUpdate went first, or the server couldn't read this.
        let request = sender.change_filter().send().unwrap();
        assert_eq!(end.read_update().request_id, request.get());
    }
}

#[test]
fn key_updates_inside_large_frames_are_followed() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let client = pki.client();
    let (_sender, mut receiver, mut end) =
        tls_session(&server, &client, &server.addr().to_string());
    for size in [20_000, 100_000, 300_000] {
        // The first half, a key update, then the rest: the key changes inside the frame.
        let kind = support::account_of_size(size);
        let message = excelsior_prost::v1::ServerMessage { kind: Some(kind) };
        let payload = prost::Message::encode_to_vec(&message);
        let mut frame = excelsior_wire::header(payload.len()).to_vec();
        frame.extend_from_slice(&payload);
        let (first, rest) = frame.split_at(frame.len() / 2);
        end.send_raw(first);
        end.update_tls_key();
        end.send_raw(rest);
        let excelsior_client::Message::Event(event) = within(receiver.recv_one()).unwrap() else {
            panic!("expected an event");
        };
        let Some(excelsior_client::views::event::Payload::Account(account)) = event.payload()
        else {
            panic!("expected an account");
        };
        assert_eq!(account.data().len(), size);
    }
}

/// A server that accepts the TCP connection but never answers the ClientHello leaves the
/// connect waiting only until its deadline: it fails with `TimedOut`.
#[test]
fn a_handshake_the_server_never_answers_times_out() {
    let pki = Pki::new(&["127.0.0.1"]);
    // Accepts and holds the connection, never writing a byte.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let holder = thread::spawn(move || listener.accept().map(|(stream, _)| stream));
    let connector = TlsConnector::builder()
        .ca_file(&pki.ca_file)
        .build()
        .unwrap();
    let runtime = MioRuntime::builder(connector)
        .connect_timeout(std::time::Duration::from_millis(300))
        .build();
    let client = Client::builder().start(runtime).unwrap();
    let started = std::time::Instant::now();
    let err = within(client.connect(addr)).unwrap_err();
    let ConnectError::Io(err) = err else {
        panic!("expected an IO error, got {err:?}");
    };
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(started.elapsed() >= std::time::Duration::from_millis(300));
    drop(holder.join().unwrap());
}

/// A connect deadline is for the connect only: a session that joins after it has passed
/// runs on.
#[test]
fn a_session_outlives_its_connect_deadline() {
    let pki = Pki::new(&["127.0.0.1"]);
    let server = FakeServer::bind_tls(Arc::clone(&pki.server));
    let connector = TlsConnector::builder()
        .ca_file(&pki.ca_file)
        .build()
        .unwrap();
    let runtime = MioRuntime::builder(connector)
        .connect_timeout(std::time::Duration::from_millis(100))
        .build();
    let client = Client::builder().start(runtime).unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut end = server.accept();
            end.accept_join();
            end.send_slot(7);
        });
        let connection = within(client.connect(server.addr())).unwrap();
        // Past the connect's deadline before the join.
        thread::sleep(std::time::Duration::from_millis(300));
        let (_sender, mut receiver) =
            within(connection.join(subscription_of([Kind::BlockMeta]))).unwrap();
        assert_eq!(next_slot(&mut receiver), 7);
    });
}
