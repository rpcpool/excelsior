//! A client session against two servers, in memory: rustls's own (`ServerConnection`),
//! for what a real server sends, and a forged one, which finishes the handshake with
//! rustls and then seals whatever a test makes it send, for what no real server sends.
//! The bytes reach the client in any cut a test chooses.

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::{Arc, OnceLock},
};

use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair};
use rustls::{
    CipherSuite, ClientConfig, RootCertStore, ServerConfig, ServerConnection, SupportedCipherSuite,
    crypto::{CryptoProvider, aws_lc_rs},
    kernel::KernelConnection,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{ConnectionState, EncodeError, EncodeTlsData, InsufficientSizeError},
    version::TLS13,
};

use super::*;
use crate::{
    rt::mio::tls::{
        provider,
        record::{HEADER_LEN, MAX_CONTENT, record_len},
    },
    test_alloc::allocations,
};

/// The server's bytes on their way to the client, handed out in reads of at most `cut`
/// bytes: a socket that can cut a record anywhere.
struct Wire {
    /// The bytes not read yet.
    bytes: VecDeque<u8>,
    /// The most bytes one read returns.
    cut: usize,
    /// The TCP stream ended: an empty wire reads 0 rather than blocking.
    eof: bool,
    /// The reads made, empty ones included.
    reads: usize,
    /// The largest buffer a read was given.
    largest_read: usize,
}

impl Wire {
    /// An empty wire handing out bytes `cut` at a time.
    ///
    /// # Arguments
    ///
    /// * `cut` - The most bytes per read.
    ///
    /// # Returns
    ///
    /// The wire.
    fn new(cut: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            cut,
            eof: false,
            reads: 0,
            largest_read: 0,
        }
    }
}

impl Read for Wire {
    /// Hands out at most `cut` bytes, or blocks while there are none.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        self.largest_read = self.largest_read.max(buf.len());
        if self.bytes.is_empty() {
            return if self.eof {
                Ok(0)
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            };
        }
        let n = buf.len().min(self.cut).min(self.bytes.len());
        for (to, from) in buf[..n].iter_mut().zip(self.bytes.drain(..n)) {
            *to = from;
        }
        Ok(n)
    }
}

impl Write for Wire {
    /// Takes everything.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A certificate authority and a server certificate it signed.
struct Pki {
    /// What the client trusts: the authority.
    roots: RootCertStore,
    /// The server's chain.
    chain: Vec<CertificateDer<'static>>,
    /// The server's key, PKCS #8.
    key: Vec<u8>,
}

impl Pki {
    /// Makes an authority, and a certificate for `localhost` and `names`.
    ///
    /// # Arguments
    ///
    /// * `names` - More DNS names, to make the certificate larger.
    ///
    /// # Returns
    ///
    /// The certificates.
    fn new(names: impl IntoIterator<Item = String>) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca: Certificate = ca_params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = std::iter::once("localhost".to_owned())
            .chain(names)
            .collect();
        let cert = CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        Self {
            roots,
            chain: vec![cert.der().clone()],
            key: key.serialize_der(),
        }
    }

    /// The certificates most tests share.
    ///
    /// # Returns
    ///
    /// Them.
    fn shared() -> &'static Self {
        static PKI: OnceLock<Pki> = OnceLock::new();
        PKI.get_or_init(|| Self::new([]))
    }

    /// A client configuration trusting this authority, as the connector builds one.
    ///
    /// # Returns
    ///
    /// The configuration.
    fn client(&self) -> Arc<ClientConfig> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.enable_secret_extraction = true;
        Arc::new(config)
    }

    /// A server configuration for this certificate.
    ///
    /// # Arguments
    ///
    /// * `suites` - The cipher suites it takes, in its order; aws-lc-rs's defaults if
    ///   empty.
    ///
    /// # Returns
    ///
    /// The configuration.
    fn server(&self, suites: &[SupportedCipherSuite]) -> ServerConfig {
        let mut provider = aws_lc_rs::default_provider();
        if !suites.is_empty() {
            provider.cipher_suites = suites.to_vec();
        }
        let provider: CryptoProvider = provider;
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                self.chain.clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone())),
            )
            .unwrap()
    }
}

/// A client session for `localhost`.
///
/// # Arguments
///
/// * `config` - Its configuration.
/// * `record_limit` - The records a sending key seals before the client updates it;
///   [`None`] keeps the cipher's limit.
///
/// # Returns
///
/// The session, its ClientHello queued.
fn client(config: Arc<ClientConfig>, record_limit: Option<u64>) -> TlsSession {
    TlsSession::new(
        config,
        ServerName::try_from("localhost").unwrap(),
        record_limit,
    )
    .unwrap()
}

/// A client session and rustls's server, with the bytes between them.
struct Link {
    /// The client.
    client: TlsSession,
    /// rustls's server.
    server: ServerConnection,
    /// The server's bytes, to the client.
    wire: Wire,
    /// What the client read while its handshake was driven: data the server sent with
    /// its Finished.
    early: Vec<u8>,
    /// What the server read from the client and no test took yet.
    server_got: Vec<u8>,
}

impl Link {
    /// Runs the handshake with a server of `config`, the bytes cut as `cut` says.
    ///
    /// # Arguments
    ///
    /// * `config` - The server's configuration.
    /// * `cut` - The most bytes a client read takes.
    ///
    /// # Returns
    ///
    /// The link, the handshake over on both sides.
    fn new(config: ServerConfig, cut: usize) -> Self {
        let mut link = Self::start(Pki::shared().client(), config, cut);
        link.finish_handshake();
        link
    }

    /// Opens a link whose client updates its sending key after `record_limit` records.
    ///
    /// # Arguments
    ///
    /// * `record_limit` - The records per key the client is given.
    ///
    /// # Returns
    ///
    /// The link, the handshake over on both sides.
    fn with_record_limit(record_limit: u64) -> Self {
        let mut link = Self::start(
            Pki::shared().client(),
            Pki::shared().server(&[]),
            usize::MAX,
        );
        link.client = self::client(Pki::shared().client(), Some(record_limit));
        link.finish_handshake();
        link
    }

    /// Starts a link, before the handshake.
    ///
    /// # Arguments
    ///
    /// * `client` - The client's configuration.
    /// * `config` - The server's configuration.
    /// * `cut` - The most bytes a client read takes.
    ///
    /// # Returns
    ///
    /// The link.
    fn start(client: Arc<ClientConfig>, config: ServerConfig, cut: usize) -> Self {
        let mut server = ServerConnection::new(Arc::new(config)).unwrap();
        // Tests send more than rustls's default 64 KiB at once.
        server.set_buffer_limit(None);
        Self {
            client: self::client(client, None),
            server,
            wire: Wire::new(cut),
            early: Vec::new(),
            server_got: Vec::new(),
        }
    }

    /// Exchanges flights until both sides are through the handshake.
    ///
    /// # Panics
    ///
    /// If either fails, or it takes more than a few flights.
    fn finish_handshake(&mut self) {
        for _ in 0..10 {
            self.deliver_to_server().unwrap();
            self.deliver_to_client();
            match self.client.read(&mut [], &mut self.wire) {
                Ok(_) => {}
                Err(err) => panic!("{err}"),
            }
            // An empty read returns at once: drive the handshake with a byte's room.
            let mut byte = [0];
            loop {
                match self.client.read(&mut byte, &mut self.wire) {
                    Ok(1) => self.early.push(byte[0]),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    other => panic!("the handshake read {other:?}"),
                }
            }
            if !self.client.is_handshaking() && !self.server.is_handshaking() {
                self.deliver_to_server().unwrap();
                return;
            }
        }
        panic!("the handshake didn't finish");
    }

    /// Hands the server what the client flushed, and has it process it: what it reads
    /// is kept in `server_got`, as rustls holds only 16 KiB of it.
    ///
    /// # Returns
    ///
    /// The server's error, if any.
    fn deliver_to_server(&mut self) -> Result<(), rustls::Error> {
        let mut sent = Vec::new();
        match self.client.flush(&mut sent) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            other => other.unwrap(),
        }
        let mut sent = sent.as_slice();
        let mut buf = [0; 4096];
        while !sent.is_empty() {
            self.server.read_tls(&mut sent).unwrap();
            self.server.process_new_packets()?;
            loop {
                match self.server.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => self.server_got.extend_from_slice(&buf[..n]),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => panic!("{err}"),
                }
            }
        }
        Ok(())
    }

    /// Puts everything the server has to send on the wire.
    fn deliver_to_client(&mut self) {
        while self.server.wants_write() {
            self.server.write_tls(&mut self.wire).unwrap();
        }
    }

    /// Has the server send `bytes`.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The application's bytes.
    fn server_sends(&mut self, bytes: &[u8]) {
        self.server.writer().write_all(bytes).unwrap();
        self.deliver_to_client();
    }

    /// Reads `n` bytes on the client, `chunk` at most per read.
    ///
    /// # Arguments
    ///
    /// * `n` - The bytes expected.
    /// * `chunk` - The client's buffer for each read.
    ///
    /// # Returns
    ///
    /// The bytes.
    ///
    /// # Panics
    ///
    /// If fewer arrive.
    fn client_reads(&mut self, n: usize, chunk: usize) -> Vec<u8> {
        let mut got = mem::take(&mut self.early);
        let mut buf = vec![0; chunk];
        while got.len() < n {
            match self.client.read(&mut buf, &mut self.wire) {
                Ok(0) => panic!("the stream ended after {} of {n} bytes", got.len()),
                Ok(read) => got.extend_from_slice(&buf[..read]),
                Err(err) => panic!("after {} of {n} bytes: {err}", got.len()),
            }
        }
        got
    }

    /// Reads what the server received from the client.
    ///
    /// # Returns
    ///
    /// The bytes.
    fn server_reads(&mut self) -> Vec<u8> {
        self.deliver_to_server().unwrap();
        mem::take(&mut self.server_got)
    }

    /// Returns whether the server read the client's `close_notify`.
    ///
    /// # Returns
    ///
    /// `true` if its reader ends cleanly.
    fn server_read_close_notify(&mut self) -> bool {
        self.deliver_to_server().unwrap();
        matches!(self.server.reader().read(&mut [0; 8]), Ok(0))
    }
}

/// `n` bytes counting up, so a byte out of place shows.
///
/// # Arguments
///
/// * `n` - The bytes.
/// * `seed` - The first byte.
///
/// # Returns
///
/// The bytes.
fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// The suite rustls's server negotiated.
///
/// # Arguments
///
/// * `server` - The server.
///
/// # Returns
///
/// Its suite.
fn suite(server: &ServerConnection) -> CipherSuite {
    server.negotiated_cipher_suite().unwrap().suite()
}

#[test]
fn each_cipher_carries_data_both_ways() {
    for (scs, name) in [
        (aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, "AES-128"),
        (aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384, "AES-256"),
        (
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            "ChaCha20",
        ),
    ] {
        let mut link = Link::new(Pki::shared().server(&[scs]), usize::MAX);
        assert_eq!(suite(&link.server), scs.suite(), "{name}");
        let down = pattern(50_000, 1);
        link.server_sends(&down);
        assert_eq!(link.client_reads(down.len(), 70_000), down, "{name}");
        let up = pattern(40_000, 2);
        assert_eq!(link.client.write(&up).unwrap(), up.len());
        assert_eq!(link.server_reads(), up, "{name}");
        // 40,000 bytes: three records of at most 16 KiB.
        assert_eq!(link.client.tx_seq(), Some(3), "{name}");
    }
}

#[test]
fn the_client_offers_aes_128_gcm_first() {
    // aws-lc-rs's server lists AES-256-GCM first, but follows the client's order.
    let link = Link::new(Pki::shared().server(&[]), usize::MAX);
    assert_eq!(suite(&link.server), CipherSuite::TLS13_AES_128_GCM_SHA256);
}

#[test]
fn what_is_written_during_the_handshake_follows_it() {
    let mut link = Link::start(
        Pki::shared().client(),
        Pki::shared().server(&[]),
        usize::MAX,
    );
    link.client.write(b"preamble").unwrap();
    link.client.write(b", hello").unwrap();
    // Only the ClientHello leaves, and the flush says the handshake isn't over.
    let mut sent = Vec::new();
    let err = link.client.flush(&mut sent).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(!sent.is_empty());
    let mut sent = sent.as_slice();
    link.server.read_tls(&mut sent).unwrap();
    link.server.process_new_packets().unwrap();
    link.deliver_to_client();
    let mut byte = [0];
    let err = link.client.read(&mut byte, &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(!link.client.is_handshaking());
    // The client's Finished, then the opening, sealed by the record layer.
    assert!(link.client.wants_flush());
    assert_eq!(link.server_reads(), b"preamble, hello");
    let mut sink = Vec::new();
    link.client.flush(&mut sink).unwrap();
    assert!(sink.is_empty() && !link.client.wants_flush());
}

#[test]
fn records_cut_anywhere_read_whole() {
    for cut in [
        1,
        2,
        3,
        5,
        17,
        HEADER_LEN,
        4096,
        MAX_RECORD + 1,
        INCOMING_BYTES,
    ] {
        let mut link = Link::new(Pki::shared().server(&[]), cut);
        let first = pattern(40_000, 3);
        let second = pattern(20_000, 4);
        link.server_sends(&first);
        // A key update between them, which the client answers.
        link.server.refresh_traffic_keys().unwrap();
        link.server_sends(&second);
        let mut both = first.clone();
        both.extend_from_slice(&second);
        // Reads of a few bytes: a record's content handed out in many reads.
        assert_eq!(link.client_reads(both.len(), 7), both, "cut {cut}");
        link.client.write(b"after").unwrap();
        assert_eq!(link.server_reads(), b"after", "cut {cut}");
    }
}

#[test]
fn a_record_cut_at_every_byte_reads_whole() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.server_sends(b"0123456789");
    let record: Vec<u8> = link.wire.bytes.drain(..).collect();
    for at in 0..record.len() {
        let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
        link.server_sends(b"0123456789");
        let record: Vec<u8> = link.wire.bytes.drain(..).collect();
        link.wire.bytes.extend(&record[..at]);
        let mut buf = [0; 64];
        let err = link.client.read(&mut buf, &mut link.wire).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "cut at {at}");
        link.wire.bytes.extend(&record[at..]);
        assert_eq!(link.client_reads(10, 64), b"0123456789", "cut at {at}");
    }
    assert!(record.len() > HEADER_LEN);
}

#[test]
fn every_record_buffered_is_read_before_the_socket() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    let data = pattern(5 * MAX_CONTENT, 5);
    link.server_sends(&data);
    let reads = link.wire.reads;
    let mut buf = vec![0; data.len() + 1];
    assert_eq!(
        link.client.read(&mut buf, &mut link.wire).unwrap(),
        data.len()
    );
    assert_eq!(&buf[..data.len()], data);
    // One socket read took all five records, and it asked for the whole buffer.
    assert_eq!(link.wire.reads - reads, 1);
    assert_eq!(link.wire.largest_read, INCOMING_BYTES);
    let err = link.client.read(&mut buf, &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn a_steady_stream_allocates_nothing() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    // Sealed before counting: rustls's server allocates.
    let data = pattern(300 * 1000, 6);
    for chunk in data.chunks(1000) {
        link.server_sends(chunk);
    }
    let mut buf = vec![0; 64 << 10];
    let mut got = Vec::with_capacity(data.len());
    let ((), made) = allocations(|| {
        while got.len() < data.len() {
            let n = link.client.read(&mut buf, &mut link.wire).unwrap();
            got.extend_from_slice(&buf[..n]);
        }
    });
    assert_eq!(got, data);
    assert_eq!(made, 0, "reading 300 records allocated");
}

#[test]
fn the_servers_key_updates_are_followed_and_answered() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    for round in 0..32u8 {
        // rustls asks the client to update its own key too.
        link.server.refresh_traffic_keys().unwrap();
        let data = pattern(1000, round);
        link.server_sends(&data);
        assert_eq!(link.client_reads(data.len(), 4096), data, "round {round}");
        // The answer waits to be sent: the client's KeyUpdate, under its old key.
        assert!(link.client.wants_flush(), "round {round}");
        assert_eq!(
            link.client.tx_seq(),
            Some(0),
            "a new key, nothing sealed yet"
        );
        link.client.write(&[round]).unwrap();
        assert_eq!(link.server_reads(), [round], "round {round}");
    }
}

#[test]
fn the_server_answers_the_clients_requested_update() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.client.update_tx(true).unwrap();
    link.client.write(b"under the new key").unwrap();
    assert_eq!(link.server_reads(), b"under the new key");
    // rustls answered with its own KeyUpdate, not requesting another.
    link.deliver_to_client();
    link.server_sends(b"under the server's new key");
    assert_eq!(link.client_reads(26, 64), b"under the server's new key");
    assert!(
        !link.client.wants_flush(),
        "an update not requested is not answered"
    );
}

#[test]
fn the_client_updates_its_key_before_its_limit() {
    let mut link = Link::with_record_limit(3);
    let mut expected = Vec::new();
    for n in 0..20u8 {
        link.client.write(&[n; 10]).unwrap();
        expected.extend_from_slice(&[n; 10]);
        // A record and a KeyUpdate at most under each key.
        assert!(link.client.tx_seq().unwrap() < 3);
    }
    assert_eq!(link.server_reads(), expected);
}

#[test]
fn a_record_limit_of_two_updates_the_key_before_every_record_after_the_first() {
    let mut link = Link::with_record_limit(2);
    link.client.write(b"first").unwrap();
    // The first record goes out under the first key: no update before it.
    assert_eq!(link.client.tx_seq(), Some(1));
    assert_eq!(link.server_reads(), b"first");
    for n in 0..10u8 {
        link.client.write(&[n; 4]).unwrap();
        // A KeyUpdate under the old key, then the record under a new one.
        assert_eq!(link.client.tx_seq(), Some(1), "record {n}");
        assert_eq!(link.server_reads(), [n; 4], "record {n}");
    }
}

#[test]
fn a_record_limit_past_the_ciphers_keeps_the_ciphers() {
    let cipher = Link::new(Pki::shared().server(&[]), usize::MAX)
        .client
        .tx_limit()
        .unwrap();
    // AES-128-GCM, the cipher negotiated: 2^24 records (RFC 8446, §5.5).
    assert_eq!(cipher, 1 << 24);
    for limit in [cipher, cipher + 1, u64::MAX] {
        let link = Link::with_record_limit(limit);
        assert_eq!(link.client.tx_limit(), Some(cipher), "{limit}");
    }
    let link = Link::with_record_limit(cipher - 1);
    assert_eq!(link.client.tx_limit(), Some(cipher - 1));
}

#[test]
fn session_tickets_are_taken() {
    let mut config = Pki::shared().server(&[]);
    config.send_tls13_tickets = 8;
    let mut link = Link::new(config, usize::MAX);
    link.server_sends(b"after the tickets");
    assert_eq!(link.client_reads(17, 64), b"after the tickets");
}

#[test]
fn data_sent_with_the_servers_finished_comes_first() {
    let mut config = Pki::shared().server(&[]);
    config.send_half_rtt_data = true;
    let mut link = Link::start(Pki::shared().client(), config, usize::MAX);
    link.deliver_to_server().unwrap();
    // Before the client's Finished: half a round trip early, with the server's flight.
    link.server.writer().write_all(b"early, ").unwrap();
    link.deliver_to_client();
    link.finish_handshake();
    link.server_sends(b"then later");
    assert_eq!(link.client_reads(17, 3), b"early, then later");
}

#[test]
fn the_servers_close_notify_ends_reads_cleanly() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.server_sends(b"last");
    link.server.send_close_notify();
    link.deliver_to_client();
    // Even bytes behind it are never read.
    link.wire.bytes.extend([23, 3, 3, 0, 20]);
    assert_eq!(link.client_reads(4, 64), b"last");
    let mut buf = [0; 8];
    assert_eq!(link.client.read(&mut buf, &mut link.wire).unwrap(), 0);
    assert_eq!(link.client.read(&mut buf, &mut link.wire).unwrap(), 0);
}

#[test]
fn the_clients_close_notify_ends_its_stream() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.client.write(b"bye").unwrap();
    link.client.send_close_notify().unwrap();
    // Asking again changes nothing.
    link.client.send_close_notify().unwrap();
    assert_eq!(link.server_reads(), b"bye");
    assert!(link.server_read_close_notify(), "a clean end");
    let err = link.client.write(b"more").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn a_close_notify_asked_during_the_handshake_follows_what_was_written() {
    let mut link = Link::start(
        Pki::shared().client(),
        Pki::shared().server(&[]),
        usize::MAX,
    );
    link.client.write(b"opening").unwrap();
    link.client.send_close_notify().unwrap();
    link.finish_handshake();
    assert_eq!(link.server_reads(), b"opening");
    assert!(link.server_read_close_notify(), "a clean end");
}

#[test]
fn a_key_update_after_the_clients_close_notify_is_not_answered() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.client.send_close_notify().unwrap();
    link.deliver_to_server().unwrap();
    link.server.refresh_traffic_keys().unwrap();
    link.server_sends(b"still");
    assert_eq!(link.client_reads(5, 64), b"still");
    assert!(!link.client.wants_flush(), "nothing after the close_notify");
}

#[test]
fn a_tcp_end_without_close_notify_is_an_error() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.server_sends(b"data");
    link.wire.eof = true;
    assert_eq!(link.client_reads(4, 64), b"data");
    let err = link.client.read(&mut [0; 8], &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // In the middle of a record too.
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    link.server_sends(b"data");
    let record: Vec<u8> = link.wire.bytes.drain(..).collect();
    link.wire.bytes.extend(&record[..record.len() - 1]);
    link.wire.eof = true;
    let err = link.client.read(&mut [0; 8], &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn a_tcp_end_during_the_handshake_is_an_error() {
    let mut link = Link::start(
        Pki::shared().client(),
        Pki::shared().server(&[]),
        usize::MAX,
    );
    link.wire.eof = true;
    let err = link.client.read(&mut [0; 8], &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn an_untrusted_certificate_fails_and_tells_the_server() {
    let other = Pki::new([]);
    let mut link = Link::start(other.client(), Pki::shared().server(&[]), usize::MAX);
    link.deliver_to_server().unwrap();
    link.deliver_to_client();
    let err = link.client.read(&mut [0; 8], &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("certificate"), "{err}");
    // The alert saying why waits to be sent, and the server reads it.
    assert!(link.client.wants_flush());
    let err = link.deliver_to_server().unwrap_err();
    assert!(matches!(err, rustls::Error::AlertReceived(_)), "{err:?}");
    // Every call fails from then on.
    let err = link.client.read(&mut [0; 8], &mut link.wire).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        link.client.write(b"x").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn a_certificate_larger_than_a_record_is_taken() {
    // About 40 KiB of names: the Certificate message spans three records.
    let pki = Pki::new((0..1500).map(|n| format!("host-{n}.example.test")));
    let mut link = Link::start(pki.client(), pki.server(&[]), 1000);
    link.finish_handshake();
    link.server_sends(b"ok");
    assert_eq!(link.client_reads(2, 8), b"ok");
}

/// A server that finishes the handshake with rustls, then seals what a test tells it to,
/// under its own keys: records no real server would send.
struct Forged {
    /// The client.
    client: TlsSession,
    /// The server's bytes, to the client.
    wire: Wire,
    /// The server's key schedule.
    kernel: KernelConnection<ServerConnectionData>,
    /// Seals the server's records.
    sealer: Sealer,
    /// Opens the client's.
    opener: Opener,
}

/// Encodes a handshake record a rustls server has ready.
///
/// # Arguments
///
/// * `data` - rustls's record.
/// * `out` - Where it goes.
fn encode_server(data: &mut EncodeTlsData<'_, ServerConnectionData>, out: &mut Wire) {
    let mut buf = vec![0; 1 << 16];
    let n = match data.encode(&mut buf) {
        Ok(n) => n,
        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
            panic!("a record of {required_size} bytes")
        }
        Err(err) => panic!("{err}"),
    };
    out.write_all(&buf[..n]).unwrap();
}

impl Forged {
    /// Runs the handshake, then takes the server's keys.
    ///
    /// # Returns
    ///
    /// The forged server, and the client through its handshake.
    fn new() -> Self {
        let mut config = Pki::shared().server(&[]);
        config.enable_secret_extraction = true;
        config.send_tls13_tickets = 0;
        let mut server = UnbufferedServerConnection::new(Arc::new(config)).unwrap();
        let mut client = client(Pki::shared().client(), None);
        let mut wire = Wire::new(usize::MAX);
        let mut incoming = Vec::new();
        for _ in 0..10 {
            let _ = client.flush(&mut incoming);
            let done = loop {
                let status = server.process_tls_records(&mut incoming);
                let discard = status.discard;
                let step = match status.state.unwrap() {
                    ConnectionState::EncodeTlsData(mut data) => {
                        encode_server(&mut data, &mut wire);
                        None
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        transmit.done();
                        None
                    }
                    ConnectionState::BlockedHandshake => Some(false),
                    ConnectionState::WriteTraffic(_) => Some(true),
                    other => panic!("{other:?}"),
                };
                incoming.drain(..discard);
                if let Some(done) = step {
                    break done;
                }
            };
            let err = client.read(&mut [0], &mut wire).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            if done && !client.is_handshaking() {
                let (secrets, kernel) = server.dangerous_into_kernel_connection().unwrap();
                return Self {
                    client,
                    wire,
                    kernel,
                    sealer: Sealer::new(secrets.tx.0, secrets.tx.1).unwrap(),
                    opener: Opener::new(secrets.rx.0, secrets.rx.1).unwrap(),
                };
            }
        }
        panic!("the handshake didn't finish");
    }

    /// Seals a record of `content_type` holding `content` for the client.
    ///
    /// # Arguments
    ///
    /// * `content_type` - Its type.
    /// * `content` - Its content.
    fn send(&mut self, content_type: ContentType, content: &[u8]) {
        let mut record = Vec::new();
        self.sealer
            .seal(content_type, content, &mut record)
            .unwrap();
        self.wire.write_all(&record).unwrap();
    }

    /// Sends a `KeyUpdate`, then seals under the server's next key.
    ///
    /// # Arguments
    ///
    /// * `update_requested` - Whether the client is asked to update its key.
    fn update_key(&mut self, update_requested: bool) {
        self.send(
            ContentType::Handshake,
            &[KEY_UPDATE, 0, 0, 1, u8::from(update_requested)],
        );
        self.next_key();
    }

    /// Moves the server's sealing to its next key.
    fn next_key(&mut self) {
        let (seq, secrets) = self.kernel.update_tx_secret().unwrap();
        self.sealer = Sealer::new(seq, secrets).unwrap();
    }

    /// Opens everything the client flushed, following its key updates.
    ///
    /// # Returns
    ///
    /// Each record's type and content.
    fn receive(&mut self) -> Vec<(ContentType, Vec<u8>)> {
        let mut sent = Vec::new();
        self.client.flush(&mut sent).unwrap();
        let mut records = Vec::new();
        let mut rest = sent.as_mut_slice();
        while !rest.is_empty() {
            let total = record_len(rest).unwrap().unwrap().total;
            let (record, after) = rest.split_at_mut(total);
            let opened = self.opener.open(record).unwrap();
            let content = record[opened.content].to_vec();
            if opened.content_type == ContentType::Handshake && content[0] == KEY_UPDATE {
                let (seq, secrets) = self.kernel.update_rx_secret().unwrap();
                self.opener = Opener::new(seq, secrets).unwrap();
            }
            records.push((opened.content_type, content));
            rest = after;
        }
        records
    }

    /// Reads on the client into a buffer of 64 bytes.
    ///
    /// # Returns
    ///
    /// The read's result and the bytes read.
    fn read(&mut self) -> io::Result<Vec<u8>> {
        let mut buf = [0; 64];
        let n = self.client.read(&mut buf, &mut self.wire)?;
        Ok(buf[..n].to_vec())
    }

    /// Reads on the client, which must fail as a TLS error saying `what`, and keep
    /// failing.
    ///
    /// # Arguments
    ///
    /// * `what` - Part of the error's message.
    fn read_fails(&mut self, what: &str) {
        let err = self.read().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert!(err.to_string().contains(what), "{err}");
        let err = self.read().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("failed earlier"), "{err}");
    }
}

#[test]
fn an_update_not_requested_installs_the_servers_key_and_isnt_answered() {
    let mut forged = Forged::new();
    forged.send(ContentType::ApplicationData, b"old key, ");
    forged.update_key(false);
    forged.send(ContentType::ApplicationData, b"new key");
    assert_eq!(forged.read().unwrap(), b"old key, new key");
    assert!(!forged.client.wants_flush());
}

#[test]
fn a_requested_update_is_answered_with_one_not_requested() {
    let mut forged = Forged::new();
    forged.update_key(true);
    forged.send(ContentType::ApplicationData, b"x");
    assert_eq!(forged.read().unwrap(), b"x");
    forged.client.write(b"under the client's new key").unwrap();
    assert_eq!(
        forged.receive(),
        [
            (ContentType::Handshake, vec![KEY_UPDATE, 0, 0, 1, 0]),
            (
                ContentType::ApplicationData,
                b"under the client's new key".to_vec()
            ),
        ]
    );
}

#[test]
fn a_key_update_cut_across_records_is_put_back_together() {
    let mut forged = Forged::new();
    forged.send(ContentType::Handshake, &[KEY_UPDATE, 0]);
    forged.send(ContentType::Handshake, &[0, 1]);
    forged.send(ContentType::Handshake, &[0]);
    forged.next_key();
    forged.send(ContentType::ApplicationData, b"new key");
    assert_eq!(forged.read().unwrap(), b"new key");
}

#[test]
fn bytes_behind_a_key_update_in_its_record_are_refused() {
    let mut forged = Forged::new();
    forged.send(
        ContentType::Handshake,
        &[KEY_UPDATE, 0, 0, 1, 0, KEY_UPDATE, 0, 0, 1, 0],
    );
    forged.read_fails("KeyUpdate not at its record's end");
}

#[test]
fn a_malformed_key_update_is_refused() {
    for message in [
        [KEY_UPDATE, 0, 0, 1, 2].as_slice(),
        &[KEY_UPDATE, 0, 0, 2, 0, 0],
        &[KEY_UPDATE, 0, 0, 0],
    ] {
        let mut forged = Forged::new();
        forged.send(ContentType::Handshake, message);
        forged.read_fails("malformed TLS KeyUpdate");
    }
}

#[test]
fn another_handshake_message_after_the_handshake_is_refused() {
    let mut forged = Forged::new();
    // A Finished.
    let mut message = vec![20, 0, 0, 32];
    message.extend_from_slice(&[0; 32]);
    forged.send(ContentType::Handshake, &message);
    forged.read_fails("handshake message 20");
}

#[test]
fn a_handshake_message_over_64_kib_is_refused() {
    let mut forged = Forged::new();
    forged.send(ContentType::Handshake, &[NEW_SESSION_TICKET, 1, 0, 0]);
    forged.read_fails("over 64 KiB");
}

#[test]
fn a_malformed_session_ticket_is_refused() {
    let mut forged = Forged::new();
    forged.send(ContentType::Handshake, &[NEW_SESSION_TICKET, 0, 0, 2, 0, 0]);
    let err = forged.read().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn data_between_the_parts_of_a_handshake_message_is_refused() {
    let mut forged = Forged::new();
    forged.send(ContentType::Handshake, &[KEY_UPDATE, 0]);
    forged.send(ContentType::ApplicationData, b"x");
    forged.read_fails("between the parts of a handshake message");
}

#[test]
fn an_alert_ends_the_session_with_its_description() {
    let mut forged = Forged::new();
    // handshake_failure.
    forged.send(ContentType::Alert, &[2, 40]);
    forged.read_fails("alert 40");
}

#[test]
fn a_malformed_alert_is_refused() {
    for alert in [[0].as_slice(), &[1, 0, 0]] {
        let mut forged = Forged::new();
        forged.send(ContentType::Alert, alert);
        forged.read_fails("malformed TLS alert");
    }
}

#[test]
fn user_canceled_then_close_notify_is_a_clean_end() {
    let mut forged = Forged::new();
    forged.send(ContentType::ApplicationData, b"last");
    // A warning, `user_canceled` (90).
    forged.send(ContentType::Alert, &[1, 90]);
    forged.send(ContentType::Alert, &CLOSE_NOTIFY_ALERT);
    assert_eq!(forged.read().unwrap(), b"last");
    assert_eq!(forged.read().unwrap(), b"");
}

#[test]
fn records_in_the_clear_after_the_handshake_are_refused() {
    // Handshake, change_cipher_spec, alert.
    for outer in [22, 20, 21] {
        let mut forged = Forged::new();
        forged.wire.write_all(&[outer, 3, 3, 0, 2, 1, 0]).unwrap();
        forged.read_fails(&format!("type {outer}"));
    }
}

#[test]
fn a_changed_record_ends_the_session() {
    let mut forged = Forged::new();
    forged.send(ContentType::ApplicationData, b"frame");
    let last = forged.wire.bytes.len() - 1;
    forged.wire.bytes[last] ^= 1;
    forged.read_fails("doesn't decrypt");
}

#[test]
fn empty_records_of_data_are_skipped() {
    let mut forged = Forged::new();
    forged.send(ContentType::ApplicationData, b"");
    forged.send(ContentType::ApplicationData, b"a");
    forged.send(ContentType::ApplicationData, b"");
    forged.send(ContentType::ApplicationData, b"b");
    assert_eq!(forged.read().unwrap(), b"ab");
    let err = forged.read().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn a_record_too_long_is_refused_before_it_is_read() {
    let mut forged = Forged::new();
    forged.wire.write_all(&[23, 3, 3, 0x41, 1]).unwrap();
    forged.read_fails("past TLS's 16,640");
}

#[test]
fn an_empty_read_reads_nothing() {
    let mut forged = Forged::new();
    forged.send(ContentType::ApplicationData, b"kept");
    assert_eq!(forged.client.read(&mut [], &mut forged.wire).unwrap(), 0);
    assert_eq!(forged.read().unwrap(), b"kept");
}

#[test]
fn the_debug_view_shows_no_key() {
    let forged = Forged::new();
    let shown = format!("{:?}", forged.client);
    assert!(
        shown.starts_with("TlsSession { state: \"traffic\""),
        "{shown}"
    );
}

/// A server's bytes that make rustls fail while it holds part of a handshake message, or
/// fail to parse at all, fail the handshake with an error, never a panic: the alert is
/// asked for once, with the bytes rustls holds.
#[test]
fn a_malformed_server_handshake_fails_without_panicking() {
    // A ServerHello whose header declares 256 bytes, of which 4 come in its record.
    let cut_hello: &[u8] = &[22, 3, 3, 0, 8, 2, 0, 1, 0, 3, 3, 0, 0];
    let cases: [(&str, Vec<u8>); 5] = [
        (
            "a message past the limit",
            vec![0x16, 3, 3, 0, 5, b'h', b'e', b'l', b'l', b'o'],
        ),
        (
            "a ServerHello past 64 KiB",
            vec![22, 3, 3, 0, 8, 2, 1, 0, 0, 3, 3, 0, 0],
        ),
        (
            "a cut ServerHello, then an alert",
            [cut_hello, &[21, 3, 3, 0, 2, 2, 40]].concat(),
        ),
        (
            "a cut ServerHello, then change_cipher_spec",
            [cut_hello, &[20, 3, 3, 0, 1, 1]].concat(),
        ),
        (
            "garbage in a handshake record",
            vec![22, 3, 3, 0, 4, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (name, bytes) in cases {
        let mut session = client(Pki::shared().client(), None);
        let mut socket = io::Cursor::new(bytes);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session.read(&mut [0; 64], &mut socket)
        }));
        let Ok(result) = result else {
            panic!("{name}: the session panicked");
        };
        let err = result.expect_err(name);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{name}: {err}");
    }
}

/// Sealed bytes of a burst, once sent, give their buffer back: the session doesn't keep
/// the burst's size for its life. A buffer below the bound is kept, so a steady stream
/// reuses it.
#[test]
fn a_sent_burst_gives_its_buffer_back() {
    let mut link = Link::new(Pki::shared().server(&[]), usize::MAX);
    let small = pattern(1_000, 3);
    link.client.write(&small).unwrap();
    let mut wire = Vec::new();
    link.client.flush(&mut wire).unwrap();
    let kept = link.client.outgoing.capacity();
    assert!(kept > 0 && kept <= MAX_KEPT_OUTGOING, "{kept}");
    let burst = pattern(2 * MAX_KEPT_OUTGOING, 4);
    link.client.write(&burst).unwrap();
    assert!(link.client.outgoing.capacity() > MAX_KEPT_OUTGOING);
    link.client.flush(&mut wire).unwrap();
    assert!(link.client.outgoing.is_empty());
    assert!(link.client.outgoing.capacity() <= MAX_KEPT_OUTGOING);
}
