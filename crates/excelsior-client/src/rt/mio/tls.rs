//! TLS over TCP, for a [`MioRuntime`](super::MioRuntime): [`TlsConnector`] opens each
//! connection with a TLS 1.3 handshake, and [`TlsStream`] encrypts what the IO thread
//! writes and decrypts what it reads, in user space, on any kernel.
//!
//! rustls runs the handshake and keeps the key schedule; once the handshake is over, the
//! stream seals and opens the records itself, with aws-lc-rs, in a 128 KiB buffer of its
//! own: a socket read takes up to 128 KiB, each record is decrypted in place, and its
//! content is copied straight into the frame it belongs to. Nothing is allocated per
//! record. The server's key updates are followed, and the client's own key is updated
//! before its cipher's limit.
//!
//! AES-GCM is aws-lc's, which picks its code at runtime: VAES with AVX-512 where the CPU
//! has both, AES-NI otherwise. Built small (`opt-level = "s"` or `"z"`,
//! `AWS_LC_SYS_SMALL`) or without assembly (`AWS_LC_SYS_NO_ASM`), aws-lc leaves its
//! AVX-512 code out. The client offers AES-128-GCM first, the fastest of TLS 1.3's
//! ciphers wherever AES has hardware, then AES-256-GCM, then ChaCha20-Poly1305.
//!
//! The server's certificate is checked against the name the server was connected by
//! (`client.connect("excelsior.example.com:10443")`), which is also sent as its server
//! name (SNI), so a server holding several certificates presents the right one. A server
//! connected by IP address gets no server name, and its certificate must name that
//! address. [`TlsConnectorBuilder::server_name`] fixes the name instead, whatever address
//! is dialed: connect to `10.0.0.5:10443` and check a certificate for
//! `excelsior.example.com`.
//!
//! [`TlsConnector::new`] trusts the operating system's certificate store. A
//! [`TlsConnector::builder`] starts trusting nothing, and is given its authorities:
//! [`TlsConnectorBuilder::native_roots`] for the system's store,
//! [`TlsConnectorBuilder::ca_file`] for a PEM file of a private authority or a self-signed
//! certificate, or both.

mod record;
mod session;

use std::{
    fmt, fs,
    io::{self, Read, Write},
    net::Shutdown,
    path::{Path, PathBuf},
    sync::Arc,
};

use mio::{Interest, Registry, Token, event::Source, net::TcpStream};
use rustls::{
    ClientConfig, RootCertStore,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{
        CertificateDer, InvalidDnsNameError, ServerName,
        pem::{self, PemObject},
    },
    version::TLS13,
};
use thiserror::Error;

use self::session::TlsSession;
use super::{Connector, MioStream, TcpConnector, TransportIO};
use crate::rt::Target;

/// Why a [`TlsConnector`] couldn't be built.
#[derive(Debug, Error)]
pub enum TlsError {
    /// A CA file can't be read.
    #[error("can't read the CA file {}: {source}", path.display())]
    ReadCaFile {
        /// The file.
        path: PathBuf,
        /// Why.
        source: io::Error,
    },
    /// A CA file isn't valid PEM.
    #[error("the CA file {} isn't valid PEM: {source}", path.display())]
    CaFilePem {
        /// The file.
        path: PathBuf,
        /// Why.
        source: pem::Error,
    },
    /// A CA file holds no certificate.
    #[error("the CA file {} holds no certificate", path.display())]
    EmptyCaFile {
        /// The file.
        path: PathBuf,
    },
    /// A certificate of a CA file can't be trusted: it isn't one, or is malformed.
    #[error("a certificate of the CA file {} can't be trusted: {source}", path.display())]
    BadCaCertificate {
        /// The file.
        path: PathBuf,
        /// rustls's reason.
        source: rustls::Error,
    },
    /// Nothing is trusted: neither [`TlsConnectorBuilder::native_roots`] nor
    /// [`TlsConnectorBuilder::ca_file`] was called, or the system's store holds no
    /// certificate. No server could be connected to.
    #[error(
        "no certificate authority to trust: {}",
        if *.native_roots {
            "the system's certificate store is empty, and no CA file is given"
        } else {
            "call native_roots() for the system's store, or ca_file() for a PEM file"
        }
    )]
    NoRoots {
        /// Whether the system's store was read.
        native_roots: bool,
    },
    /// The name given to [`TlsConnectorBuilder::server_name`] is neither a DNS name nor an
    /// IP address.
    #[error("{name:?} is no server name to check a certificate against: {source}")]
    InvalidServerName {
        /// The name.
        name: String,
        /// Why.
        source: InvalidDnsNameError,
    },
    /// rustls can't be configured.
    #[error("configuring TLS: {0}")]
    Config(rustls::Error),
}

/// Opens TLS connections over TCP: the transport of a [`MioRuntime`](super::MioRuntime)
/// whose server listens for TLS.
///
/// # Examples
///
/// ```ignore
/// let connector = TlsConnector::builder()
///     .native_roots() // the system's store
///     .ca_file("/etc/excelsior/ca.pem") // and a private authority
///     .build()?;
/// let client = Client::builder().start(MioRuntime::new(connector))?;
/// let connection = client.connect("excelsior.example.com:10443").await?;
/// ```
#[derive(Clone)]
pub struct TlsConnector {
    /// Opens the TCP connections.
    net: TcpConnector,
    /// rustls's configuration: the trusted authorities, TLS 1.3.
    config: Arc<ClientConfig>,
    /// The name every certificate is checked against and sent as SNI, whatever address is
    /// dialed; [`None`] takes it from the address.
    server_name: Option<ServerName<'static>>,
    /// The records a sending key seals before the client updates it, below the cipher's
    /// own limit; [`None`] keeps the cipher's. Set only by tests (`test-tools`).
    record_limit: Option<u64>,
}

impl fmt::Debug for TlsConnector {
    /// Shows the TCP settings; rustls's configuration has no useful `Debug`.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnector")
            .field("net", &self.net)
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl TlsConnector {
    /// Returns a builder trusting nothing yet: give it
    /// [`native_roots`](TlsConnectorBuilder::native_roots),
    /// [`ca_file`](TlsConnectorBuilder::ca_file), or both. TCP sockets are as
    /// [`TcpConnector::new`] makes them.
    ///
    /// # Returns
    ///
    /// The [`TlsConnectorBuilder`].
    pub fn builder() -> TlsConnectorBuilder {
        TlsConnectorBuilder {
            net: TcpConnector::new(),
            native_roots: false,
            ca_files: Vec::new(),
            server_name: None,
            record_limit: None,
        }
    }

    /// Returns a connector trusting the system's certificate store, with the default TCP
    /// settings: `builder().native_roots().build()`.
    ///
    /// # Returns
    ///
    /// The connector.
    ///
    /// # Errors
    ///
    /// [`TlsError::NoRoots`] if the system's store holds no certificate.
    pub fn new() -> Result<Self, TlsError> {
        Self::builder().native_roots().build()
    }

    /// Returns a connector with a rustls configuration of the application's own: its
    /// trust, its client certificate, its cipher suites. It must allow TLS 1.3, and
    /// its cipher suites must be TLS 1.3's: the stream does the records itself, so the
    /// connector turns on `enable_secret_extraction`, which hands it the keys.
    ///
    /// # Arguments
    ///
    /// * `net` - Opens the TCP connections.
    /// * `config` - rustls's configuration.
    ///
    /// # Returns
    ///
    /// The connector.
    pub fn with_config(net: TcpConnector, config: Arc<ClientConfig>) -> Self {
        let mut config = Arc::unwrap_or_clone(config);
        config.enable_secret_extraction = true;
        Self {
            net,
            config: Arc::new(config),
            server_name: None,
            record_limit: None,
        }
    }
}

/// Builds a [`TlsConnector`].
///
/// # Examples
///
/// ```ignore
/// // A private authority only, and a 64 MiB receive buffer.
/// let connector = TlsConnector::builder()
///     .ca_file("/etc/excelsior/ca.pem")
///     .net(TcpConnector::new().recv_buffer(Some(ByteSize::mib(64))))
///     .build()?;
///
/// // Dial an address, and check the certificate against a name.
/// let connector = TlsConnector::builder()
///     .ca_file("/etc/excelsior/ca.pem")
///     .server_name("excelsior.example.com")
///     .build()?;
/// let client = Client::builder().start(MioRuntime::new(connector))?;
/// let connection = client.connect("10.0.0.5:10443").await?;
/// ```
#[derive(Debug, Clone)]
pub struct TlsConnectorBuilder {
    /// Opens the TCP connections.
    net: TcpConnector,
    /// Whether the system's store is trusted.
    native_roots: bool,
    /// PEM files of authorities to trust.
    ca_files: Vec<PathBuf>,
    /// The name to check every certificate against, whatever address is dialed; [`None`]
    /// takes it from the address.
    server_name: Option<String>,
    /// The records a sending key seals before the client updates it; [`None`] keeps the
    /// cipher's limit.
    record_limit: Option<u64>,
}

impl TlsConnectorBuilder {
    /// Sets how the TCP connections are opened, such as their receive buffer.
    ///
    /// # Arguments
    ///
    /// * `net` - The TCP connector.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn net(mut self, net: TcpConnector) -> Self {
        self.net = net;
        self
    }

    /// Trusts the operating system's certificate store (on Linux, the distribution's
    /// bundle under `/etc/ssl`, as `rustls-native-certs` finds it; `SSL_CERT_FILE` and
    /// `SSL_CERT_DIR` point it elsewhere). Read by [`build`](Self::build).
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn native_roots(mut self) -> Self {
        self.native_roots = true;
        self
    }

    /// Trusts the certificate authorities of a PEM file: a private authority, or a
    /// server's self-signed certificate. Read by [`build`](Self::build). May be called
    /// more than once.
    ///
    /// # Arguments
    ///
    /// * `path` - The file: one certificate or more.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_files.push(path.into());
        self
    }

    /// Checks every server's certificate against `name`, and sends it as the server name
    /// (SNI), whatever address the client connects to: the address is only dialed. For a
    /// server reached by an address its certificate doesn't name, such as its IP address
    /// when the certificate names `excelsior.example.com`. An IP address given as `name`
    /// sends no server name, and the certificate must name that address. Read by
    /// [`build`](Self::build).
    ///
    /// # Arguments
    ///
    /// * `name` - A DNS name, or an IP address.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    /// Makes the client update its sending key after `records` records, rather than at
    /// its cipher's limit (2^24 records for AES-GCM): for tests of key updates only,
    /// behind the `test-tools` feature.
    ///
    /// The opening and the `Join` go out under the first key, and the server refuses a
    /// key update before the join is over: the limit must cover the opening's record and
    /// every record of the `Join`, one per 16 KiB of it (3 for a `Join` under 16 KiB, 18
    /// for one of 256 KiB), or the join fails. With 3, the client updates its key before every second record
    /// after the `Join`.
    ///
    /// # Arguments
    ///
    /// * `records` - The records per key; a limit above the cipher's keeps the cipher's.
    ///
    /// # Returns
    ///
    /// The builder.
    #[cfg(feature = "test-tools")]
    pub fn record_limit(mut self, records: u64) -> Self {
        self.record_limit = Some(records);
        self
    }

    /// Reads the trusted certificates and builds the connector.
    ///
    /// A certificate of the system's store that can't be parsed is skipped, with a
    /// warning, as a browser does; one of a CA file fails the build.
    ///
    /// # Returns
    ///
    /// The [`TlsConnector`].
    ///
    /// # Errors
    ///
    /// [`TlsError::ReadCaFile`], [`TlsError::CaFilePem`], [`TlsError::EmptyCaFile`] or
    /// [`TlsError::BadCaCertificate`] for a CA file; [`TlsError::NoRoots`] if nothing is
    /// trusted; [`TlsError::InvalidServerName`] for a
    /// [`server_name`](Self::server_name) that is neither a DNS name nor an IP address;
    /// [`TlsError::Config`] if rustls can't be configured.
    pub fn build(self) -> Result<TlsConnector, TlsError> {
        let server_name = self
            .server_name
            .map(|name| {
                ServerName::try_from(name.clone())
                    .map_err(|source| TlsError::InvalidServerName { name, source })
            })
            .transpose()?;
        let mut roots = RootCertStore::empty();
        if self.native_roots {
            let native = rustls_native_certs::load_native_certs();
            for err in &native.errors {
                log::warn!("reading the system's certificate store: {err}");
            }
            let (added, skipped) = roots.add_parsable_certificates(native.certs);
            if skipped > 0 {
                log::warn!(
                    "skipped {skipped} certificates of the system's store that can't be \
                     parsed ({added} trusted)"
                );
            }
        }
        for path in &self.ca_files {
            add_ca_file(&mut roots, path)?;
        }
        if roots.is_empty() {
            return Err(TlsError::NoRoots {
                native_roots: self.native_roots,
            });
        }
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&TLS13])
            .map_err(TlsError::Config)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // The stream takes the keys once the handshake is over, for its own records.
        config.enable_secret_extraction = true;
        Ok(TlsConnector {
            net: self.net,
            config: Arc::new(config),
            server_name,
            record_limit: self.record_limit,
        })
    }
}

/// Returns aws-lc-rs's provider, its TLS 1.3 cipher suites in the order the client
/// offers them: AES-128-GCM, about a sixth faster than AES-256-GCM (10 AES rounds
/// against 14), then AES-256-GCM, then ChaCha20-Poly1305. A server that honors the
/// client's order picks AES-128-GCM; excelsior's server takes AES-128-GCM only.
///
/// # Returns
///
/// The provider.
fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Trusts every certificate of a PEM file.
///
/// # Arguments
///
/// * `roots` - The store.
/// * `path` - The file.
///
/// # Returns
///
/// `Ok(())` once every certificate is added.
///
/// # Errors
///
/// [`TlsError::ReadCaFile`], [`TlsError::CaFilePem`], [`TlsError::EmptyCaFile`] or
/// [`TlsError::BadCaCertificate`].
fn add_ca_file(roots: &mut RootCertStore, path: &Path) -> Result<(), TlsError> {
    let bytes = fs::read(path).map_err(|source| TlsError::ReadCaFile {
        path: path.to_owned(),
        source,
    })?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| TlsError::CaFilePem {
            path: path.to_owned(),
            source,
        })?;
    if certs.is_empty() {
        return Err(TlsError::EmptyCaFile {
            path: path.to_owned(),
        });
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|source| TlsError::BadCaCertificate {
                path: path.to_owned(),
                source,
            })?;
    }
    Ok(())
}

impl Connector for TlsConnector {
    type IO = TlsStream;

    /// Starts a nonblocking TCP connect to `target`, with the TLS client's hello queued:
    /// it goes out once the socket connects, at the IO thread's first flush. The
    /// certificate is checked against the connector's
    /// [`server_name`](TlsConnectorBuilder::server_name) if it has one, otherwise against
    /// the name `target` was resolved from, or its IP address.
    ///
    /// # Arguments
    ///
    /// * `target` - An IP address, with the name it was resolved from if any.
    ///
    /// # Returns
    ///
    /// The connecting stream.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a Unix socket, which carries no TLS, or for a
    /// name that isn't a valid DNS name; otherwise the error of the TCP connect, or of
    /// rustls starting the handshake.
    fn connect(&mut self, target: Target<'_>) -> io::Result<TlsStream> {
        let Target::Inet { addr, name } = target else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS runs over TCP, not a Unix socket",
            ));
        };
        let server_name = match (&self.server_name, name) {
            (Some(fixed), _) => fixed.clone(),
            (None, Some(name)) => ServerName::try_from(name.to_owned()).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{name:?} is no DNS name to check a certificate against: {err}"),
                )
            })?,
            // Connected by IP address: no server name is sent, and the certificate must
            // name the address.
            (None, None) => ServerName::IpAddress(addr.ip().into()),
        };
        // The IO thread writes the opening before the handshake is over; the session holds
        // it until then.
        let session = TlsSession::new(Arc::clone(&self.config), server_name, self.record_limit)?;
        let MioStream::Tcp(socket) = self.net.connect(target)? else {
            unreachable!("an IP address connects over TCP");
        };
        Ok(TlsStream { session, socket })
    }
}

/// A [`TlsConnector`]'s stream: a TLS 1.3 client session over a TCP socket.
///
/// # Examples
///
/// ```ignore
/// let stream = TlsConnector::new()?.connect(Target::Inet { addr, name: Some("x.test") })?;
/// ```
pub struct TlsStream {
    /// The session: the handshake, then the records.
    session: TlsSession,
    /// The TCP socket.
    socket: TcpStream,
}

impl fmt::Debug for TlsStream {
    /// Shows the socket, and whether the handshake is over.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("socket", &self.socket)
            .field("handshaking", &self.session.is_handshaking())
            .finish()
    }
}

impl Read for TlsStream {
    /// Reads decrypted bytes: those the stream holds, else the socket's next records,
    /// handshake ones included.
    ///
    /// # Arguments
    ///
    /// * `buf` - Where to read.
    ///
    /// # Returns
    ///
    /// The bytes read; 0 once the server sent its `close_notify`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] when the socket has nothing more;
    /// [`io::ErrorKind::InvalidData`] for TLS the session refuses (a certificate it
    /// doesn't trust, a record that doesn't decrypt), after queueing the alert saying
    /// why when the handshake failed; [`io::ErrorKind::UnexpectedEof`] for a TCP end
    /// without a `close_notify`; or the socket's error.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.session.read(buf, &mut self.socket)
    }
}

impl Write for TlsStream {
    /// Takes plaintext: encrypted at once, or held until the handshake is over.
    ///
    /// # Arguments
    ///
    /// * `buf` - The plaintext.
    ///
    /// # Returns
    ///
    /// All of it: the buffer is unbounded.
    ///
    /// # Errors
    ///
    /// After the `close_notify`, or once the session failed.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.session.write(buf)
    }

    /// Writes the records waiting to the socket.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every record is in the socket and the handshake is over: until
    /// then, nothing written has left as application data.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] while the socket has no room, or while the handshake
    /// waits for the server; the socket's error otherwise.
    fn flush(&mut self) -> io::Result<()> {
        self.session.flush(&mut self.socket)
    }
}

impl Source for TlsStream {
    /// Registers the socket.
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.register(registry, token, interests)
    }

    /// Registers the socket again.
    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.reregister(registry, token, interests)
    }

    /// Deregisters the socket.
    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.socket.deregister(registry)
    }
}

impl TransportIO for TlsStream {
    /// Sends a `close_notify`, then shuts the socket's sending side down: the server
    /// reads the end of the client's stream as clean.
    ///
    /// # Returns
    ///
    /// `Ok(())` once shut down.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] while the socket has no room for the alert; the
    /// socket's error otherwise.
    fn shutdown_write(&mut self) -> io::Result<()> {
        self.session.send_close_notify()?;
        self.flush()?;
        self.socket.shutdown(Shutdown::Write)
    }

    /// Returns whether records wait to be sent: after a read, the handshake's next
    /// flight, an alert, or the answer to the server's key update.
    ///
    /// # Returns
    ///
    /// `true` if the IO thread should flush.
    fn wants_flush(&self) -> bool {
        self.session.wants_flush()
    }

    /// Makes the socket's close a reset: no `close_notify`, as for any TCP socket the
    /// application leaves.
    fn reset_on_close(&mut self) {
        self.socket.reset_on_close();
    }
}

#[cfg(test)]
mod tests;
