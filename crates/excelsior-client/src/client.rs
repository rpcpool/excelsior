//! What outlives a connection: [`Client`], built by [`ClientBuilder`], opens
//! connections, one at a time or several at once, and again after one ends.

use std::{fmt, future::Future, io, num::NonZeroUsize, sync::Arc};

use excelsior_proto::{ClientMessageEncoder, ProstEncoder};
use excelsior_wire::{
    PREAMBLE, PROTOCOL_VERSION,
    hello::{Hello, MAX_CLIENT_NAME, MAX_TOKEN},
};
use zeroize::Zeroizing;

use crate::{
    addr::{InvalidAddress, ServerAddr, ToServerAddr},
    connection::Connection,
    error::{ConnectError, StartError},
    metrics::ClientMetrics,
    rt::{
        OwnedTarget, Runtime,
        mio::io_thread::{self, DriverHandle, Opening},
    },
    session::resolve,
};

/// How many frames a connection's runtime holds for its receiver unless told otherwise.
///
/// Enough to ride out a receiver's pauses at a fast stream's rate: while the queue is
/// full the runtime stops reading the socket, and a session that stays behind is ended
/// by the server. The receiver learns of that end only after the frames queued before
/// it: a slow receiver can work through minutes of stale events first.
pub const DEFAULT_RECEIVE_QUEUE: usize = 8192;

/// The name every client of this library gives the server: this library, its version and
/// its language, as `excelsior-client/0.1.0 (rust)`. The form is an HTTP `User-Agent`'s
/// (RFC 9110): a product and its version, then a comment.
///
/// It can't be changed: the server's operators read it to know which client, and which
/// version of it, a connection came from. Another client, another library or language,
/// sends a name of its own.
pub const CLIENT_NAME: &str = concat!(
    env!("CARGO_PKG_NAME"),
    "/",
    env!("CARGO_PKG_VERSION"),
    " (rust)"
);

// The name always fits the hello frame, so starting a client never fails over it.
const _: () = assert!(CLIENT_NAME.len() <= MAX_CLIENT_NAME);

/// What [`ClientBuilder::token`] takes: a token, or `Option<String>` for one that may be
/// absent.
///
/// `Option<String>` is the only `Option` it takes, so a bare `None` needs no type.
pub trait IntoToken {
    /// Returns the token, if any.
    ///
    /// # Returns
    ///
    /// The token, or `None` for no token.
    fn into_token(self) -> Option<String>;
}

impl IntoToken for &str {
    /// Copies the token.
    ///
    /// # Returns
    ///
    /// The token.
    fn into_token(self) -> Option<String> {
        Some(self.to_owned())
    }
}

impl IntoToken for String {
    /// Takes the token.
    ///
    /// # Returns
    ///
    /// The token.
    fn into_token(self) -> Option<String> {
        Some(self)
    }
}

impl IntoToken for &String {
    /// Copies the token.
    ///
    /// # Returns
    ///
    /// The token.
    fn into_token(self) -> Option<String> {
        Some(self.clone())
    }
}

impl IntoToken for Option<String> {
    /// Takes the token, if any.
    ///
    /// # Returns
    ///
    /// The token, or `None`.
    fn into_token(self) -> Option<String> {
        self
    }
}

/// Builds a [`Client`]: the token its connections present, how many frames each
/// receiver queues and, rarely, the encoder they use. Every client names itself
/// [`CLIENT_NAME`], which can't be changed:
///
/// ```compile_fail,E0599
/// let _ = excelsior_client::Client::builder().client_name("my-indexer");
/// ```
///
/// `E` is the message encoder; the default suits almost every client, and the started
/// [`Client`] doesn't carry it. The memory payloads are read into is chosen per
/// connection, with [`Connection::join_with`].
///
/// # Examples
///
/// ```ignore
/// let client = Client::builder()
///     .token(std::env::var("EXCELSIOR_TOKEN").ok())
///     .start(MioRuntime::default())?;
/// ```
pub struct ClientBuilder<E = ProstEncoder> {
    /// The auth token, if any; without one the hello carries an empty token. Wiped when
    /// dropped.
    token: Option<Zeroizing<String>>,
    /// The frames a connection's runtime holds for its receiver at most.
    receive_queue: NonZeroUsize,
    /// Encodes what the client sends.
    encoder: E,
}

impl<E: fmt::Debug> fmt::Debug for ClientBuilder<E> {
    /// Shows the settings, and whether a token is set, never the token itself.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("receive_queue", &self.receive_queue)
            .field("encoder", &self.encoder)
            .finish()
    }
}

impl ClientBuilder {
    /// Returns a builder with the defaults: no token, [`DEFAULT_RECEIVE_QUEUE`] frames per
    /// receiver, prost encoding.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn new() -> Self {
        Self {
            token: None,
            receive_queue: NonZeroUsize::new(DEFAULT_RECEIVE_QUEUE)
                .expect("the default queue isn't empty"),
            encoder: ProstEncoder,
        }
    }
}

impl Default for ClientBuilder {
    /// As [`ClientBuilder::new`].
    ///
    /// # Returns
    ///
    /// The builder.
    fn default() -> Self {
        Self::new()
    }
}

impl<E> ClientBuilder<E> {
    /// Sets the auth token, or clears it with `None`. Without one, the hello carries an
    /// empty token, which a server that doesn't authenticate accepts; an empty token is the
    /// same as none.
    ///
    /// # Arguments
    ///
    /// * `token` - At most 128 bytes: a `&str` or a `String`, or an `Option<String>`, such
    ///   as `None` or a token that may not be configured.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn token(mut self, token: impl IntoToken) -> Self {
        self.token = token.into_token().map(Zeroizing::new);
        self
    }

    /// Sets how many frames a connection's runtime holds for its receiver, instead of
    /// [`DEFAULT_RECEIVE_QUEUE`]. A receiver that falls that far behind stops the runtime
    /// reading its connection until it catches up; the server's buffers then fill, and
    /// the server ends a session that stays behind. The end comes after every frame
    /// queued before it, so the larger the queue, the longer a slow receiver works on
    /// stale events before it learns the session is over.
    ///
    /// The queue counts frames, not bytes: a receiver that stops holds up to `frames`
    /// events in memory, each up to 16 MiB. Subscribing to large accounts, size it so
    /// that many of them fit in memory.
    ///
    /// # Arguments
    ///
    /// * `frames` - The frames held at most, rounded up to a power of two.
    ///
    /// # Returns
    ///
    /// The builder.
    pub fn receive_queue(mut self, frames: NonZeroUsize) -> Self {
        self.receive_queue = frames;
        self
    }

    /// Encodes what the client sends with `encoder` instead of prost.
    ///
    /// # Arguments
    ///
    /// * `encoder` - Must produce the schema's protobuf encoding.
    ///
    /// # Returns
    ///
    /// The builder, with the new encoder's type.
    pub fn encoder<F: ClientMessageEncoder>(self, encoder: F) -> ClientBuilder<F> {
        ClientBuilder {
            token: self.token,
            receive_queue: self.receive_queue,
            encoder,
        }
    }
}

impl<E> ClientBuilder<E>
where
    E: ClientMessageEncoder + Send + 'static,
{
    /// Starts the client on `runtime`. Nothing connects until [`Client::connect`].
    ///
    /// # Arguments
    ///
    /// * `runtime` - Where the connections run, and over which transport:
    ///   [`MioRuntime`](crate::MioRuntime).
    ///
    /// # Returns
    ///
    /// The running [`Client`], the same type whichever runtime it runs on.
    ///
    /// # Errors
    ///
    /// Returns [`StartError::TokenTooLong`] past the hello frame's limit, or
    /// [`StartError::Spawn`] if a [`MioRuntime`](crate::MioRuntime)'s IO thread can't
    /// start.
    pub fn start(self, runtime: impl Runtime) -> Result<Client, StartError> {
        let token = self.token.as_ref().map_or("", |token| token.as_str());
        if token.len() > MAX_TOKEN {
            return Err(StartError::TokenTooLong {
                len: token.len(),
                max: MAX_TOKEN,
            });
        }
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION,
            token,
            client_name: CLIENT_NAME,
        };
        // It holds the token: wiped when the client and its last connection are gone.
        let mut opening = Zeroizing::new(vec![0; PREAMBLE.len() + hello.frame_len()]);
        opening[..PREAMBLE.len()].copy_from_slice(&PREAMBLE);
        hello
            .encode(&mut opening[PREAMBLE.len()..])
            .expect("the name fits, asserted at compile time, and the token, checked above");
        let driver = runtime.launch(self.encoder).map_err(StartError::Spawn)?;
        Ok(Client {
            driver,
            opening: Arc::new(opening),
            receive_queue: self.receive_queue.get(),
        })
    }
}

/// Opens connections to excelsior servers: one at a time or several at once, to one
/// server or more, and again after one ends.
///
/// Its runtime runs until the client and every connection it opened are dropped.
///
/// # Examples
///
/// ```ignore
/// let client = Client::builder().start(MioRuntime::default())?;
/// let subscription = Subscription::every([Kind::BlockMeta]);
/// let mut messages = Vec::with_capacity(64);
///
/// // Reconnecting is a loop: a session that ends is replaced by a new connection.
/// loop {
///     let connection = client.connect(addr).await?;
///     let (_sender, mut receiver) = connection.join(subscription.clone()).await?;
///     while receiver.recv_into_extend(&mut messages, 64).await.is_ok() {
///         for message in messages.drain(..) {
///             handle_message(message);
///         }
///     }
/// }
/// ```
pub struct Client {
    /// The runtime's IO thread, which every connection runs on.
    driver: Arc<DriverHandle>,
    /// What every connection sends first: the preamble and the hello, with the token.
    opening: Arc<Opening>,
    /// The frames a connection's runtime holds for its receiver at most.
    receive_queue: usize,
}

impl fmt::Debug for Client {
    /// Prints nothing of the runtime or the encoder, which needn't print.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Returns a builder, to name the client and start it.
    ///
    /// # Returns
    ///
    /// A [`ClientBuilder`] with the defaults.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Opens a connection to the server at `addr`, and sends its preamble and hello.
    ///
    /// `addr` is anything [`ToServerAddr`] takes: `"10.0.0.5:7700"`, `"[::1]:7700"`,
    /// `"server.example.com:7700"`, `("server.example.com", 7700)`,
    /// `"unix:/run/excelsior.sock"`, a [`SocketAddr`](std::net::SocketAddr), a
    /// [`Path`](std::path::Path). It is read here, on the caller's thread. A name is
    /// resolved on a thread of its own, never the caller's, and its addresses are tried in
    /// turn until one connects.
    ///
    /// The [`Connection`] must then [`join`](Connection::join) within the server's join
    /// timeout (5 s by default, set by the server's operator), or the server refuses it.
    ///
    /// # Arguments
    ///
    /// * `addr` - The server's address.
    ///
    /// # Returns
    ///
    /// A future of the [`Connection`], resolved once the transport is connected.
    ///
    /// # Errors
    ///
    /// The future returns [`ConnectError::InvalidAddress`] if `addr` is a string that
    /// names no address, [`ConnectError::Resolve`] if a name doesn't resolve,
    /// [`ConnectError::TooManyConnections`] if the client holds its runtime's limit
    /// already ([`DEFAULT_MAX_CONNECTIONS`](crate::DEFAULT_MAX_CONNECTIONS) unless set), or
    /// [`ConnectError::Io`] if
    /// none of its addresses connects.
    #[allow(
        clippy::manual_async_fn,
        reason = "the signature promises Send, so the future can be spawned; an async fn can't"
    )]
    pub fn connect(
        &self,
        addr: impl ToServerAddr,
    ) -> impl Future<Output = Result<Connection, ConnectError>> + Send + '_ {
        // Read now, so the future owns a `ServerAddr` whatever the caller passed.
        let addr = addr.to_server_addr();
        async move {
            let outcome = self.open(addr).await;
            self.driver.driver().counters().count_connect(&outcome);
            outcome
        }
    }

    /// Returns the client's metrics: what its runtime counts, to register with an
    /// OpenTelemetry meter or read at once.
    ///
    /// # Returns
    ///
    /// The [`ClientMetrics`], which outlive the client.
    pub fn metrics(&self) -> ClientMetrics {
        ClientMetrics::new(Arc::clone(self.driver.driver()))
    }

    /// Opens a connection to the first of an address's targets that connects.
    ///
    /// # Arguments
    ///
    /// * `addr` - The address, as [`ToServerAddr`] read it.
    ///
    /// # Returns
    ///
    /// The [`Connection`].
    ///
    /// # Errors
    ///
    /// As [`Client::connect`].
    async fn open(
        &self,
        addr: Result<ServerAddr, InvalidAddress>,
    ) -> Result<Connection, ConnectError> {
        let targets = match addr? {
            ServerAddr::Socket(addr) => vec![OwnedTarget::Inet { addr, name: None }],
            ServerAddr::Unix(path) => vec![OwnedTarget::Unix(path)],
            ServerAddr::Host { name, port } => {
                let name: Arc<str> = name.into();
                resolve(Arc::clone(&name), port)
                    .await
                    .map_err(ConnectError::Resolve)?
                    .into_iter()
                    .map(|addr| OwnedTarget::Inet {
                        addr,
                        name: Some(Arc::clone(&name)),
                    })
                    .collect()
            }
        };
        let mut last = None;
        for target in targets {
            match io_thread::connect(&self.driver, target, Arc::clone(&self.opening)).await {
                Ok((conn, outbound)) => {
                    return Ok(Connection::new(conn, outbound, self.receive_queue));
                }
                Err(ConnectError::Io(e)) => last = Some(e),
                Err(other) => return Err(other),
            }
        }
        Err(ConnectError::Io(
            last.unwrap_or_else(|| io::ErrorKind::NotFound.into()),
        ))
    }
}
