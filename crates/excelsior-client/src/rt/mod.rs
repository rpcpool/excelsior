//! Where a client's connections run: [`Runtime`], and what every runtime shares, the
//! address a connector connects to ([`Target`]).
//!
//! * [`mio`]: [`MioRuntime`](mio::MioRuntime), an IO thread of the client's own, around a
//!   `mio::Poll`, over a transport a [`Connector`](mio::Connector) opens
//!   ([`TcpConnector`](mio::TcpConnector) for TCP and Unix sockets).

pub mod mio;

use std::{io, net::SocketAddr, path::Path, sync::Arc};

/// What a connector connects to: the server's address, resolved.
///
/// # Examples
///
/// ```ignore
/// // What a TLS connector does with it: the name is the certificate's to check.
/// fn connect(&mut self, target: Target<'_>) -> io::Result<Self::IO> {
///     match target {
///         Target::Inet { addr, name } => self.tls_connect(addr, name.unwrap_or_default()),
///         Target::Unix(path) => self.unix_connect(path),
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// An IP address and port.
    Inet {
        /// The address.
        addr: SocketAddr,
        /// The name it was resolved from, when the server was named by one: what TLS
        /// would check the server's certificate against.
        name: Option<&'a str>,
    },
    /// A Unix socket's path.
    Unix(&'a Path),
}

/// A [`Target`] that owns its name or path, so it can move to the IO thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnedTarget {
    /// An IP address and port, and the name it was resolved from.
    Inet {
        /// The address.
        addr: SocketAddr,
        /// The name, if the server was named by one.
        name: Option<Arc<str>>,
    },
    /// A Unix socket's path.
    Unix(std::path::PathBuf),
}

impl OwnedTarget {
    /// Borrows it as a [`Target`].
    ///
    /// # Returns
    ///
    /// The [`Target`].
    pub(crate) fn as_target(&self) -> Target<'_> {
        match self {
            Self::Inet { addr, name } => Target::Inet {
                addr: *addr,
                name: name.as_deref(),
            },
            Self::Unix(path) => Target::Unix(path),
        }
    }
}

/// Where a client's connections run: [`MioRuntime`](mio::MioRuntime). Sealed: the
/// client drives what it implements.
pub trait Runtime: sealed::Sealed {}

/// Keeps [`Runtime`] implemented by this crate's runtimes only.
pub(crate) mod sealed {
    use super::*;

    /// The supertrait only this crate implements: how the client starts a runtime.
    pub trait Sealed {
        /// Starts the runtime, with the encoder for what its connections send.
        ///
        /// # Arguments
        ///
        /// * `encoder` - Encodes the connections' messages, on the runtime.
        ///
        /// # Returns
        ///
        /// The client's handle on the runtime.
        ///
        /// # Errors
        ///
        /// The error starting it: an IO thread that can't be spawned or pinned.
        fn launch<E>(self, encoder: E) -> io::Result<Arc<super::mio::io_thread::DriverHandle>>
        where
            E: excelsior_proto::ClientMessageEncoder + Send + 'static;
    }
}
