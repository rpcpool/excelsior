//! Where a server is: [`ServerAddr`], and [`ToServerAddr`], what
//! [`Client::connect`](crate::Client::connect) takes to name one.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};

use thiserror::Error;

/// A server's address: an IP address and port, a name and port to resolve, or a Unix
/// socket.
///
/// # Examples
///
/// ```ignore
/// let addr: ServerAddr = "server.example.com:7700".parse()?;
/// assert_eq!(addr, ServerAddr::Host { name: "server.example.com".into(), port: 7700 });
/// assert_eq!(addr.to_string(), "server.example.com:7700");
///
/// let unix: ServerAddr = "unix:/run/excelsior.sock".parse()?;
/// assert_eq!(unix, ServerAddr::Unix("/run/excelsior.sock".into()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ServerAddr {
    /// An IP address and a port.
    Socket(SocketAddr),
    /// A name and a port: the name is resolved when connecting, and each of its addresses
    /// is tried in turn.
    Host {
        /// The name.
        name: String,
        /// The port.
        port: u16,
    },
    /// A Unix socket's path.
    Unix(PathBuf),
}

/// A string that names no server address, and why.
///
/// # Examples
///
/// ```ignore
/// let err = "server.example.com".parse::<ServerAddr>().unwrap_err();
/// assert_eq!(err.to_string(), "invalid server address \"server.example.com\": no port");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid server address {input:?}: {reason}")]
pub struct InvalidAddress {
    /// The string.
    input: String,
    /// Why it names nothing.
    reason: &'static str,
}

impl InvalidAddress {
    /// Returns the string that was refused.
    ///
    /// # Returns
    ///
    /// The string, as given.
    pub fn input(&self) -> &str {
        &self.input
    }

    /// Returns why it was refused.
    ///
    /// # Returns
    ///
    /// A short reason, such as `"no port"`.
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl FromStr for ServerAddr {
    type Err = InvalidAddress;

    /// Reads a server address, in this order:
    ///
    /// 1. `unix:<path>`, or a path starting with `/` or `./`: a Unix socket;
    /// 2. an IP address and port, as a [`SocketAddr`] reads them: `10.0.0.5:7700`,
    ///    `[::1]:7700`;
    /// 3. `<name>:<port>`, split at the last `:`: a name to resolve.
    ///
    /// # Arguments
    ///
    /// * `s` - The address.
    ///
    /// # Returns
    ///
    /// The [`ServerAddr`].
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAddress`] for an empty string, a missing or invalid port, an empty
    /// name or path, or an IPv6 address without brackets (`::1:7700` is ambiguous).
    fn from_str(s: &str) -> Result<Self, InvalidAddress> {
        let invalid = |reason| InvalidAddress {
            input: s.to_owned(),
            reason,
        };
        if s.is_empty() {
            return Err(invalid("empty"));
        }
        if let Some(path) = s.strip_prefix("unix:") {
            if path.is_empty() {
                return Err(invalid("empty path"));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if s.starts_with('/') || s.starts_with("./") {
            return Ok(Self::Unix(PathBuf::from(s)));
        }
        if let Ok(addr) = s.parse::<SocketAddr>() {
            return Ok(Self::Socket(addr));
        }
        if let Some(bracketed) = s.strip_prefix('[') {
            // An IPv6 address that didn't read as a socket address: what follows its
            // closing bracket is missing or isn't a port.
            return match bracketed.split_once(']') {
                Some((_, "")) | None => Err(invalid("no port")),
                Some(_) => Err(invalid("invalid port")),
            };
        }
        let Some((name, port)) = s.rsplit_once(':') else {
            return Err(invalid("no port"));
        };
        let port = port.parse().map_err(|_| invalid("invalid port"))?;
        if name.is_empty() {
            return Err(invalid("empty name"));
        }
        if name.contains(':') {
            return Err(invalid("IPv6 needs brackets: [::1]:7700"));
        }
        Ok(Self::Host {
            name: name.to_owned(),
            port,
        })
    }
}

impl fmt::Display for ServerAddr {
    /// Writes the address as [`ServerAddr::from_str`] reads it back: `10.0.0.5:7700`,
    /// `[::1]:7700`, `server.example.com:7700`, `unix:/run/excelsior.sock`.
    ///
    /// # Arguments
    ///
    /// * `f` - Where to write.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    ///
    /// # Errors
    ///
    /// The formatter's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Host { name, port } => write!(f, "{name}:{port}"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// What names a server, for [`Client::connect`](crate::Client::connect): a string read as
/// [`ServerAddr::from_str`] reads it, an IP address and port, a name and port, a Unix
/// socket's path, or a [`ServerAddr`].
///
/// As `std`'s `ToSocketAddrs`, with Unix sockets too, and without resolving: a name is
/// resolved when connecting, off the caller's thread.
pub trait ToServerAddr {
    /// Returns the address this names.
    ///
    /// # Returns
    ///
    /// The [`ServerAddr`].
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAddress`] if this is a string that names no address. Typed
    /// addresses never fail.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress>;
}

impl ToServerAddr for ServerAddr {
    /// Clones the address.
    ///
    /// # Returns
    ///
    /// The address.
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(self.clone())
    }
}

impl ToServerAddr for str {
    /// Reads the string, as [`ServerAddr::from_str`].
    ///
    /// # Returns
    ///
    /// The address.
    ///
    /// # Errors
    ///
    /// As [`ServerAddr::from_str`].
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        self.parse()
    }
}

impl ToServerAddr for String {
    /// Reads the string, as [`ServerAddr::from_str`].
    ///
    /// # Returns
    ///
    /// The address.
    ///
    /// # Errors
    ///
    /// As [`ServerAddr::from_str`].
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        self.parse()
    }
}

impl ToServerAddr for SocketAddr {
    /// Takes the IP address and port.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Socket`].
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(ServerAddr::Socket(*self))
    }
}

impl ToServerAddr for (IpAddr, u16) {
    /// Takes the IP address and port.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Socket`].
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(ServerAddr::Socket(SocketAddr::from(*self)))
    }
}

impl ToServerAddr for (Ipv4Addr, u16) {
    /// Takes the IPv4 address and port.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Socket`].
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(ServerAddr::Socket(SocketAddr::from(*self)))
    }
}

impl ToServerAddr for (Ipv6Addr, u16) {
    /// Takes the IPv6 address and port.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Socket`].
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(ServerAddr::Socket(SocketAddr::from(*self)))
    }
}

impl ToServerAddr for (&str, u16) {
    /// Takes the host and port: an IP address as is, anything else as a name to resolve.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Socket`] or [`ServerAddr::Host`].
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAddress`] for an empty host.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        let (name, port) = *self;
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(ServerAddr::Socket(SocketAddr::new(ip, port)));
        }
        if name.is_empty() {
            return Err(InvalidAddress {
                input: name.to_owned(),
                reason: "empty name",
            });
        }
        Ok(ServerAddr::Host {
            name: name.to_owned(),
            port,
        })
    }
}

impl ToServerAddr for (String, u16) {
    /// Takes the host and port, as `(&str, u16)` does.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Socket`] or [`ServerAddr::Host`].
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAddress`] for an empty host.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        (self.0.as_str(), self.1).to_server_addr()
    }
}

impl ToServerAddr for Path {
    /// Takes the path as a Unix socket's.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Unix`].
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(ServerAddr::Unix(self.to_path_buf()))
    }
}

impl ToServerAddr for PathBuf {
    /// Takes the path as a Unix socket's.
    ///
    /// # Returns
    ///
    /// [`ServerAddr::Unix`].
    ///
    /// # Errors
    ///
    /// Never.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        Ok(ServerAddr::Unix(self.clone()))
    }
}

impl<T: ToServerAddr + ?Sized> ToServerAddr for &T {
    /// Names what `T` names.
    ///
    /// # Returns
    ///
    /// The address.
    ///
    /// # Errors
    ///
    /// As `T`'s.
    fn to_server_addr(&self) -> Result<ServerAddr, InvalidAddress> {
        (**self).to_server_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names a server through `ToServerAddr` taken by value, as `Client::connect` takes
    /// it: a reference passed here goes through the `&T` impl.
    ///
    /// # Arguments
    ///
    /// * `addr` - What names the server.
    ///
    /// # Returns
    ///
    /// The address it names.
    ///
    /// # Errors
    ///
    /// As `addr`'s.
    fn named(addr: impl ToServerAddr) -> Result<ServerAddr, InvalidAddress> {
        addr.to_server_addr()
    }

    /// Reads `s`, which must be valid.
    ///
    /// # Arguments
    ///
    /// * `s` - The address.
    ///
    /// # Returns
    ///
    /// What it reads as.
    fn parsed(s: &str) -> ServerAddr {
        s.parse().unwrap_or_else(|e| panic!("{s:?}: {e}"))
    }

    /// Reads `s`, which must be refused.
    ///
    /// # Arguments
    ///
    /// * `s` - The address.
    ///
    /// # Returns
    ///
    /// Why it was refused.
    fn refused(s: &str) -> &'static str {
        match s.parse::<ServerAddr>() {
            Ok(addr) => panic!("{s:?} read as {addr:?}"),
            Err(err) => {
                assert_eq!(err.input(), s);
                err.reason()
            }
        }
    }

    /// An IP address and port reads as an address, IPv6 in brackets.
    #[test]
    fn ip_addresses_read_as_sockets() {
        assert_eq!(
            parsed("10.0.0.5:7700"),
            ServerAddr::Socket("10.0.0.5:7700".parse().unwrap())
        );
        assert_eq!(
            parsed("[::1]:7700"),
            ServerAddr::Socket("[::1]:7700".parse().unwrap())
        );
    }

    /// A name and port reads as a name to resolve, split at the last `:`.
    #[test]
    fn names_read_as_hosts() {
        assert_eq!(
            parsed("server.example.com:7700"),
            ServerAddr::Host {
                name: "server.example.com".into(),
                port: 7700
            }
        );
        assert_eq!(
            parsed("localhost:1"),
            ServerAddr::Host {
                name: "localhost".into(),
                port: 1
            }
        );
    }

    /// Ports run from 0 to 65535, both included; past them is refused.
    #[test]
    fn ports_are_u16_inclusive() {
        assert_eq!(
            parsed("h:0"),
            ServerAddr::Host {
                name: "h".into(),
                port: 0
            }
        );
        assert_eq!(
            parsed("h:65535"),
            ServerAddr::Host {
                name: "h".into(),
                port: 65535
            }
        );
        assert_eq!(refused("h:65536"), "invalid port");
        assert_eq!(refused("h:-1"), "invalid port");
        assert_eq!(refused("h:x"), "invalid port");
    }

    /// `unix:<path>`, and a path starting with `/` or `./`, read as Unix sockets.
    #[test]
    fn paths_read_as_unix_sockets() {
        for (s, path) in [
            ("unix:/run/excelsior.sock", "/run/excelsior.sock"),
            ("unix:relative.sock", "relative.sock"),
            ("/run/excelsior.sock", "/run/excelsior.sock"),
            ("./excelsior.sock", "./excelsior.sock"),
        ] {
            assert_eq!(parsed(s), ServerAddr::Unix(path.into()), "{s}");
        }
    }

    /// What names nothing is refused, with its reason.
    #[test]
    fn what_names_nothing_is_refused() {
        assert_eq!(refused(""), "empty");
        assert_eq!(refused("unix:"), "empty path");
        assert_eq!(refused("server.example.com"), "no port");
        assert_eq!(refused("10.0.0.5"), "no port");
        assert_eq!(refused("[::1]"), "no port");
        assert_eq!(refused(":7700"), "empty name");
        assert_eq!(refused("::1:7700"), "IPv6 needs brackets: [::1]:7700");
        assert_eq!(refused("a:b:7700"), "IPv6 needs brackets: [::1]:7700");
    }

    /// Every address reads back as itself from what it displays as.
    #[test]
    fn display_reads_back() {
        for addr in [
            ServerAddr::Socket("10.0.0.5:7700".parse().unwrap()),
            ServerAddr::Socket("[::1]:7700".parse().unwrap()),
            ServerAddr::Host {
                name: "server.example.com".into(),
                port: 7700,
            },
            ServerAddr::Unix("/run/excelsior.sock".into()),
            ServerAddr::Unix("relative.sock".into()),
        ] {
            assert_eq!(parsed(&addr.to_string()), addr, "{addr}");
        }
    }

    /// Typed addresses convert as they are, without reading anything.
    #[test]
    fn typed_addresses_convert_as_they_are() {
        let socket: SocketAddr = "10.0.0.5:7700".parse().unwrap();
        assert_eq!(socket.to_server_addr(), Ok(ServerAddr::Socket(socket)));
        assert_eq!(
            (socket.ip(), 7700).to_server_addr(),
            Ok(ServerAddr::Socket(socket))
        );
        assert_eq!(
            (Ipv4Addr::new(10, 0, 0, 5), 7700).to_server_addr(),
            Ok(ServerAddr::Socket(socket))
        );
        assert_eq!(
            (Ipv6Addr::LOCALHOST, 7700).to_server_addr(),
            Ok(ServerAddr::Socket("[::1]:7700".parse().unwrap()))
        );
        assert_eq!(
            Path::new("/run/x.sock").to_server_addr(),
            Ok(ServerAddr::Unix("/run/x.sock".into()))
        );
        assert_eq!(
            PathBuf::from("x.sock").to_server_addr(),
            Ok(ServerAddr::Unix("x.sock".into()))
        );
        let addr = ServerAddr::Unix("x.sock".into());
        assert_eq!(named(&addr), Ok(addr));
    }

    /// A host and port tuple keeps an IP address as one, and takes anything else as a
    /// name; an empty host is refused.
    #[test]
    fn host_and_port_tuples() {
        assert_eq!(
            ("10.0.0.5", 7700).to_server_addr(),
            Ok(ServerAddr::Socket("10.0.0.5:7700".parse().unwrap()))
        );
        assert_eq!(
            ("::1", 7700).to_server_addr(),
            Ok(ServerAddr::Socket("[::1]:7700".parse().unwrap()))
        );
        assert_eq!(
            ("server.example.com".to_owned(), 7700).to_server_addr(),
            Ok(ServerAddr::Host {
                name: "server.example.com".into(),
                port: 7700
            })
        );
        assert_eq!(
            ("", 7700).to_server_addr().map_err(|e| e.reason()),
            Err("empty name")
        );
    }

    /// A string reads the same whichever string type holds it.
    #[test]
    fn every_string_type_reads_the_same() {
        let expected = ServerAddr::Socket("10.0.0.5:7700".parse().unwrap());
        assert_eq!("10.0.0.5:7700".to_server_addr(), Ok(expected.clone()));
        assert_eq!(
            String::from("10.0.0.5:7700").to_server_addr(),
            Ok(expected.clone())
        );
        #[allow(
            clippy::needless_borrows_for_generic_args,
            reason = "the borrow is the point: it goes through the `&T` impl"
        )]
        let borrowed = named(&String::from("10.0.0.5:7700"));
        assert_eq!(borrowed, Ok(expected));
    }
}
