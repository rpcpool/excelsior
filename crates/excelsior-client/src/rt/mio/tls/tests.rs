//! The TLS connector's own checks: what it trusts, and what it refuses to connect to.
//! Sessions with a server are in `tests/tls.rs`.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

use super::*;

/// Writes a file under the system's temporary directory, named uniquely.
///
/// # Arguments
///
/// * `contents` - What it holds.
///
/// # Returns
///
/// Its path; the test leaves it behind, in the temporary directory.
fn temp_file(contents: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "excelsior-client-ca-{}-{}.pem",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, contents).unwrap();
    path
}

/// Returns a made-up certificate authority's certificate, PEM.
///
/// # Returns
///
/// The PEM text.
fn ca_pem() -> String {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.self_signed(&key).unwrap().pem()
}

/// A builder trusting nothing but what a test adds.
///
/// # Returns
///
/// The builder, as [`TlsConnector::builder`] starts.
fn private() -> TlsConnectorBuilder {
    TlsConnector::builder()
}

#[test]
fn a_ca_file_is_trusted() {
    let path = temp_file(&ca_pem());
    assert!(private().ca_file(&path).build().is_ok());
}

#[test]
fn several_ca_files_and_several_certificates_per_file_are_trusted() {
    let two = temp_file(&format!("{}{}", ca_pem(), ca_pem()));
    let one = temp_file(&ca_pem());
    assert!(private().ca_file(&two).ca_file(&one).build().is_ok());
}

#[test]
fn nothing_trusted_is_refused() {
    let err = private().build().unwrap_err();
    assert!(
        matches!(
            err,
            TlsError::NoRoots {
                native_roots: false
            }
        ),
        "{err:?}"
    );
    // The message names the two ways to trust something.
    let message = err.to_string();
    assert!(message.contains("native_roots()"), "{message}");
    assert!(message.contains("ca_file()"), "{message}");
}

#[test]
fn native_roots_trusts_the_system_store() {
    // This host's distribution ships a certificate bundle.
    assert!(private().native_roots().build().is_ok());
    assert!(TlsConnector::new().is_ok());
}

#[test]
fn native_roots_and_a_ca_file_together() {
    let path = temp_file(&ca_pem());
    assert!(private().native_roots().ca_file(&path).build().is_ok());
}

#[test]
fn a_missing_ca_file_is_refused() {
    let err = private()
        .ca_file("/nonexistent/excelsior-ca.pem")
        .build()
        .unwrap_err();
    assert!(
        matches!(&err, TlsError::ReadCaFile { path, source }
            if path == Path::new("/nonexistent/excelsior-ca.pem")
                && source.kind() == io::ErrorKind::NotFound),
        "{err:?}"
    );
}

#[test]
fn a_ca_file_without_a_certificate_is_refused() {
    for contents in [
        "",
        "just text",
        &KeyPair::generate().unwrap().serialize_pem(),
    ] {
        let path = temp_file(contents);
        let err = private().ca_file(&path).build().unwrap_err();
        assert!(
            matches!(err, TlsError::EmptyCaFile { .. }),
            "{contents:?}: {err:?}"
        );
    }
}

#[test]
fn a_ca_file_of_bad_pem_is_refused() {
    let path = temp_file("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n");
    let err = private().ca_file(&path).build().unwrap_err();
    assert!(matches!(err, TlsError::CaFilePem { .. }), "{err:?}");
}

#[test]
fn a_ca_file_holding_no_x509_is_refused() {
    let path = temp_file("-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n");
    let err = private().ca_file(&path).build().unwrap_err();
    assert!(matches!(err, TlsError::BadCaCertificate { .. }), "{err:?}");
}

#[test]
fn one_bad_ca_file_fails_the_build_whatever_else_is_trusted() {
    let good = temp_file(&ca_pem());
    let err = TlsConnector::builder()
        .native_roots()
        .ca_file(&good)
        .ca_file("/nonexistent/excelsior-ca.pem")
        .build()
        .unwrap_err();
    assert!(matches!(err, TlsError::ReadCaFile { .. }), "{err:?}");
}

#[test]
fn a_unix_socket_is_refused() {
    let path = temp_file(&ca_pem());
    let mut connector = private().ca_file(&path).build().unwrap();
    let err = connector
        .connect(Target::Unix(Path::new("/run/excelsior.sock")))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_name_that_isnt_a_dns_name_is_refused() {
    let path = temp_file(&ca_pem());
    let mut connector = private().ca_file(&path).build().unwrap();
    let err = connector
        .connect(Target::Inet {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            name: Some("not a name!"),
        })
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

/// A fixed server name that is neither a DNS name nor an IP address fails the build,
/// naming it.
#[test]
fn a_server_name_that_isnt_a_name_is_refused() {
    let path = temp_file(&ca_pem());
    let err = private()
        .ca_file(&path)
        .server_name("not a name!")
        .build()
        .unwrap_err();
    assert!(
        matches!(&err, TlsError::InvalidServerName { name, .. } if name == "not a name!"),
        "{err:?}"
    );
    assert!(err.to_string().contains("not a name!"), "{err}");
}

/// A fixed server name may be a DNS name or an IP address; the connect then ignores the
/// name the address came with, even one that isn't a DNS name.
#[test]
fn a_server_name_replaces_the_targets() {
    let path = temp_file(&ca_pem());
    for server_name in ["excelsior.test", "10.0.0.5", "::1"] {
        let mut connector = private()
            .ca_file(&path)
            .server_name(server_name)
            .build()
            .unwrap();
        connector
            .connect(Target::Inet {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                name: Some("not a name!"),
            })
            .unwrap();
    }
}

#[test]
fn a_new_stream_flushes_nothing_after_reading_until_connected() {
    let path = temp_file(&ca_pem());
    let mut connector = private().ca_file(&path).build().unwrap();
    // Port 1 refuses: the stream exists, its connect still in progress or failed.
    let stream = connector
        .connect(Target::Inet {
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            name: Some("excelsior.test"),
        })
        .unwrap();
    // The client's hello waits to be flushed, as any write would.
    assert!(stream.wants_flush());
    assert!(format!("{stream:?}").contains("handshaking: true"));
}

/// A TLS stream asked to reset on close resets its socket when dropped: the server reads
/// a connection reset after the client's hello, with no `close_notify`.
#[test]
fn reset_on_close_resets_the_socket() {
    use std::io::Read as _;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let path = temp_file(&ca_pem());
    let mut connector = private().ca_file(&path).build().unwrap();
    let mut stream = connector
        .connect(Target::Inet {
            addr: listener.local_addr().unwrap(),
            name: Some("excelsior.test"),
        })
        .unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    stream.reset_on_close();
    drop(stream);
    peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    // The client's hello was never flushed: the first read sees the reset.
    let err = peer.read(&mut [0; 1]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
}
