//! A TLS 1.3 client session over a byte stream, in user space: rustls runs the
//! handshake (its unbuffered API), then hands over the traffic keys and its key schedule
//! (`KernelConnection`), and the session seals and opens the records itself, in a
//! buffer of its own ([`record`](super::record)).
//!
//! ```text
//!  socket ──read, up to 128 KiB──► incoming: [ record │ record │ record │ part of one ]
//!                                             └ opened in place: its content is copied
//!                                               straight into the caller's buffer
//!  write ──sealed──► outgoing ──flush──► socket
//! ```
//!
//! So a received byte is copied twice (into `incoming`, then out of it), and nothing is
//! allocated per record: rustls's own reading would copy each record's content into a
//! `Vec` of its own before handing it out, and read the socket 4 KiB at a time.
//!
//! After the handshake, the session follows the server's key updates (RFC 8446,
//! §4.6.3): a `KeyUpdate` installs the server's next key, and one with
//! `update_requested` makes the client update its own. It updates its own key on its own
//! before the cipher's confidentiality limit, as rustls would.
//!
//! The socket is a parameter of each call, never a field: the session is tested over
//! bytes handed to it in any cut.

use std::{
    fmt,
    io::{self, Read, Write},
    mem,
    sync::Arc,
};

use crate::tls::{Alert, AlertDescription, CLOSE_NOTIFY_ALERT, KeyUpdate};
use rustls::{
    ClientConfig, ProtocolVersion, SupportedCipherSuite,
    client::{ClientConnectionData, UnbufferedClientConnection},
    kernel::KernelConnection,
    pki_types::ServerName,
    unbuffered::{ConnectionState, EncodeError, EncodeTlsData, InsufficientSizeError},
};
use zeroize::Zeroizing;

use super::record::{self, ContentType, MAX_CONTENT, MAX_RECORD, Opener, Sealer};

/// The bytes of a session's ciphertext buffer: what one socket read takes at most, about
/// 7 records. It holds the handshake's largest message too: rustls caps one at 64 KiB.
pub(super) const INCOMING_BYTES: usize = 128 << 10;

/// The most bytes of handshake messages after the handshake that wait for the rest of a
/// message: rustls's cap on a handshake message, 64 KiB.
const MAX_HANDSHAKE_MESSAGE: usize = 0xffff;

/// The handshake message type of `KeyUpdate` (RFC 8446, §4).
const KEY_UPDATE: u8 = 24;

/// The handshake message type of `NewSessionTicket` (RFC 8446, §4).
const NEW_SESSION_TICKET: u8 = 4;

/// The largest sealed outgoing buffer a session keeps once sent: a few changes' worth.
const MAX_KEPT_OUTGOING: usize = 256 << 10;

/// Where a session is.
enum State {
    /// The handshake runs, in rustls.
    Handshaking(Box<UnbufferedClientConnection>),
    /// The handshake is over: the session's own record layer.
    Traffic(Box<Traffic>),
    /// A TLS error ended it: every call fails.
    Failed,
}

/// The record layer of an established session, and rustls's key schedule.
struct Traffic {
    /// rustls's key schedule: each key update's next keys, and session tickets.
    kernel: KernelConnection<ClientConnectionData>,
    /// Opens the server's records.
    opener: Opener,
    /// Seals the client's.
    sealer: Sealer,
    /// How many records a sending key may seal before the client updates it: the
    /// cipher's confidentiality limit (2^24 for AES-GCM).
    tx_limit: u64,
    /// The start of a handshake message the last record cut, waiting for the rest.
    /// Allocated with the first, which the server has no reason to send.
    fragment: Vec<u8>,
}

/// What a step of the handshake leaves to do.
enum Handshake {
    /// Read more of the server's flight.
    NeedMore,
    /// Over: the session is in [`State::Traffic`].
    Done,
}

/// What [`TlsSession::next_record`] found.
enum Next {
    /// A record was opened and handled.
    Record,
    /// No whole record is buffered: read the socket.
    NeedMore,
}

/// A TLS 1.3 client session, without its socket.
///
/// # Call order
///
/// 1. [`TlsSession::new`], which queues the ClientHello.
/// 2. The handshake, while [`TlsSession::is_handshaking`]: [`TlsSession::flush`] when the
///    socket is writable and [`TlsSession::read`] when it is readable, each returning
///    [`WouldBlock`](io::ErrorKind::WouldBlock) while the handshake waits.
///    [`TlsSession::write`] may come first: it holds the bytes and seals them once the
///    handshake is over.
/// 3. Once it is over, [`TlsSession::read`], [`TlsSession::write`] and
///    [`TlsSession::flush`] in any order, [`TlsSession::flush`] whenever
///    [`TlsSession::wants_flush`]. Before here, [`TlsSession::update_tx`] fails, and
///    [`TlsSession::tx_limit`] and [`TlsSession::tx_seq`] return [`None`].
/// 4. Last, [`TlsSession::send_close_notify`], then [`TlsSession::flush`] until it
///    returns `Ok`. A write after it fails with
///    [`BrokenPipe`](io::ErrorKind::BrokenPipe).
///
/// A read returns 0 once the server's `close_notify` came; after a TLS error, every call
/// fails.
///
/// # Examples
///
/// ```ignore
/// let mut session = TlsSession::new(config, server_name, None)?; // the ClientHello is queued
/// session.write(b"opening")?; // held until the handshake is over
/// session.flush(&mut socket)?; // WouldBlock until then
/// let n = session.read(&mut buf, &mut socket)?;
/// ```
pub(super) struct TlsSession {
    /// The handshake, then the record layer.
    state: State,
    /// Ciphertext from the socket, allocated with the session: `incoming[start..end]`
    /// isn't processed yet.
    incoming: Box<[u8]>,
    /// Where the bytes not processed start.
    start: usize,
    /// Where the bytes read end.
    end: usize,
    /// The content of the record opened last that `read` hasn't handed out yet, within
    /// `incoming`: before `start`, so no read overwrites it while it is there.
    plaintext: std::ops::Range<usize>,
    /// What rustls decrypted itself during the handshake, if the server sent data right
    /// behind its `Finished`: handed out before anything else.
    handshake_plaintext: Vec<u8>,
    /// How much of `handshake_plaintext` was handed out.
    handshake_plaintext_read: usize,
    /// Records to send: `outgoing[sent..]` isn't in the socket yet.
    outgoing: Vec<u8>,
    /// How much of `outgoing` the socket took.
    sent: usize,
    /// The application's bytes written before the handshake ended: sealed once it ends.
    /// They are the opening, with the auth token, so they are wiped once sealed or
    /// dropped; a copy its growth left behind isn't (the `secret-material` skill).
    held: Zeroizing<Vec<u8>>,
    /// The client's `close_notify` was asked for: queued, or sealed once the handshake
    /// ends. Nothing is written after it.
    close_notify: bool,
    /// The server's `close_notify` was read: every read returns 0 from then on.
    peer_closed: bool,
    /// The records a sending key seals before the client updates it, below the cipher's
    /// own limit; [`None`] keeps the cipher's. Handed to the record layer when the
    /// handshake ends.
    record_limit: Option<u64>,
}

impl fmt::Debug for TlsSession {
    /// Shows where the session is and its buffers' levels, never a key.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match &self.state {
            State::Handshaking(_) => "handshaking",
            State::Traffic(_) => "traffic",
            State::Failed => "failed",
        };
        f.debug_struct("TlsSession")
            .field("state", &state)
            .field("buffered", &(self.end - self.start))
            .field("unsent", &(self.outgoing.len() - self.sent))
            .field("close_notify", &self.close_notify)
            .field("peer_closed", &self.peer_closed)
            .finish_non_exhaustive()
    }
}

impl TlsSession {
    /// Starts a session: its ClientHello is queued, for the first
    /// [`flush`](Self::flush).
    ///
    /// # Arguments
    ///
    /// * `config` - rustls's configuration; it must allow secret extraction, which hands
    ///   the keys to this session's record layer.
    /// * `server_name` - The name the certificate is checked against, sent as SNI.
    /// * `record_limit` - The records a sending key seals before the client updates it,
    ///   below the cipher's own limit; [`None`] keeps the cipher's.
    ///
    /// # Returns
    ///
    /// The session.
    ///
    /// # Errors
    ///
    /// rustls's, as [`io::ErrorKind::InvalidData`] or [`io::ErrorKind::Other`].
    pub(super) fn new(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        record_limit: Option<u64>,
    ) -> io::Result<Self> {
        let connection =
            UnbufferedClientConnection::new(config, server_name).map_err(io::Error::other)?;
        let mut session = Self {
            state: State::Handshaking(Box::new(connection)),
            incoming: vec![0; INCOMING_BYTES].into_boxed_slice(),
            start: 0,
            end: 0,
            plaintext: 0..0,
            handshake_plaintext: Vec::new(),
            handshake_plaintext_read: 0,
            outgoing: Vec::new(),
            sent: 0,
            held: Zeroizing::new(Vec::new()),
            close_notify: false,
            peer_closed: false,
            record_limit,
        };
        // Encodes the ClientHello, then waits for the server.
        session.advance_handshake()?;
        Ok(session)
    }

    /// Returns whether the handshake is still running.
    ///
    /// # Returns
    ///
    /// `true` until it is over, or failed.
    pub(super) fn is_handshaking(&self) -> bool {
        matches!(self.state, State::Handshaking(_))
    }

    /// Returns whether records wait to be sent: the handshake's next flight, an alert, a
    /// key update, or what was written.
    ///
    /// # Returns
    ///
    /// `true` if [`flush`](Self::flush) has something to write.
    pub(super) fn wants_flush(&self) -> bool {
        self.sent < self.outgoing.len()
    }

    /// Reads the server's bytes into `buf`: what rustls decrypted during the handshake,
    /// the content of records already opened, then of the records buffered, and only
    /// when none is, one read of the socket. Handshake records, alerts and key updates
    /// are handled on the way.
    ///
    /// # Arguments
    ///
    /// * `buf` - Where the bytes go.
    /// * `socket` - The socket, read only when nothing is buffered.
    ///
    /// # Returns
    ///
    /// The bytes read; 0 once the server's `close_notify` came, or for an empty `buf`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] when the socket has nothing more, or the handshake
    /// waits for the server; [`io::ErrorKind::InvalidData`] for TLS the session refuses
    /// (a certificate it doesn't trust, a record that doesn't decrypt, an alert), after
    /// which every call fails; [`io::ErrorKind::UnexpectedEof`] for a TCP end without a
    /// `close_notify`; or the socket's error.
    pub(super) fn read(&mut self, buf: &mut [u8], socket: &mut impl Read) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.is_handshaking() {
            match self.advance_handshake()? {
                Handshake::NeedMore => self.fill(socket)?,
                Handshake::Done => {}
            }
        }
        if matches!(self.state, State::Failed) {
            return Err(failed());
        }
        let mut copied = self.take_handshake_plaintext(buf);
        loop {
            if !self.plaintext.is_empty() {
                let n = self.plaintext.len().min(buf.len() - copied);
                let from = self.plaintext.start;
                buf[copied..copied + n].copy_from_slice(&self.incoming[from..from + n]);
                self.plaintext.start += n;
                copied += n;
                if copied == buf.len() {
                    return Ok(copied);
                }
            }
            if self.peer_closed {
                return Ok(copied);
            }
            match self.next_record() {
                Ok(Next::Record) => {}
                Ok(Next::NeedMore) if copied > 0 => return Ok(copied),
                Ok(Next::NeedMore) => self.fill(socket)?,
                Err(err) => return Err(self.fail(err)),
            }
        }
    }

    /// Takes plaintext: sealed into records at once once the handshake is over, held
    /// until then.
    ///
    /// # Arguments
    ///
    /// * `buf` - The plaintext.
    ///
    /// # Returns
    ///
    /// All of it: the buffers are unbounded, and the caller bounds what it writes.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::BrokenPipe`] after the `close_notify`;
    /// [`io::ErrorKind::InvalidData`] once the session failed.
    pub(super) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.close_notify {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "written after the TLS close_notify",
            ));
        }
        match &mut self.state {
            State::Handshaking(_) => self.held.extend_from_slice(buf),
            State::Traffic(traffic) => {
                if let Err(err) = traffic.seal_data(buf, &mut self.outgoing) {
                    return Err(self.fail(err));
                }
            }
            State::Failed => return Err(failed()),
        }
        Ok(buf.len())
    }

    /// Writes the records waiting to the socket.
    ///
    /// # Arguments
    ///
    /// * `socket` - The socket.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every record is in the socket and the handshake is over: until
    /// then, nothing written has left as application data.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] while the socket has no room, or while the handshake
    /// waits for the server; [`io::ErrorKind::WriteZero`] if the socket takes nothing;
    /// the socket's error otherwise.
    pub(super) fn flush(&mut self, socket: &mut impl Write) -> io::Result<()> {
        while self.sent < self.outgoing.len() {
            match socket.write(&self.outgoing[self.sent..])? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => self.sent += n,
            }
        }
        self.outgoing.clear();
        self.sent = 0;
        // A buffer a burst of changes grew is given back once sent: kept, it held the
        // burst's size, sealed, for the connection's life. A steady stream stays below.
        if self.outgoing.capacity() > MAX_KEPT_OUTGOING {
            self.outgoing = Vec::new();
        }
        if self.is_handshaking() {
            // The server's next flight comes as a read, after which the caller flushes
            // again (`wants_flush`).
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    /// Queues the client's `close_notify`, behind everything written: sealed now, or
    /// once the handshake is over. Asking again does nothing.
    ///
    /// # Returns
    ///
    /// `Ok(())` once queued.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if the session failed.
    pub(super) fn send_close_notify(&mut self) -> io::Result<()> {
        if self.close_notify {
            return Ok(());
        }
        match &mut self.state {
            State::Handshaking(_) => {}
            State::Traffic(traffic) => {
                if let Err(err) = traffic.seal_close_notify(&mut self.outgoing) {
                    return Err(self.fail(err));
                }
            }
            State::Failed => return Err(failed()),
        }
        self.close_notify = true;
        Ok(())
    }

    /// Updates the client's sending key now, as the cipher's limit would: a `KeyUpdate`
    /// under the current key, then the next key.
    ///
    /// # Arguments
    ///
    /// * `update_requested` - Whether the server is asked to update its own key too.
    ///
    /// # Returns
    ///
    /// `Ok(())` once queued.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] during the handshake, or if rustls refuses.
    #[cfg(test)]
    pub(super) fn update_tx(&mut self, update_requested: bool) -> io::Result<()> {
        let State::Traffic(traffic) = &mut self.state else {
            return Err(failed());
        };
        traffic
            .update_tx(update_requested, &mut self.outgoing)
            .map_err(|err| tls_error(&err))
    }

    /// Returns how many records a sending key seals before the client updates it.
    ///
    /// # Returns
    ///
    /// The limit; `None` before the handshake is over.
    #[cfg(test)]
    pub(super) fn tx_limit(&self) -> Option<u64> {
        match &self.state {
            State::Traffic(traffic) => Some(traffic.tx_limit),
            _ => None,
        }
    }

    /// Returns the sending key's next sequence number: the records it sealed.
    ///
    /// # Returns
    ///
    /// The sequence number; `None` before the handshake is over.
    #[cfg(test)]
    pub(super) fn tx_seq(&self) -> Option<u64> {
        match &self.state {
            State::Traffic(traffic) => Some(traffic.sealer.seq()),
            _ => None,
        }
    }

    /// Hands out what rustls decrypted during the handshake, first.
    ///
    /// # Arguments
    ///
    /// * `buf` - Where it goes.
    ///
    /// # Returns
    ///
    /// The bytes copied.
    fn take_handshake_plaintext(&mut self, buf: &mut [u8]) -> usize {
        let left = &self.handshake_plaintext[self.handshake_plaintext_read..];
        let n = left.len().min(buf.len());
        buf[..n].copy_from_slice(&left[..n]);
        self.handshake_plaintext_read += n;
        if self.handshake_plaintext_read == self.handshake_plaintext.len() && n > 0 {
            // Freed: it holds the handshake's leftovers only.
            self.handshake_plaintext = Vec::new();
            self.handshake_plaintext_read = 0;
        }
        n
    }

    /// Reads the socket once, behind what is buffered; the bytes not processed move to
    /// the front first.
    ///
    /// # Arguments
    ///
    /// * `socket` - The socket.
    ///
    /// # Returns
    ///
    /// `Ok(())` once something was read.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] when the socket has nothing;
    /// [`io::ErrorKind::UnexpectedEof`] at the TCP end, which a TLS session must announce
    /// with a `close_notify` first; [`io::ErrorKind::InvalidData`] if the buffer is
    /// full of an unfinished handshake message; the socket's error.
    fn fill(&mut self, socket: &mut impl Read) -> io::Result<()> {
        // Nothing before `start` is needed any more: `read` fills only once the opened
        // record's content is handed out, and rustls counts from `start`.
        self.incoming.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        if self.end == self.incoming.len() {
            // Past the handshake, a record is at most `MAX_RECORD`: the buffer always
            // has room for the rest of one.
            debug_assert!(self.is_handshaking() && self.incoming.len() > MAX_RECORD);
            return Err(self.fail(io::Error::new(
                io::ErrorKind::InvalidData,
                "a TLS handshake message larger than the client's buffer",
            )));
        }
        match socket.read(&mut self.incoming[self.end..]) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the server ended the TCP stream without a TLS close_notify",
            )),
            Ok(n) => {
                self.end += n;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Opens the next whole record buffered, and handles it: its content waits to be
    /// read, an alert or handshake messages are acted on.
    ///
    /// # Returns
    ///
    /// [`Next::Record`] once one was handled, [`Next::NeedMore`] if none is whole.
    ///
    /// # Errors
    ///
    /// The record's error, as [`io::ErrorKind::InvalidData`].
    fn next_record(&mut self) -> io::Result<Next> {
        let State::Traffic(traffic) = &mut self.state else {
            return Err(failed());
        };
        let buffered = &mut self.incoming[self.start..self.end];
        let Some(len) = record::record_len(buffered).map_err(|err| tls_error(&err))? else {
            return Ok(Next::NeedMore);
        };
        if buffered.len() < len.total {
            return Ok(Next::NeedMore);
        }
        let opened = traffic
            .opener
            .open(&mut buffered[..len.total])
            .map_err(|err| tls_error(&err))?;
        let content = self.start + opened.content.start..self.start + opened.content.end;
        self.start += len.total;
        if opened.content_type != ContentType::Handshake && !traffic.fragment.is_empty() {
            // RFC 8446, §5.1: handshake messages are never interleaved with other types.
            return Err(protocol_error(
                "a TLS record between the parts of a handshake message",
            ));
        }
        match opened.content_type {
            ContentType::ApplicationData => self.plaintext = content,
            ContentType::Alert => match Alert::parse(&self.incoming[content]) {
                Ok(alert) => match alert.description {
                    AlertDescription::CloseNotify => self.peer_closed = true,
                    // A warning the server follows with its close_notify.
                    AlertDescription::UserCanceled => {}
                    AlertDescription::Other(description) => {
                        return Err(protocol_error(&format!(
                            "the server sent the TLS alert {description}"
                        )));
                    }
                },
                Err(_) => return Err(protocol_error("a malformed TLS alert")),
            },
            ContentType::Handshake => {
                let close_notify = self.close_notify;
                traffic.handshake(&self.incoming[content], close_notify, &mut self.outgoing)?;
            }
        }
        Ok(Next::Record)
    }

    /// Drives rustls's handshake as far as the buffered bytes take it: encodes its
    /// flights into `outgoing`, and once it is over, takes the keys for the record
    /// layer.
    ///
    /// # Returns
    ///
    /// [`Handshake::NeedMore`] while it waits for the server, [`Handshake::Done`] once
    /// over (or if it was already).
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for TLS rustls refuses, after queueing the alert
    /// saying why; the session has failed.
    fn advance_handshake(&mut self) -> io::Result<Handshake> {
        loop {
            let State::Handshaking(connection) = &mut self.state else {
                return Ok(Handshake::Done);
            };
            let status = connection.process_tls_records(&mut self.incoming[self.start..self.end]);
            let discard = status.discard;
            // What to do once the state's borrows of the buffer end.
            let step = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut data)) => {
                    encode(&mut data, &mut self.outgoing);
                    None
                }
                // `outgoing` holds the flight, for the caller's flush.
                Ok(ConnectionState::TransmitTlsData(transmit)) => {
                    transmit.done();
                    None
                }
                Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                    let mut failed = None;
                    while let Some(record) = traffic.next_record() {
                        match record {
                            Ok(record) => {
                                self.handshake_plaintext.extend_from_slice(record.payload)
                            }
                            Err(err) => {
                                failed = Some(err);
                                break;
                            }
                        }
                    }
                    failed.map(Err)
                }
                Ok(ConnectionState::BlockedHandshake) => Some(Ok(Handshake::NeedMore)),
                Ok(ConnectionState::WriteTraffic(_)) => Some(Ok(Handshake::Done)),
                Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                    Some(Err(rustls::Error::General(
                        "the server closed the session during the handshake".to_owned(),
                    )))
                }
                Ok(other) => Some(Err(rustls::Error::General(format!(
                    "unexpected TLS state {other:?} during the handshake"
                )))),
                Err(err) => Some(Err(err)),
            };
            self.start += discard;
            match step {
                None => {}
                Some(Ok(Handshake::NeedMore)) => return Ok(Handshake::NeedMore),
                Some(Ok(Handshake::Done)) => {
                    self.finish_handshake()?;
                    return Ok(Handshake::Done);
                }
                Some(Err(err)) => {
                    self.queue_alerts();
                    return Err(self.fail(io::Error::new(io::ErrorKind::InvalidData, err)));
                }
            }
        }
    }

    /// Encodes the alert rustls queued when the handshake failed, for the caller's
    /// flush: the server learns why.
    fn queue_alerts(&mut self) {
        let State::Handshaking(connection) = &mut self.state else {
            return;
        };
        // An alert or two at most; the bound only guards against a state that never
        // settles.
        for _ in 0..8 {
            // The same bytes as before: rustls's handshake deframer keeps ranges into them.
            let status = connection.process_tls_records(&mut self.incoming[self.start..self.end]);
            let discard = status.discard;
            let more = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut data)) => {
                    encode(&mut data, &mut self.outgoing);
                    true
                }
                Ok(ConnectionState::TransmitTlsData(transmit)) => {
                    transmit.done();
                    true
                }
                _ => false,
            };
            self.start += discard;
            if !more {
                return;
            }
        }
    }

    /// Takes the keys and the key schedule from rustls, once the handshake is over, and
    /// seals what was written and asked for meanwhile.
    ///
    /// # Returns
    ///
    /// `Ok(())` once the session is in [`State::Traffic`].
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if rustls refuses the keys, the session isn't TLS
    /// 1.3, or its cipher isn't one the record layer implements.
    fn finish_handshake(&mut self) -> io::Result<()> {
        let State::Handshaking(connection) = mem::replace(&mut self.state, State::Failed) else {
            return Ok(());
        };
        let traffic = Traffic::new(*connection, self.record_limit).map_err(|err| self.fail(err))?;
        self.state = State::Traffic(Box::new(traffic));
        // Wiped when dropped, at the end of this function.
        let held = mem::take(&mut self.held);
        let State::Traffic(traffic) = &mut self.state else {
            unreachable!("just set");
        };
        let mut sealed = traffic.seal_data(&held, &mut self.outgoing);
        if sealed.is_ok() && self.close_notify {
            sealed = traffic.seal_close_notify(&mut self.outgoing);
        }
        sealed.map_err(|err| self.fail(err))
    }

    /// Ends the session for good after a TLS error: every later call fails.
    ///
    /// # Arguments
    ///
    /// * `err` - The error.
    ///
    /// # Returns
    ///
    /// `err`, to return.
    fn fail(&mut self, err: io::Error) -> io::Error {
        if err.kind() == io::ErrorKind::InvalidData {
            self.state = State::Failed;
            self.plaintext = 0..0;
        }
        err
    }
}

impl Traffic {
    /// Takes the keys and the key schedule from a connection whose handshake is over.
    ///
    /// # Arguments
    ///
    /// * `connection` - rustls's connection, at `WriteTraffic` with nothing to send.
    /// * `record_limit` - The records a sending key seals before the client updates it,
    ///   below the cipher's own limit; [`None`] keeps the cipher's.
    ///
    /// # Returns
    ///
    /// The record layer.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if rustls refuses the keys (its configuration
    /// doesn't allow extracting them), the session isn't TLS 1.3, or its cipher isn't one
    /// the record layer implements.
    fn new(connection: UnbufferedClientConnection, record_limit: Option<u64>) -> io::Result<Self> {
        let (secrets, kernel) = connection
            .dangerous_into_kernel_connection()
            .map_err(|err| tls_error(&err))?;
        if kernel.protocol_version() != ProtocolVersion::TLSv1_3 {
            return Err(protocol_error("a TLS session that isn't TLS 1.3"));
        }
        // TLS 1.2's suites aren't built in this crate, but another crate's features may
        // add them.
        #[allow(unreachable_patterns)]
        let cipher_limit = match kernel.negotiated_cipher_suite() {
            SupportedCipherSuite::Tls13(suite) => suite.common.confidentiality_limit,
            _ => return Err(protocol_error("a TLS session that isn't TLS 1.3")),
        };
        // Never past the cipher's limit, whatever a test asks for.
        let tx_limit = record_limit.map_or(cipher_limit, |limit| limit.min(cipher_limit));
        let (rx_seq, rx) = secrets.rx;
        let (tx_seq, tx) = secrets.tx;
        Ok(Self {
            opener: Opener::new(rx_seq, rx).map_err(|err| tls_error(&err))?,
            sealer: Sealer::new(tx_seq, tx).map_err(|err| tls_error(&err))?,
            kernel,
            tx_limit,
            fragment: Vec::new(),
        })
    }

    /// Seals the application's bytes into records of at most 16 KiB of content each,
    /// updating the sending key first whenever it reaches its limit.
    ///
    /// # Arguments
    ///
    /// * `data` - The bytes.
    /// * `outgoing` - Where the records go.
    ///
    /// # Returns
    ///
    /// `Ok(())` once sealed.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if a key update fails, or the key is exhausted.
    fn seal_data(&mut self, data: &[u8], outgoing: &mut Vec<u8>) -> io::Result<()> {
        for content in data.chunks(MAX_CONTENT) {
            self.seal(ContentType::ApplicationData, content, outgoing)?;
        }
        Ok(())
    }

    /// Seals the client's `close_notify`.
    ///
    /// # Arguments
    ///
    /// * `outgoing` - Where the record goes.
    ///
    /// # Returns
    ///
    /// `Ok(())` once sealed.
    ///
    /// # Errors
    ///
    /// As [`seal`](Self::seal).
    fn seal_close_notify(&mut self, outgoing: &mut Vec<u8>) -> io::Result<()> {
        self.seal(ContentType::Alert, &CLOSE_NOTIFY_ALERT, outgoing)
    }

    /// Seals one record, after updating the sending key if it reached its limit: the
    /// `KeyUpdate` takes the key's last sequence number below it.
    ///
    /// # Arguments
    ///
    /// * `content_type` - The record's type.
    /// * `content` - At most 16 KiB.
    /// * `outgoing` - Where the record goes.
    ///
    /// # Returns
    ///
    /// `Ok(())` once sealed.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if the key update fails, or the key is exhausted.
    fn seal(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        outgoing: &mut Vec<u8>,
    ) -> io::Result<()> {
        if self.sealer.seq().saturating_add(1) >= self.tx_limit {
            self.update_tx(false, outgoing)?;
        }
        self.sealer
            .seal(content_type, content, outgoing)
            .map_err(|err| tls_error(&err))
    }

    /// Updates the client's sending key: a `KeyUpdate` sealed under the current key,
    /// then rustls's next key, for every record after it (RFC 8446, §4.6.3).
    ///
    /// # Arguments
    ///
    /// * `update_requested` - Whether the server is asked to update its key too.
    /// * `outgoing` - Where the `KeyUpdate` goes.
    ///
    /// # Returns
    ///
    /// `Ok(())` once the next key is installed.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if rustls can't derive the key.
    fn update_tx(&mut self, update_requested: bool, outgoing: &mut Vec<u8>) -> io::Result<()> {
        let message = if update_requested {
            KeyUpdate::Requested
        } else {
            KeyUpdate::NotRequested
        }
        .message();
        self.sealer
            .seal(ContentType::Handshake, &message, outgoing)
            .map_err(|err| tls_error(&err))?;
        let (seq, secrets) = self
            .kernel
            .update_tx_secret()
            .map_err(|err| tls_error(&err))?;
        self.sealer = Sealer::new(seq, secrets).map_err(|err| tls_error(&err))?;
        Ok(())
    }

    /// Handles a record of handshake messages: whole ones are acted on, a message it
    /// cuts waits for the next record.
    ///
    /// # Arguments
    ///
    /// * `content` - The record's content.
    /// * `close_notify` - Whether the client sent its `close_notify`: it sends nothing
    ///   more, a key update's answer included.
    /// * `outgoing` - Where an answering `KeyUpdate` goes.
    ///
    /// # Returns
    ///
    /// `Ok(())` once handled.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a message the session refuses.
    fn handshake(
        &mut self,
        content: &[u8],
        close_notify: bool,
        outgoing: &mut Vec<u8>,
    ) -> io::Result<()> {
        if self.fragment.is_empty() {
            let rest = self.messages(content, close_notify, outgoing)?;
            return self.keep_fragment(rest.len(), content);
        }
        self.fragment.extend_from_slice(content);
        let gathered = mem::take(&mut self.fragment);
        let rest = self.messages(&gathered, close_notify, outgoing)?.len();
        self.keep_fragment(rest, &gathered)
    }

    /// Keeps the cut message at the end of `bytes`, for the next record.
    ///
    /// # Arguments
    ///
    /// * `rest` - The bytes at the end of `bytes` that aren't a whole message.
    /// * `bytes` - The messages handled.
    ///
    /// # Returns
    ///
    /// `Ok(())` once kept.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] past [`MAX_HANDSHAKE_MESSAGE`].
    fn keep_fragment(&mut self, rest: usize, bytes: &[u8]) -> io::Result<()> {
        if rest > MAX_HANDSHAKE_MESSAGE {
            return Err(protocol_error("a TLS handshake message over 64 KiB"));
        }
        self.fragment.clear();
        self.fragment
            .extend_from_slice(&bytes[bytes.len() - rest..]);
        Ok(())
    }

    /// Acts on each whole handshake message of `bytes`.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Messages, the last possibly cut.
    /// * `close_notify` - Whether the client sent its `close_notify`.
    /// * `outgoing` - Where an answering `KeyUpdate` goes.
    ///
    /// # Returns
    ///
    /// What follows the last whole message: the start of one, or nothing.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a message other than `KeyUpdate` or
    /// `NewSessionTicket`, a malformed one, a `KeyUpdate` with anything behind it in its
    /// record, or a key rustls can't derive.
    fn messages<'b>(
        &mut self,
        mut bytes: &'b [u8],
        close_notify: bool,
        outgoing: &mut Vec<u8>,
    ) -> io::Result<&'b [u8]> {
        // A message's header: its type, then its length as 3 bytes (RFC 8446, §4).
        while let Some(&[message_type, a, b, c]) = bytes.first_chunk::<4>() {
            let body_len = u32::from_be_bytes([0, a, b, c]) as usize;
            if body_len > MAX_HANDSHAKE_MESSAGE {
                return Err(protocol_error("a TLS handshake message over 64 KiB"));
            }
            let Some((body, rest)) = bytes[4..].split_at_checked(body_len) else {
                break;
            };
            match message_type {
                KEY_UPDATE => {
                    // The next record is under the next key, so nothing may follow the
                    // KeyUpdate in its record (RFC 8446, §5.1).
                    if !rest.is_empty() {
                        return Err(protocol_error("a TLS KeyUpdate not at its record's end"));
                    }
                    let update_requested = match body {
                        [0] => false,
                        [1] => true,
                        _ => return Err(protocol_error("a malformed TLS KeyUpdate")),
                    };
                    let (seq, secrets) = self
                        .kernel
                        .update_rx_secret()
                        .map_err(|err| tls_error(&err))?;
                    self.opener = Opener::new(seq, secrets).map_err(|err| tls_error(&err))?;
                    // Answered by the client's own KeyUpdate, unless it sent its last
                    // record already.
                    if update_requested && !close_notify {
                        self.update_tx(false, outgoing)?;
                    }
                }
                NEW_SESSION_TICKET => self
                    .kernel
                    .handle_new_session_ticket(body)
                    .map_err(|err| tls_error(&err))?,
                other => {
                    return Err(protocol_error(&format!(
                        "the TLS handshake message {other} after the handshake"
                    )));
                }
            }
            bytes = rest;
        }
        Ok(bytes)
    }
}

/// Encodes a handshake record rustls has ready at the end of `outgoing`.
///
/// # Arguments
///
/// * `data` - rustls's record.
/// * `outgoing` - Where it goes.
fn encode(data: &mut EncodeTlsData<'_, ClientConnectionData>, outgoing: &mut Vec<u8>) {
    let start = outgoing.len();
    // Asked with no room, rustls says how much the record needs.
    let required = match data.encode(&mut []) {
        Ok(_) => return,
        Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
            required_size
        }
        Err(EncodeError::AlreadyEncoded) => return,
    };
    outgoing.resize(start + required, 0);
    match data.encode(&mut outgoing[start..]) {
        Ok(n) => outgoing.truncate(start + n),
        // Sized as rustls asked: unreachable, but nothing is sent half-encoded.
        Err(_) => outgoing.truncate(start),
    }
}

/// The error of every call after the session failed.
///
/// # Returns
///
/// An [`io::ErrorKind::InvalidData`] error.
fn failed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "the TLS session failed earlier")
}

/// Turns a TLS error into an IO one, which ends the session.
///
/// # Arguments
///
/// * `err` - The error.
///
/// # Returns
///
/// An [`io::ErrorKind::InvalidData`] error saying it.
fn tls_error(err: &dyn fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err.to_string())
}

/// A TLS protocol error the session found itself.
///
/// # Arguments
///
/// * `what` - What was wrong.
///
/// # Returns
///
/// An [`io::ErrorKind::InvalidData`] error saying it.
fn protocol_error(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

#[cfg(test)]
mod tests;
