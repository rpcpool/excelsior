//! TLS 1.3's record layer once the handshake is over (RFC 8446, §5): records sealed into
//! memory the caller provides and opened in place, with no allocation, and the few
//! messages a record carries after the handshake.
//!
//! ```ignore
//! let mut sealer = Sealer::new(key, &iv, sequence);
//! let written = sealer.seal_into(ContentType::ApplicationData, b"frame", &mut out)?;
//!
//! let total = record_len(&incoming)?.expect("a whole header").total;
//! let opened = opener.open(&mut incoming[..total])?;
//! let content = &incoming[opened.content];
//! ```
//!
//! | To | Call |
//! |---|---|
//! | seal one record into a buffer | [`Sealer::seal_into`], sized with [`sealed_len`] |
//! | know whether a whole record is buffered | [`record_len`] |
//! | open a record in place | [`Opener::open`] |
//! | read an alert | [`Alert::parse`] |
//! | send `close_notify`, or a `KeyUpdate` | [`CLOSE_NOTIFY_ALERT`], [`KeyUpdate::message`] |
//! | plug in an AEAD library | implement [`RecordKey`] |
//!
//! ```text
//!  record:  type 23 │ 0x0303 │ length (u16) │ ciphertext of (content │ type │ zeros) │ tag
//!           └────────── header, 5 bytes: the AEAD's additional data ─┘                16 bytes
//!  nonce:   the key's IV, its last 8 bytes XORed with the record's sequence number
//! ```
//!
//! The module depends on no AEAD library: the caller implements [`RecordKey`] for its own.
//! The nonces and the sequence numbers are the module's. A key is used for at most 2^64
//! − 1 records; how many it may seal below that (a cipher's confidentiality limit) is the
//! caller's to count, with [`Sealer::sequence`].
//!
//! Sans-IO: nothing here reads or writes a socket.

mod key;
mod message;
mod record;

pub(crate) use self::{
    key::{AeadError, NONCE_LEN, RecordKey, TAG_LEN},
    message::{Alert, AlertDescription, CLOSE_NOTIFY_ALERT, KeyUpdate},
    record::{
        ContentType, HEADER_LEN, MAX_CONTENT, MAX_RECORD, Opened, Opener, RecordError, Sealer,
        record_len, sealed_len,
    },
};

#[cfg(test)]
mod no_alloc_tests;
#[cfg(test)]
mod test_key;
