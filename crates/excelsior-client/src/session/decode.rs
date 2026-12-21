//! Reads a data frame's `ServerMessage`, in two halves: the runtime reads the envelope
//! ([`envelope`]: which kind, and checks `Joined` and `FilterUpdated` whole), and the
//! receiver makes and checks the event ([`event`]), in the allocator's own buffer, once.

use std::ops::Range;

use excelsior_proto::RequestId;
use excelsior_wire::PROTOCOL_VERSION;
use protoview::{
    DecodeError,
    wire::{Scanner, WireType, read_length_delimited},
};
use uuid::Uuid;

use crate::{
    alloc::{BufPtr, PayloadAllocator},
    connection::Joined,
    error::ProtocolError,
};

/// `ServerMessage.event`'s field number.
const EVENT: u32 = 1;
/// `ServerMessage.joined`'s field number.
const JOINED: u32 = 2;
/// `ServerMessage.filter_updated`'s field number.
const FILTER_UPDATED: u32 = 3;
/// `Joined.session_id`'s field number.
const SESSION_ID: u32 = 1;
/// A UUID's length.
const UUID_LEN: u32 = 16;

/// What a data frame's envelope held.
#[derive(Debug, PartialEq, Eq)]
pub enum Envelope {
    /// An event: these bytes of the payload, not checked yet.
    Event(Range<usize>),
    /// The join's answer, checked.
    Joined(Joined),
    /// An update's answer.
    FilterUpdated(RequestId),
    /// None of the kinds this client knows: a kind a newer server sends, or an empty
    /// message, which PROTOCOL.md says to ignore.
    Unknown,
}

/// Reads a data frame's `ServerMessage` envelope, on the runtime: which kind it holds,
/// and that kind's bytes. An event's contents are left for the receiver to check.
///
/// # Arguments
///
/// * `payload` - The frame's payload.
///
/// # Returns
///
/// What it held.
///
/// # Errors
///
/// [`ProtocolError::Malformed`] if it isn't a `ServerMessage`, or its `Joined` or
/// `FilterUpdated` doesn't parse; [`ProtocolError::VersionMismatch`] if its `Joined`
/// names another wire protocol version. A message holding none of the kinds this
/// client knows is [`Envelope::Unknown`], not an error.
pub fn envelope(payload: &[u8]) -> Result<Envelope, ProtocolError> {
    let mut scanner = Scanner::new(payload)?;
    // A oneof: the last of its fields wins, as protobuf reads it.
    let mut kind = None;
    while let Some(field) = scanner.next_field()? {
        if matches!(field.number, EVENT | JOINED | FILTER_UPDATED) {
            if field.wire_type != WireType::LengthDelimited {
                return Err(DecodeError::UnexpectedWireType {
                    field: field.number,
                    wire_type: field.wire_type,
                }
                .into());
            }
            kind = Some((field.number, field.payload as usize));
        }
    }
    let Some((number, at)) = kind else {
        return Ok(Envelope::Unknown);
    };
    let body = read_length_delimited(payload, at)?;
    match number {
        EVENT => {
            let start = body.as_ptr() as usize - payload.as_ptr() as usize;
            Ok(Envelope::Event(start..start + body.len()))
        }
        JOINED => Ok(Envelope::Joined(joined(body)?)),
        _ => {
            let updated = excelsior_protoview::FilterUpdated::parse(body)?;
            Ok(Envelope::FilterUpdated(RequestId::new(
                updated.request_id(),
            )))
        }
    }
}

/// Makes an event of the bytes [`envelope`] found, in the allocator's own buffer, and
/// checks it: on the receiver.
///
/// # Arguments
///
/// * `ptr` - The frame's payload.
/// * `range` - The event's bytes within it.
///
/// # Returns
///
/// The event.
///
/// # Errors
///
/// [`ProtocolError::Malformed`] if the event doesn't parse.
pub fn event<A: PayloadAllocator>(
    ptr: BufPtr,
    range: Range<usize>,
) -> Result<excelsior_protoview::Event<A::Buf>, ProtocolError> {
    Ok(excelsior_protoview::Event::parse(A::into_buf(ptr, range))?)
}

/// Reads a `Joined`.
///
/// # Arguments
///
/// * `body` - Its bytes.
///
/// # Returns
///
/// The [`Joined`]; a server version that isn't UTF-8 is read lossily.
///
/// # Errors
///
/// [`ProtocolError::Malformed`] if it doesn't parse, or its session id is missing or
/// isn't 16 bytes; [`ProtocolError::VersionMismatch`] if it names a wire protocol version
/// other than this client's [`PROTOCOL_VERSION`].
fn joined(body: &[u8]) -> Result<Joined, ProtocolError> {
    let view = excelsior_protoview::Joined::parse(body)?;
    // A server older than the field sends none, which reads as 0: never this client's.
    let protocol_version = view.protocol_version();
    if protocol_version != u32::from(PROTOCOL_VERSION) {
        return Err(ProtocolError::VersionMismatch {
            server: protocol_version,
            client: PROTOCOL_VERSION,
        });
    }
    // The view checks the id's length when it is there; it must be there too.
    let mut scanner = Scanner::new(body)?;
    let mut has_id = false;
    while let Some(field) = scanner.next_field()? {
        has_id |= field.number == SESSION_ID;
    }
    if !has_id {
        return Err(DecodeError::FixedBytesLenMismatch {
            field: SESSION_ID,
            expected: UUID_LEN,
            actual: 0,
        }
        .into());
    }
    Ok(Joined {
        session_id: Uuid::from_bytes(view.session_id()),
        instance_id: view.instance_id(),
        server_version: String::from_utf8_lossy(view.server_version_bytes()).into_owned(),
        delta_max_accounts: view.delta_max_accounts(),
        delta_min_data_len: view.delta_min_data_len(),
    })
}

#[cfg(test)]
mod tests;
