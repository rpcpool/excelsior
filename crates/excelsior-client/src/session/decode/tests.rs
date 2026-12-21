//! Tests of [`decode`]: each kind a `ServerMessage` holds, an event frozen over its own
//! bytes, and every malformed envelope.

use excelsior_prost::v1::{self, server_message::Kind};
use prost::Message as _;

use super::*;
use crate::alloc::{BufPtr, HeapAllocator};

/// Reads `payload`'s envelope.
///
/// # Arguments
///
/// * `payload` - A data frame's payload.
///
/// # Returns
///
/// What it held.
fn decoded(payload: &[u8]) -> Result<Envelope, ProtocolError> {
    envelope(payload)
}

/// The encoding of a `ServerMessage` holding `kind`.
///
/// # Arguments
///
/// * `kind` - What it holds.
///
/// # Returns
///
/// The bytes.
fn message(kind: Kind) -> Vec<u8> {
    v1::ServerMessage { kind: Some(kind) }.encode_to_vec()
}

/// A valid `Joined`.
///
/// # Returns
///
/// The message.
fn joined_message() -> v1::Joined {
    v1::Joined {
        session_id: (1..=16).collect(),
        instance_id: 0xfeed,
        server_version: "excelsior/0.1.0".into(),
        protocol_version: u32::from(PROTOCOL_VERSION),
        delta_max_accounts: 4096,
        delta_min_data_len: 8192,
    }
}

/// An event's range is exactly its own bytes, without the envelope, and the receiver's
/// half makes and parses the event from them.
#[test]
fn an_event_is_its_own_bytes() {
    let event_message = v1::Event {
        payload: Some(v1::event::Payload::SlotStatus(v1::SlotStatus {
            slot: 42,
            ..v1::SlotStatus::default()
        })),
    };
    let bytes = message(Kind::Event(event_message.clone()));
    let Ok(Envelope::Event(range)) = decoded(&bytes) else {
        panic!("expected an event");
    };
    assert_eq!(&bytes[range.clone()], event_message.encode_to_vec());
    let ptr = BufPtr::from_box(bytes.into_boxed_slice());
    let view = event::<HeapAllocator>(ptr, range).expect("an event");
    assert_eq!(view.into_inner().as_ref(), event_message.encode_to_vec());
}

/// The envelope leaves an event's contents unchecked; the receiver's half refuses one
/// that doesn't parse.
#[test]
fn a_malformed_event_is_refused_by_the_receivers_half() {
    // Field 1, length 2: a varint field whose value runs past the end.
    let bytes = vec![0x0a, 0x02, 0x08, 0xff];
    let Ok(Envelope::Event(range)) = decoded(&bytes) else {
        panic!("the envelope passes it");
    };
    let ptr = BufPtr::from_box(bytes.into_boxed_slice());
    assert!(matches!(
        event::<HeapAllocator>(ptr, range),
        Err(ProtocolError::Malformed(_))
    ));
}

/// `Joined` reads its fields, once its wire protocol version is this client's.
#[test]
fn joined_reads_its_fields() {
    let Ok(Envelope::Joined(joined)) = decoded(&message(Kind::Joined(joined_message()))) else {
        panic!("expected Joined");
    };
    assert_eq!(
        joined,
        Joined {
            session_id: Uuid::from_bytes(std::array::from_fn(|i| i as u8 + 1)),
            instance_id: 0xfeed,
            server_version: "excelsior/0.1.0".into(),
            delta_max_accounts: 4096,
            delta_min_data_len: 8192,
        }
    );
}

/// A server that sends no delta limits, as one with deltas off may, reads as 0 for both.
#[test]
fn absent_delta_limits_read_as_zero() {
    let joined = v1::Joined {
        delta_max_accounts: 0,
        delta_min_data_len: 0,
        ..joined_message()
    };
    let Ok(Envelope::Joined(joined)) = decoded(&message(Kind::Joined(joined))) else {
        panic!("expected Joined");
    };
    assert_eq!(
        (joined.delta_max_accounts, joined.delta_min_data_len),
        (0, 0)
    );
}

/// A session id that is missing or isn't 16 bytes is malformed.
#[test]
fn a_session_id_must_be_16_bytes() {
    for id in [vec![], vec![1; 15], vec![1; 17]] {
        let joined = v1::Joined {
            session_id: id.clone(),
            ..joined_message()
        };
        assert!(
            matches!(
                decoded(&message(Kind::Joined(joined))),
                Err(ProtocolError::Malformed(_))
            ),
            "{} bytes",
            id.len()
        );
    }
}

/// A server version that isn't UTF-8 is read lossily, not refused.
#[test]
fn a_server_version_that_is_not_utf8_is_read_lossily() {
    let mut bytes = message(Kind::Joined(v1::Joined {
        server_version: "ab".into(),
        ..joined_message()
    }));
    // The version's bytes, wherever its field sits in the message.
    let at = bytes
        .windows(2)
        .position(|window| window == b"ab")
        .expect("the version's bytes");
    bytes[at] = 0xff;
    let Ok(Envelope::Joined(joined)) = decoded(&bytes) else {
        panic!("expected Joined");
    };
    assert_eq!(joined.server_version, "\u{fffd}b");
}

/// A `Joined` naming any wire protocol version but this client's is refused with both
/// versions: one from a newer server, the largest, and 0, a server older than the field,
/// which sends none.
#[test]
fn joined_must_name_this_clients_protocol_version() {
    for server in [0, u32::from(PROTOCOL_VERSION) + 1, u32::MAX] {
        let joined = v1::Joined {
            protocol_version: server,
            ..joined_message()
        };
        let error = decoded(&message(Kind::Joined(joined))).unwrap_err();
        assert!(
            matches!(
                error,
                ProtocolError::VersionMismatch { server: got, client }
                    if got == server && client == PROTOCOL_VERSION
            ),
            "{server}: {error:?}"
        );
    }
}

/// `FilterUpdated` reads its request id, the largest included.
#[test]
fn filter_updated_reads_its_request_id() {
    for id in [0, 1, u64::MAX] {
        let bytes = message(Kind::FilterUpdated(v1::FilterUpdated { request_id: id }));
        assert!(matches!(decoded(&bytes), Ok(Envelope::FilterUpdated(r)) if r.get() == id));
    }
}

/// A message holding none of the kinds this client knows is unknown, to be ignored,
/// whether it holds nothing or only fields this client doesn't know.
#[test]
fn a_message_with_no_kind_is_unknown() {
    assert!(matches!(decoded(&[]), Ok(Envelope::Unknown)));
    // Field 15, a varint: a field a later server may add.
    assert!(matches!(decoded(&[0x78, 0x01]), Ok(Envelope::Unknown)));
    // Field 9, length-delimited: a kind a later server may add.
    assert!(matches!(
        decoded(&[0x4a, 0x01, 0x00]),
        Ok(Envelope::Unknown)
    ));
}

/// Fields this client doesn't know are skipped beside a kind.
#[test]
fn unknown_fields_beside_a_kind_are_skipped() {
    let mut bytes = vec![0x78, 0x01];
    bytes.extend(message(Kind::FilterUpdated(v1::FilterUpdated {
        request_id: 5,
    })));
    assert!(matches!(decoded(&bytes), Ok(Envelope::FilterUpdated(r)) if r.get() == 5));
}

/// Of two kinds, the last wins, as protobuf reads a oneof.
#[test]
fn the_last_kind_wins() {
    let mut bytes = message(Kind::Joined(joined_message()));
    bytes.extend(message(Kind::FilterUpdated(v1::FilterUpdated {
        request_id: 9,
    })));
    assert!(matches!(decoded(&bytes), Ok(Envelope::FilterUpdated(r)) if r.get() == 9));
}

/// Bytes that aren't a `ServerMessage` are malformed: a broken varint, a length past the
/// end, a kind's field with the wrong wire type, or a kind whose body doesn't parse.
#[test]
fn malformed_envelopes_are_refused() {
    for bytes in [
        vec![0xff, 0xff, 0xff],
        vec![0x0a, 0x05, 0x00],
        vec![0x08, 0x01],
        vec![0x1a, 0x01, 0xff],
    ] {
        assert!(
            matches!(decoded(&bytes), Err(ProtocolError::Malformed(_))),
            "{bytes:?}"
        );
    }
}
