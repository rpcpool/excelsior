//! The excelsior wire protocol's messages, as `prost` types generated from
//! `proto/excelsior/v1` at build time.
//!
//! These are for clients, and for tests that check the server's encoders: they own their
//! data (`Vec`, `String`), so the server's hot path doesn't use them.
//!
//! A client sends [`v1::ClientMessage`] frames and reads [`v1::ServerMessage`] frames, each
//! behind a 4-byte little-endian header, after the `EXC1` preamble and a hello frame, which
//! is fixed binary and not a protobuf message; see `PROTOCOL.md` beside the `.proto` files.
//!
//! # Examples
//!
//! ```
//! use excelsior_prost::v1::{ClientMessage, Join, Subscription, client_message};
//! use prost::Message;
//!
//! let join = ClientMessage {
//!     kind: Some(client_message::Kind::Join(Join {
//!         subscription: Some(Subscription {
//!             block_meta: true,
//!             ..Subscription::default()
//!         }),
//!     })),
//! };
//! let bytes = join.encode_to_vec();
//! assert_eq!(ClientMessage::decode(&bytes[..])?, join);
//! # Ok::<(), prost::DecodeError>(())
//! ```

/// Package `excelsior.v1`: `session.proto` and `events.proto`.
#[allow(
    clippy::large_enum_variant,
    reason = "generated: prost inlines each oneof's messages in its enum"
)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/excelsior.v1.rs"));
}

/// The include root of the `.proto` files these types are generated from:
/// `excelsior/v1/session.proto` and `excelsior/v1/events.proto` are below it.
///
/// For a build script that generates code of its own from the schema, with this crate as a
/// build dependency. It is the directory in the source tree this crate was built from, so
/// it exists for a path or git dependency.
pub const PROTO_INCLUDE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../proto");

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::{
        PROTO_INCLUDE_DIR,
        v1::{self, *},
    };

    /// The include root holds both `.proto` files of package `excelsior.v1`.
    #[test]
    fn the_include_root_holds_the_schema() {
        let root = std::path::Path::new(PROTO_INCLUDE_DIR);
        for file in ["excelsior/v1/session.proto", "excelsior/v1/events.proto"] {
            assert!(
                root.join(file).is_file(),
                "{file} is not below {PROTO_INCLUDE_DIR}"
            );
        }
    }

    /// Every message the client sends round-trips.
    #[test]
    fn client_messages_round_trip() {
        let join = ClientMessage {
            kind: Some(client_message::Kind::Join(Join {
                subscription: Some(Subscription {
                    account: vec![AccountRule {
                        rule_id: 1,
                        all_of: vec![AccountCondition {
                            condition: Some(account_condition::Condition::AddressIsOneOf(
                                Addresses {
                                    addresses: vec![vec![1; 32]],
                                    address_list_id: 0,
                                },
                            )),
                        }],
                        ..AccountRule::default()
                    }],
                    block_meta: true,
                    ..Subscription::default()
                }),
            })),
        };
        let update = ClientMessage {
            kind: Some(client_message::Kind::UpdateFilter(UpdateFilter {
                request_id: 7,
                change: Some(FilterChange {
                    changes: vec![RuleChange {
                        change: Some(rule_change::Change::Remove(1)),
                    }],
                    ..FilterChange::default()
                }),
            })),
        };
        for message in [join, update] {
            let bytes = message.encode_to_vec();
            assert_eq!(ClientMessage::decode(&bytes[..]).unwrap(), message);
        }
    }

    /// A server event round-trips, and the event field is tag 1, so its key is one byte.
    #[test]
    fn server_event_round_trips() {
        let event = ServerMessage {
            kind: Some(server_message::Kind::Event(Event {
                payload: Some(event::Payload::Account(Account {
                    pubkey: vec![2; 32],
                    lamports: 5,
                    data: vec![9; 10],
                    ..Account::default()
                })),
            })),
        };
        let bytes = event.encode_to_vec();
        assert_eq!(bytes[0], (1 << 3) | 2, "field 1, length-delimited");
        assert_eq!(ServerMessage::decode(&bytes[..]).unwrap(), event);
    }

    /// A deshred transaction round-trips with its data set's exclusive end and a V1
    /// message's configuration, whose unset values stay absent.
    #[test]
    fn deshred_v1_transaction_round_trips() {
        let event = Event {
            payload: Some(event::Payload::DeshredTransaction(DeshredTransaction {
                slot: 3,
                shred_index_start: 2,
                shred_index_end_exclusive: 9,
                message: Some(v1::Message {
                    version: MessageVersion::V1 as i32,
                    recent_blockhash: vec![4; 32],
                    config: Some(TransactionConfig {
                        priority_fee: Some(5_000),
                        compute_unit_limit: Some(0),
                        loaded_accounts_data_size_limit: None,
                        heap_size: None,
                    }),
                    ..v1::Message::default()
                }),
                ..DeshredTransaction::default()
            })),
        };
        let decoded = Event::decode(&event.encode_to_vec()[..]).unwrap();
        assert_eq!(decoded, event);
        let Some(event::Payload::DeshredTransaction(tx)) = decoded.payload else {
            panic!("not a deshred transaction");
        };
        let config = tx.message.unwrap().config.unwrap();
        assert_eq!(config.compute_unit_limit, Some(0), "present though zero");
        assert_eq!(config.heap_size, None);
    }
}
