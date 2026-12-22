//! Tests of [`ToProst`]: every kind, every field set, comes back as prost decodes it, from
//! any buffer type.

use v1::event::Payload as P;

use super::*;

/// A message with every field set: keys, header, lookups, a V1 config.
///
/// # Returns
///
/// The message.
fn message() -> v1::Message {
    v1::Message {
        version: v1::MessageVersion::V1 as i32,
        header: Some(v1::MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 1,
            num_readonly_unsigned_accounts: 3,
        }),
        account_keys: vec![vec![1; 32], vec![2; 32]],
        recent_blockhash: vec![3; 32],
        instructions: vec![v1::CompiledInstruction {
            program_id_index: 1,
            accounts: vec![0, 1],
            data: b"ix".to_vec(),
        }],
        address_table_lookups: vec![v1::AddressTableLookup {
            account_key: vec![4; 32],
            writable_indexes: vec![0],
            readonly_indexes: vec![1, 2],
        }],
        config: Some(v1::TransactionConfig {
            priority_fee: Some(5),
            compute_unit_limit: Some(200_000),
            loaded_accounts_data_size_limit: Some(64 << 10),
            heap_size: Some(32 << 10),
        }),
    }
}

/// A reward with every field set.
///
/// # Returns
///
/// The reward.
fn reward() -> v1::Reward {
    v1::Reward {
        pubkey: vec![13; 32],
        lamports: -42,
        post_balance: 1_000,
        reward_type: v1::RewardType::Voting as i32,
        commission_bps: Some(1_000),
    }
}

/// A status meta with every field set, every optional list present.
///
/// # Returns
///
/// The meta.
fn meta() -> v1::TransactionStatusMeta {
    let token_balance = v1::TokenBalance {
        account_index: 1,
        mint: vec![10; 32],
        owner: vec![11; 32],
        program_id: vec![12; 32],
        decimals: 6,
        amount: 1_500_000,
    };
    v1::TransactionStatusMeta {
        err: Some(v1::TransactionError {
            kind: v1::TransactionErrorKind::InstructionError as i32,
            instruction_index: Some(1),
            instruction_error: v1::InstructionErrorKind::Custom as i32,
            custom_code: Some(6_001),
            account_index: None,
        }),
        fee: 5_000,
        pre_balances: vec![10, 20],
        post_balances: vec![5, 25],
        inner_instructions: Some(v1::InnerInstructionsList {
            items: vec![v1::InnerInstructions {
                index: 0,
                instructions: vec![v1::InnerInstruction {
                    program_id_index: 2,
                    accounts: vec![1],
                    data: b"inner".to_vec(),
                    stack_height: Some(2),
                }],
            }],
        }),
        log_messages: Some(v1::LogMessages {
            items: vec!["Program log: hi".into()],
        }),
        pre_token_balances: Some(v1::TokenBalances {
            items: vec![token_balance.clone()],
        }),
        post_token_balances: Some(v1::TokenBalances {
            items: vec![token_balance],
        }),
        rewards: Some(v1::Rewards {
            items: vec![reward()],
        }),
        loaded_addresses: Some(v1::LoadedAddresses {
            writable: vec![vec![5; 32]],
            readonly: vec![vec![6; 32]],
        }),
        return_data: Some(v1::ReturnData {
            program_id: vec![7; 32],
            data: b"ret".to_vec(),
        }),
        compute_units_consumed: Some(1_234),
        cost_units: Some(5_678),
    }
}

/// One event of each kind, every field set to a value other than its default.
///
/// # Returns
///
/// The events, in the schema's order.
fn every_kind() -> Vec<v1::Event> {
    let aggregate = || v1::VotesAggregate {
        signature: vec![8; 96],
        bitmap: vec![0b1011],
    };
    [
        P::Account(v1::Account {
            slot: 1,
            bank_id: 2,
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            lamports: 3,
            rent_epoch: 4,
            executable: true,
            write_version: 5,
            txn_signature: Some(vec![9; 64]),
            data: b"account data".to_vec(),
        }),
        P::Transaction(v1::Transaction {
            slot: 1,
            bank_id: 2,
            index: 3,
            signature: vec![9; 64],
            message_hash: vec![4; 32],
            is_vote: true,
            meta: Some(meta()),
            signatures: vec![vec![9; 64], vec![10; 64]],
            message: Some(message()),
        }),
        P::Entry(v1::Entry {
            slot: 1,
            bank_id: 2,
            index: 3,
            num_hashes: 4,
            hash: vec![5; 32],
            executed_transaction_count: 6,
            starting_transaction_index: 7,
        }),
        P::DeshredTransaction(v1::DeshredTransaction {
            slot: 1,
            signature: vec![9; 64],
            is_vote: true,
            loaded_addresses: Some(v1::LoadedAddresses {
                writable: vec![vec![5; 32]],
                readonly: vec![vec![6; 32]],
            }),
            shred_index_start: 10,
            shred_index_end_exclusive: 12,
            signatures: vec![vec![9; 64]],
            message: Some(message()),
        }),
        P::SlotStatus(v1::SlotStatus {
            slot: 77,
            parent: 76,
            status: v1::SlotStatusKind::Finalized as i32,
            bank_id: 12,
        }),
        P::BankStarted(v1::BankStarted {
            slot: 78,
            bank_id: 13,
        }),
        P::BankDiscarded(v1::BankDiscarded {
            slot: 78,
            bank_id: 13,
        }),
        P::BlockMeta(v1::BlockMeta {
            slot: 1,
            bank_id: 2,
            parent_slot: 0,
            parent_blockhash: vec![14; 32],
            blockhash: vec![15; 32],
            block_time: Some(-1),
            block_height: Some(3),
            executed_transaction_count: 4,
            entry_count: 5,
            num_partitions: Some(6),
            rewards: vec![reward(), reward()],
        }),
        P::BlockFooter(v1::BlockFooter {
            slot: 1,
            bank_id: 2,
            bank_hash: vec![3; 32],
            producer_time_nanos: 4,
            user_agent: b"agave/4.3.2".to_vec(),
            final_cert: Some(v1::BlockFinalizationCert {
                slot: 1,
                block_id: vec![5; 32],
                final_aggregate: Some(aggregate()),
                notar_aggregate: Some(aggregate()),
            }),
            skip_reward_cert: Some(v1::SkipRewardCert {
                slot: 0,
                signature: vec![8; 96],
                bitmap: vec![1],
            }),
            notar_reward_cert: Some(v1::NotarRewardCert {
                slot: 0,
                block_id: vec![6; 32],
                signature: vec![8; 96],
                bitmap: vec![3],
            }),
        }),
        P::Program(v1::Account {
            slot: 1,
            bank_id: 2,
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            lamports: 3,
            rent_epoch: 4,
            executable: false,
            write_version: 5,
            txn_signature: Some(vec![9; 64]),
            data: b"program data".to_vec(),
        }),
        P::ProgramBuffer(v1::ProgramBuffer {
            slot: 1,
            bank_id: 2,
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            lamports: 3,
            rent_epoch: 4,
            executable: true,
            write_version: 5,
            txn_signature: Some(vec![9; 64]),
            authority: Some(vec![6; 32]),
            data_len: 405_317,
        }),
        P::ClosedTokenAccount(v1::ClosedTokenAccount {
            slot: 1,
            bank_id: 2,
            pubkey: vec![1; 32],
            program_id: vec![2; 32],
            mint: vec![3; 32],
            token_owner: vec![4; 32],
            amount: 5,
            decimals: 6,
            txn_signature: vec![9; 64],
            transaction_index: 7,
        }),
    ]
    .into_iter()
    .map(|payload| v1::Event {
        payload: Some(payload),
    })
    .collect()
}

/// Every kind comes back as prost encoded it, every field included.
#[test]
fn every_kind_comes_back_whole() {
    let events = every_kind();
    assert_eq!(events.len(), 12, "one per payload field");
    for sent in events {
        let view = excelsior_protoview::Event::parse(sent.encode_to_vec()).expect("an event");
        assert_eq!(view.to_prost().expect("decodes"), sent);
    }
}

/// Fields left at their defaults come back at their defaults: absent optionals stay
/// absent. The message hash is 32 bytes, as parsing requires.
#[test]
fn default_fields_come_back_default() {
    let sent = v1::Event {
        payload: Some(P::Transaction(v1::Transaction {
            message_hash: vec![0; 32],
            ..v1::Transaction::default()
        })),
    };
    let view = excelsior_protoview::Event::parse(sent.encode_to_vec()).expect("an event");
    assert_eq!(view.to_prost().expect("decodes"), sent);
}

/// A payload whose fields are all at their defaults is still that payload: bank 0 of
/// slot 0 discarded, and a status whose parent field the server left out, which reads as
/// parent 0.
#[test]
fn a_payload_with_every_field_default_is_still_there() {
    let discarded = v1::Event {
        payload: Some(P::BankDiscarded(v1::BankDiscarded {
            slot: 0,
            bank_id: 0,
        })),
    };
    let bytes = discarded.encode_to_vec();
    // Field 15 (tag 0x7a), length-delimited, empty.
    assert_eq!(bytes, [0x7a, 0x00]);
    let view = excelsior_protoview::Event::parse(bytes).expect("an event");
    assert_eq!(view.to_prost().expect("decodes"), discarded);
    let status = v1::Event {
        payload: Some(P::SlotStatus(v1::SlotStatus {
            slot: 5,
            parent: 0,
            status: v1::SlotStatusKind::Processed as i32,
            bank_id: 1,
        })),
    };
    let view = excelsior_protoview::Event::parse(status.encode_to_vec()).expect("an event");
    assert_eq!(view.to_prost().expect("decodes"), status);
}

/// An event with no payload, or one of a kind newer than this client, has none.
#[test]
fn an_unknown_kind_has_no_payload() {
    // Field 17 (tag 0x8a 0x01), length-delimited, empty: a kind this schema doesn't have.
    for bytes in [&[][..], &[0x8a, 0x01, 0x00][..]] {
        let view = excelsior_protoview::Event::parse(bytes).expect("an event");
        assert_eq!(
            view.to_prost().expect("decodes"),
            v1::Event { payload: None }
        );
    }
}

/// A `string` that isn't UTF-8 passes the view's check, which reads strings only when
/// asked, but not prost's.
#[test]
fn a_string_that_is_not_utf8_is_an_error() {
    let mut sent = v1::Event {
        payload: Some(P::Transaction(v1::Transaction {
            message_hash: vec![0; 32],
            meta: Some(v1::TransactionStatusMeta {
                log_messages: Some(v1::LogMessages {
                    items: vec!["zz".to_owned()],
                }),
                ..v1::TransactionStatusMeta::default()
            }),
            ..v1::Transaction::default()
        })),
    }
    .encode_to_vec();
    // The log line is the only `zz` in the encoding: corrupt it in place.
    let at = sent
        .windows(2)
        .position(|pair| pair == b"zz")
        .expect("the log line");
    sent[at..at + 2].copy_from_slice(&[0xff, 0xfe]);
    let view = excelsior_protoview::Event::parse(sent).expect("the view accepts it");
    assert!(view.to_prost().is_err());
}

/// Any buffer type works: borrowed, boxed, reference-counted.
#[test]
fn any_buffer_type_works() {
    let sent = every_kind().swap_remove(0);
    let bytes = sent.encode_to_vec();
    let boxed =
        excelsior_protoview::Event::parse(bytes.clone().into_boxed_slice()).expect("an event");
    let counted = excelsior_protoview::Event::parse(std::rc::Rc::<[u8]>::from(bytes.clone()))
        .expect("an event");
    let borrowed = excelsior_protoview::Event::parse(bytes.as_slice()).expect("an event");
    assert_eq!(borrowed.to_prost().expect("decodes"), sent);
    assert_eq!(boxed.to_prost().expect("decodes"), sent);
    assert_eq!(counted.to_prost().expect("decodes"), sent);
}

/// A lookup table's address is 32 bytes: parsing refuses one short, one long, or absent.
#[test]
fn a_lookup_table_address_not_32_bytes_is_refused() {
    for key_len in [0, 31, 33] {
        let mut message = message();
        message.address_table_lookups[0].account_key = vec![4; key_len];
        let sent = v1::Event {
            payload: Some(P::Transaction(v1::Transaction {
                message_hash: vec![0; 32],
                message: Some(message),
                ..v1::Transaction::default()
            })),
        };
        assert!(
            excelsior_protoview::Event::parse(sent.encode_to_vec()).is_err(),
            "a {key_len}-byte account_key parsed"
        );
    }
}
