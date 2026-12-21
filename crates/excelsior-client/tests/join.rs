//! `Connection::join`: what the `Join` carries, what the join resolves to, and every way it
//! fails.

mod support;
use support::subscription_of;

use std::{io, pin::pin};

use excelsior_client::{
    ErrorCode, JoinError, Joined, Kind, PROTOCOL_VERSION, ProtocolError, Subscription, filter,
};
use excelsior_prost::v1;
use futures_lite::future::{block_on, poll_once};
use support::{
    DELTA_MAX_ACCOUNTS, DELTA_MIN_DATA_LEN, FakeServer, INSTANCE, SERVER_VERSION, SESSION_ID,
    ServerEnd, TestRuntime, connect, next_slot, script, session_with, within,
};

const A: [u8; 32] = [0xa; 32];
const B: [u8; 32] = [0xb; 32];

/// Joins with `subscription`, and returns the `Join` the server read.
///
/// # Arguments
///
/// * `subscription` - The subscription.
///
/// # Returns
///
/// The `Join`'s subscription.
fn join_sent<R: TestRuntime>(subscription: Subscription) -> v1::Subscription {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let (_s, _r, _e, join) = session_with(&server, &client, subscription);
    join.subscription.expect("a subscription")
}

/// Starts a join, with the server's side scripted by `steps` after it read the opening.
///
/// # Arguments
///
/// * `kinds` - The kinds to join with.
/// * `steps` - What the server does once it has read the preamble and the hello.
///
/// # Returns
///
/// How the join ended.
fn join_against<R: TestRuntime>(
    kinds: impl IntoIterator<Item = Kind>,
    steps: impl FnOnce(&mut ServerEnd) + Send + 'static,
) -> Result<(), JoinError> {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let server_side = script(server.accept(), |end| {
        end.read_opening();
        steps(end);
    });
    let result = within(connection.join(subscription_of(kinds))).map(drop);
    drop(server_side.join());
    result
}

// ---------------------------------------------------------------------------------------
// What the Join carries
// ---------------------------------------------------------------------------------------

/// The `Join` carries each rule with its id, its lists, and the unfiltered kinds named.
fn join_sends_the_rules_lists_and_kinds<R: TestRuntime>() {
    let mut subscription = Subscription::new();
    let wallets = subscription.address_list([B, A]);
    subscription.account_rule(
        filter::account()
            .owner_is_one_of([A])
            .address_is_none_of(&wallets),
    );
    subscription.transaction_rule(filter::transaction().touches_one_of(&wallets));
    subscription.block_meta();
    let sent = join_sent::<R>(subscription);
    assert_eq!(
        sent.address_list,
        [v1::AddressList {
            address_list_id: 1,
            addresses: vec![B.to_vec(), A.to_vec()],
        }],
        "a list keeps its addresses in the order given"
    );
    assert_eq!(sent.account.len(), 1);
    assert_eq!(sent.account[0].rule_id, 1);
    assert_eq!(sent.account[0].all_of.len(), 2);
    assert_eq!(sent.transaction.len(), 1);
    assert_eq!(sent.transaction[0].rule_id, 2);
    assert!(sent.block_meta);
    assert!(!sent.entry);
}

/// A subscription to unfiltered kinds alone sends no rule.
fn unfiltered_kinds_send_no_rule<R: TestRuntime>() {
    let sent = join_sent::<R>(subscription_of([Kind::Entry, Kind::BlockMeta]));
    assert!(sent.account.is_empty() && sent.transaction.is_empty() && sent.program.is_empty());
    assert!(sent.entry && sent.block_meta);
    assert!(!sent.block_footer);
}

// ---------------------------------------------------------------------------------------
// What the join resolves to
// ---------------------------------------------------------------------------------------

/// The join resolves once `Joined` arrives, and both halves report it: the session's
/// UUID, the server's instance, and its version; the receiver hands out the session id.
fn both_halves_report_the_joined<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let server_side = script(server.accept(), |end| {
        end.read_opening();
        end.read_join();
        end.send_joined();
    });
    let (sender, receiver) = within(connection.join(subscription_of([Kind::Entry]))).expect("join");
    drop(server_side.join());

    let joined = Joined {
        session_id: SESSION_ID,
        instance_id: INSTANCE,
        server_version: SERVER_VERSION.to_owned(),
        delta_max_accounts: DELTA_MAX_ACCOUNTS,
        delta_min_data_len: DELTA_MIN_DATA_LEN,
    };
    assert_eq!(*sender.joined(), joined);
    assert_eq!(*receiver.joined(), joined);
    assert_eq!(
        receiver.joined().session_id.to_string(),
        "0190e7a4-5b2c-7d3e-9f01-23456789abcd"
    );
    assert_eq!(receiver.session_id(), SESSION_ID);
}

/// A `Joined` whose session id isn't 16 bytes is a protocol error, absent included.
fn a_joined_without_a_16_byte_session_id_is_a_protocol_error<R: TestRuntime>() {
    for session_id in [vec![], vec![7; 15], vec![7; 17]] {
        let result = join_against::<R>([Kind::BlockMeta], move |end| {
            end.read_join();
            end.send(v1::server_message::Kind::Joined(v1::Joined {
                session_id,
                instance_id: INSTANCE,
                server_version: SERVER_VERSION.to_owned(),
                protocol_version: u32::from(PROTOCOL_VERSION),
                ..v1::Joined::default()
            }));
            assert!(end.client_closed());
        });
        assert!(
            matches!(
                result,
                Err(JoinError::Protocol(ProtocolError::Malformed(_)))
            ),
            "{result:?}"
        );
    }
}

/// A `Joined` naming another wire protocol version fails the join with both versions,
/// and the client closes the connection: a newer server's, and 0, from a server older
/// than the field, which sends none.
fn a_joined_of_another_protocol_version_fails_the_join<R: TestRuntime>() {
    for server in [0, u32::from(PROTOCOL_VERSION) + 1] {
        let result = join_against::<R>([Kind::BlockMeta], move |end| {
            end.read_join();
            end.send(v1::server_message::Kind::Joined(v1::Joined {
                session_id: SESSION_ID.as_bytes().to_vec(),
                instance_id: INSTANCE,
                server_version: SERVER_VERSION.to_owned(),
                protocol_version: server,
                ..v1::Joined::default()
            }));
            assert!(end.client_closed());
        });
        assert!(
            matches!(
                result,
                Err(JoinError::Protocol(ProtocolError::VersionMismatch { server: got, client }))
                    if got == server && client == PROTOCOL_VERSION
            ),
            "{server}: {result:?}"
        );
    }
}

/// The join sends its `Join` when first polled, and stays pending until `Joined` arrives.
fn the_join_waits_for_joined<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let mut end = server.accept();
    end.read_opening();

    let mut joining = pin!(connection.join(subscription_of([Kind::BlockMeta])));
    assert!(block_on(poll_once(joining.as_mut())).is_none());
    end.read_join();
    assert!(block_on(poll_once(joining.as_mut())).is_none());

    end.send_joined();
    end.send_slot(6);
    let (_sender, mut receiver) = within(joining).expect("join");
    assert_eq!(next_slot(&mut receiver), 6);
}

/// Events right behind `Joined`, even in the same read, go to the receiver.
fn events_right_behind_joined_reach_the_receiver<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let server_side = script(server.accept(), |end| {
        end.read_opening();
        end.read_join();
        end.send_joined();
        for slot in 1..=3 {
            end.send_slot(slot);
        }
    });
    let (_sender, mut receiver) =
        within(connection.join(subscription_of([Kind::BlockMeta]))).expect("join");
    drop(server_side.join());

    for slot in 1..=3 {
        assert_eq!(next_slot(&mut receiver), slot);
    }
}

// ---------------------------------------------------------------------------------------
// How a join fails
// ---------------------------------------------------------------------------------------

/// A join without a kind fails before the `Join` is sent, and the connection closes.
fn no_kind_fails_the_join_before_sending_it<R: TestRuntime>() {
    let result = join_against::<R>([], |end| assert!(end.client_closed()));
    assert!(matches!(result, Err(JoinError::NoKinds)), "{result:?}");
}

/// A refused join is a terminal frame instead of `Joined`.
fn a_refused_join_reports_its_code<R: TestRuntime>() {
    let result = join_against::<R>([Kind::Account], |end| {
        end.read_join();
        end.send_terminal(ErrorCode::TooManyKeys, "8001 keys");
    });
    match result {
        Err(JoinError::Terminated { code, message }) => {
            assert_eq!(code, ErrorCode::TooManyKeys);
            assert_eq!(message, "8001 keys");
        }
        other => panic!("expected the terminal frame, got {other:?}"),
    }
}

/// A join the server timed out is refused with `JOIN_TIMEOUT`.
fn a_join_timeout_is_a_refused_join<R: TestRuntime>() {
    let result = join_against::<R>([Kind::Account], |end| {
        end.send_terminal(ErrorCode::JoinTimeout, "no Join within 20 s");
    });
    assert!(
        matches!(
            result,
            Err(JoinError::Terminated {
                code: ErrorCode::JoinTimeout,
                ..
            })
        ),
        "{result:?}"
    );
}

/// A code this client doesn't know is kept as sent.
fn an_unknown_code_is_kept<R: TestRuntime>() {
    let result = join_against::<R>([Kind::Account], |end| {
        end.read_join();
        end.send_terminal(ErrorCode::Unknown(999), "");
    });
    assert!(
        matches!(
            result,
            Err(JoinError::Terminated {
                code: ErrorCode::Unknown(999),
                ..
            })
        ),
        "{result:?}"
    );
}

/// A connection that ends before `Joined`, without a terminal frame, is a connection
/// failure.
fn a_connection_ending_before_joined_is_an_io_error<R: TestRuntime>() {
    let result = join_against::<R>([Kind::Account], |end| {
        end.read_join();
        end.close();
    });
    match result {
        Err(JoinError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
        other => panic!("expected an IO error, got {other:?}"),
    }
}

/// An event before `Joined` is a protocol error.
fn an_event_before_joined_is_a_protocol_error<R: TestRuntime>() {
    let result = join_against::<R>([Kind::BlockMeta], |end| {
        end.read_join();
        end.send_slot(1);
        assert!(end.client_closed());
    });
    assert!(
        matches!(
            result,
            Err(JoinError::Protocol(ProtocolError::BeforeJoined))
        ),
        "{result:?}"
    );
}

/// A `FilterUpdated` before `Joined` is a protocol error.
fn filter_updated_before_joined_is_a_protocol_error<R: TestRuntime>() {
    let result = join_against::<R>([Kind::BlockMeta], |end| {
        end.read_join();
        end.send_filter_updated(1);
        assert!(end.client_closed());
    });
    assert!(
        matches!(
            result,
            Err(JoinError::Protocol(ProtocolError::BeforeJoined))
        ),
        "{result:?}"
    );
}

/// A malformed message instead of `Joined` is a protocol error.
fn a_malformed_message_before_joined_is_a_protocol_error<R: TestRuntime>() {
    let result = join_against::<R>([Kind::BlockMeta], |end| {
        end.read_join();
        end.send_data(&[0xff, 0xff, 0xff]);
        assert!(end.client_closed());
    });
    assert!(
        matches!(
            result,
            Err(JoinError::Protocol(ProtocolError::Malformed(_)))
        ),
        "{result:?}"
    );
}

/// Dropping a connection without joining closes it.
fn dropping_a_connection_unjoined_closes_it<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let mut end = server.accept();
    end.read_opening();

    drop(connection);
    assert!(end.client_closed());
}

/// Dropping a join before `Joined` arrives closes the connection.
fn dropping_a_pending_join_closes_the_connection<R: TestRuntime>() {
    let server = FakeServer::bind();
    let client = server.client::<R>();
    let connection = connect(&client, &server);
    let mut end = server.accept();
    end.read_opening();

    {
        let mut joining = pin!(connection.join(subscription_of([Kind::BlockMeta])));
        assert!(block_on(poll_once(joining.as_mut())).is_none());
        end.read_join();
    }
    assert!(end.client_closed());
}

runtime_tests!(
    join_sends_the_rules_lists_and_kinds,
    unfiltered_kinds_send_no_rule,
    both_halves_report_the_joined,
    a_joined_without_a_16_byte_session_id_is_a_protocol_error,
    a_joined_of_another_protocol_version_fails_the_join,
    the_join_waits_for_joined,
    events_right_behind_joined_reach_the_receiver,
    no_kind_fails_the_join_before_sending_it,
    a_refused_join_reports_its_code,
    a_join_timeout_is_a_refused_join,
    an_unknown_code_is_kept,
    a_connection_ending_before_joined_is_an_io_error,
    an_event_before_joined_is_a_protocol_error,
    filter_updated_before_joined_is_a_protocol_error,
    a_malformed_message_before_joined_is_a_protocol_error,
    dropping_a_connection_unjoined_closes_it,
    dropping_a_pending_join_closes_the_connection,
);
