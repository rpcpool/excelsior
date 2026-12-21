//! How a client's messages become bytes: [`ClientMessageEncoder`], with prost by default
//! ([`ProstEncoder`]).

use crate::message::ClientMessage;

/// Encodes the messages a client sends, as one data frame's payload each.
///
/// It writes only the payload: the session frames it, so an encoder can't get the framing
/// wrong. Its output must be the protobuf encoding of the schema's `ClientMessage`, which
/// the server parses.
///
/// Encoding is infallible: every [`ClientMessage`] the types allow has an encoding.
pub trait ClientMessageEncoder {
    /// Appends one message's payload, without its frame header, to `out`.
    ///
    /// # Arguments
    ///
    /// * `message` - The message.
    /// * `out` - The connection's outgoing bytes; the payload goes at its end.
    fn encode(&mut self, message: &ClientMessage<'_>, out: &mut Vec<u8>);
}

/// The default [`ClientMessageEncoder`]: `excelsior-prost`'s generated types, built by
/// [`subscription_message`](crate::rules::subscription_message) and
/// [`change_message`](crate::rules::change_message).
///
/// # Examples
///
/// ```ignore
/// let mut subscription = Subscription::new();
/// subscription.account_rule(account().owner_is_one_of([TOKEN_PROGRAM]));
/// let mut payload = Vec::new();
/// ProstEncoder.encode(&ClientMessage::Join(&subscription), &mut payload);
/// ```
#[cfg(feature = "prost")]
#[derive(Debug, Clone, Copy, Default)]
pub struct ProstEncoder;

#[cfg(feature = "prost")]
impl ClientMessageEncoder for ProstEncoder {
    /// Builds the message's prost type and appends its encoding.
    ///
    /// # Arguments
    ///
    /// * `message` - The message.
    /// * `out` - Where the payload goes.
    fn encode(&mut self, message: &ClientMessage<'_>, out: &mut Vec<u8>) {
        use excelsior_prost::v1::{self, client_message};
        use prost::Message as _;

        use crate::rules::{change_message, subscription_message};

        let kind = match message {
            ClientMessage::Join(subscription) => client_message::Kind::Join(v1::Join {
                subscription: Some(subscription_message(subscription)),
            }),
            ClientMessage::UpdateFilter(change) => {
                client_message::Kind::UpdateFilter(v1::UpdateFilter {
                    request_id: change.request_id.get(),
                    change: Some(change_message(change)),
                })
            }
        };
        // `encode_raw`: a `Vec` grows to hold any message, so nothing can fail.
        v1::ClientMessage { kind: Some(kind) }.encode_raw(out);
    }
}

#[cfg(all(test, feature = "prost"))]
mod tests {
    use excelsior_prost::v1::{self, client_message};
    use prost::Message as _;

    use super::*;
    use crate::rules::{Session, Subscription, account};

    const A: [u8; 32] = [0xa; 32];

    /// Encodes `message` after a prefix, and decodes what was appended.
    ///
    /// # Arguments
    ///
    /// * `message` - The message.
    ///
    /// # Returns
    ///
    /// The decoded message's kind.
    fn round_trip(message: &ClientMessage<'_>) -> client_message::Kind {
        let mut out = b"prefix".to_vec();
        ProstEncoder.encode(message, &mut out);
        assert_eq!(&out[..6], b"prefix", "appends, keeping what was there");
        v1::ClientMessage::decode(&out[6..])
            .expect("a ClientMessage")
            .kind
            .expect("a kind")
    }

    /// A `Join` carries the subscription.
    #[test]
    fn a_join_carries_the_subscription() {
        let mut subscription = Subscription::new();
        subscription.account_rule(account().owner_is_one_of([A]));
        subscription.block_meta();
        let client_message::Kind::Join(join) = round_trip(&ClientMessage::Join(&subscription))
        else {
            panic!("expected a Join");
        };
        let sent = join.subscription.expect("a subscription");
        assert_eq!(sent.account.len(), 1);
        assert_eq!(sent.account[0].rule_id, 1);
        assert!(sent.block_meta);
    }

    /// An `UpdateFilter` carries its request id and the change.
    #[test]
    fn an_update_carries_its_request_id_and_change() {
        let mut session = Session::join(Subscription::new()).expect("joins");
        let mut change = session.change_filter();
        change.account_rule(account().address_is_one_of([A]));
        change.send().expect("recorded");
        let request = &session.sent()[0];
        let client_message::Kind::UpdateFilter(update) =
            round_trip(&ClientMessage::UpdateFilter(request))
        else {
            panic!("expected an UpdateFilter");
        };
        assert_eq!(update.request_id, 1);
        assert_eq!(update.change.expect("a change").changes.len(), 1);
    }
}
