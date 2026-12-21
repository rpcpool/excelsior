//! Tests of the session core's own pieces: framing an outgoing message.

use excelsior_proto::Subscription;
use excelsior_wire::parse_data_header;

use super::*;

/// An encoder writing a fixed number of bytes, whatever the message.
struct Fixed(usize);

impl ClientMessageEncoder for Fixed {
    fn encode(&mut self, _: &ClientMessage<'_>, out: &mut Vec<u8>) {
        out.resize(out.len() + self.0, 7);
    }
}

/// A join message, for an encoder that ignores it.
///
/// # Arguments
///
/// * `subscription` - The subscription it borrows.
///
/// # Returns
///
/// The message.
fn join(subscription: &Subscription) -> ClientMessage<'_> {
    ClientMessage::Join(subscription)
}

/// A frame is appended after what's queued: its header, then the payload.
#[test]
fn a_frame_is_appended_whole() {
    let filter = Subscription::new();
    let mut out = b"queued".to_vec();
    append_frame(&mut Fixed(3), &join(&filter), &mut out).expect("fits");
    assert_eq!(&out[..6], b"queued");
    let header: [u8; HEADER_LEN] = out[6..6 + HEADER_LEN].try_into().expect("a header");
    assert_eq!(parse_data_header(header, usize::MAX), Ok(3));
    assert_eq!(&out[6 + HEADER_LEN..], [7, 7, 7]);
}

/// An empty payload is a frame too.
#[test]
fn an_empty_payload_is_a_frame() {
    let filter = Subscription::new();
    let mut out = Vec::new();
    append_frame(&mut Fixed(0), &join(&filter), &mut out).expect("fits");
    assert_eq!(out, header(0));
}

/// A payload past the limit appends nothing, and says how long it was; one exactly at
/// the limit is a frame.
#[test]
fn a_payload_past_the_limit_appends_nothing() {
    const LIMIT: usize = 1000;
    let filter = Subscription::new();
    let mut out = b"queued".to_vec();
    assert_eq!(
        append_frame_within(&mut Fixed(LIMIT + 1), &join(&filter), &mut out, LIMIT),
        Err(LIMIT + 1)
    );
    assert_eq!(out, b"queued");
    append_frame_within(&mut Fixed(LIMIT), &join(&filter), &mut out, LIMIT).expect("at the limit");
    assert_eq!(out.len(), 6 + HEADER_LEN + LIMIT);
    let header: [u8; HEADER_LEN] = out[6..6 + HEADER_LEN].try_into().expect("a header");
    assert_eq!(parse_data_header(header, usize::MAX), Ok(LIMIT));
}

/// A frame is limited by what its header's 32 length bits can announce.
#[test]
fn the_limit_is_the_headers() {
    assert_eq!(MAX_FRAME_PAYLOAD, u32::MAX as usize);
}
